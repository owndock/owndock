// Read bounded audit or approval pages for the private operations worker.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func run() error {
	var cfg struct{ Org string }
	raw, err := os.ReadFile("state")
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	id := regexp.MustCompile("^[a-f0-9]{32}$")
	if !id.MatchString(cfg.Org) || len(os.Args) != 4 || len(os.Args[2]) > 128 {
		return errors.New("invalid scope")
	}
	pass, err := os.ReadFile("worker.pass")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:27137/?directConnection=true").SetAuth(options.Credential{Username: "builder", Password: strings.TrimSpace(string(pass)), AuthSource: "owndock_demo"}).SetMaxPoolSize(2))
	if err != nil {
		return err
	}
	defer client.Disconnect(ctx)
	return readEvents(ctx, client.Database("owndock_demo"), cfg.Org, os.Args, os.Stdout)
}
func readEvents(ctx context.Context, db *mongo.Database, org string, args []string, out io.Writer) error {
	filter := bson.M{"organization_id": org, "_id": bson.M{"$gt": args[2]}}
	collection := "audit_events"
	fields := []string{"organization_id", "actor_id", "action", "resource_type", "resource_id", "request_id", "project_id", "created_at"}
	limit := int64(500)
	switch args[1] {
	case "idle":
		active := bson.M{"status": bson.M{"$nin": bson.A{"succeeded", "failed", "canceled"}}}
		for name, match := range map[string]bson.M{"builds": active, "deployments": active, "terminal_sessions": {"active": true}} {
			n, err := db.Collection(name).CountDocuments(ctx, match, options.Count().SetLimit(1))
			if err != nil || n != 0 {
				return errors.New("busy or unavailable")
			}
		}
		return json.NewEncoder(out).Encode(true)
	case "audit":
	case "approvals":
		collection = "builds"
		fields = []string{"project_id", "application_id", "status", "approved_by", "revision.ref", "revision.commit_sha"}
		since, e := strconv.ParseInt(args[3], 10, 64)
		if e != nil || since < 0 {
			return errors.New("invalid time")
		}
		filter["configuration_snapshot.pipeline.approval"] = true
		filter["$or"] = bson.A{bson.M{"status": "queued", "approved_by": bson.M{"$exists": false}}, bson.M{"updated_at": bson.M{"$gte": time.UnixMilli(since)}}}
		limit = 200
	default:
		return errors.New("invalid operation")
	}
	projection := bson.M{"_id": 1}
	for _, key := range fields {
		projection[key] = 1
	}
	cursor, err := db.Collection(collection).Find(ctx, filter, options.Find().SetProjection(projection).SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(limit))
	if err != nil {
		return err
	}
	defer cursor.Close(ctx)
	rows := []bson.M{}
	if err = cursor.All(ctx, &rows); err != nil {
		return err
	}
	if collection == "builds" {
		for _, r := range rows {
			var app struct{ Name string }
			if e := db.Collection("product_applications").FindOne(ctx, bson.M{"_id": r["application_id"], "project_id": r["project_id"], "organization_id": org}, options.FindOne().SetProjection(bson.M{"name": 1})).Decode(&app); e == nil {
				r["name"] = app.Name
			}
		}
	}
	return json.NewEncoder(out).Encode(rows)
}
func main() {
	if run() != nil {
		os.Exit(1)
	}
}
