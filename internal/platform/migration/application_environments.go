package migration

import (
	"context"
	"sort"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Keep the original ID used by runtime labels, audit history and rollback keys.
// Legacy shared IDs get independent variable snapshots for each proven consumer.
func scopeEnvironments(ctx context.Context, db *mongo.Database) error {
	envs := db.Collection("environments")
	missing := bson.M{"application_ids": bson.M{"$exists": false}}
	cursor, err := envs.Find(ctx, missing)
	if err != nil {
		return err
	}
	defer cursor.Close(ctx)
	for cursor.Next(ctx) {
		var e struct {
			ID        string            `bson:"_id"`
			Project   string            `bson:"project_id"`
			Variables map[string]string `bson:"variables"`
		}
		if err = cursor.Decode(&e); err != nil {
			return err
		}
		ids := map[string]bool{}
		for _, ref := range [][2]string{{"deployments", "environment_id"}, {"application_routes", "environment_id"}, {"build_configurations", "automatic_deployments.environment_id"}, {"build_configurations", "history.automatic_deployments.environment_id"}, {"builds", "automatic_deployments.environment_id"}} {
			var found []string
			if err = db.Collection(ref[0]).Distinct(ctx, "application_id", bson.M{"project_id": e.Project, ref[1]: e.ID}).Decode(&found); err != nil {
				return err
			}
			for _, id := range found {
				if id != "" {
					ids[id] = true
				}
			}
		}
		if len(ids) == 0 {
			var apps []string
			if err = db.Collection("product_applications").Distinct(ctx, "_id", bson.M{"project_id": e.Project, "status": "active"}).Decode(&apps); err != nil {
				return err
			}
			if len(apps) == 1 {
				ids[apps[0]] = true
			}
		}
		owners := make([]string, 0, len(ids))
		for id := range ids {
			owners = append(owners, id)
		}
		sort.Strings(owners)
		scopes := make([]bson.M, 0, len(owners))
		for _, id := range owners {
			scopes = append(scopes, bson.M{"application_id": id, "variables": e.Variables})
		}
		// Unassigned records remain recoverable, but never authorize deployments.
		if _, err = envs.UpdateOne(ctx, bson.M{"_id": e.ID, "application_ids": missing["application_ids"]}, bson.M{"$set": bson.M{"application_ids": owners, "scopes": scopes}}); err != nil {
			return err
		}
	}
	if err = cursor.Err(); err != nil {
		return err
	}
	_, err = envs.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "application_ids", Value: 1}, {Key: "name_normalized", Value: 1}}, Options: options.Index().SetName("uniq_application_environment_name").SetUnique(true).SetPartialFilterExpression(bson.M{"status": "active"})})
	if err != nil {
		return err
	}
	err = envs.Indexes().DropOne(ctx, "uniq_environment_name")
	if ce, ok := err.(mongo.CommandError); ok && ce.Code == 27 {
		return nil
	}
	return err
}
