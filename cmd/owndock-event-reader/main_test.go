package main

import (
	"bytes"
	"context"
	"github.com/testcontainers/testcontainers-go"
	testmongo "github.com/testcontainers/testcontainers-go/modules/mongodb"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"os"
	"strings"
	"testing"
)

func TestEventReaderScope(t *testing.T) {
	t.Chdir(t.TempDir())
	orig := os.Args
	defer func() { os.Args = orig }()
	os.Args = []string{"reader", "unknown", "", "0"}
	for _, body := range []string{"", "{", "{}", `{"Org":"` + strings.Repeat("a", 32) + `"}`} {
		if body != "" {
			if err := os.WriteFile("state", []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if run() == nil {
			t.Fatal("accepted invalid state")
		}
	}
	if err := os.WriteFile("worker.pass", []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if e := run(); e == nil || e.Error() != "invalid operation" {
		t.Fatal(e)
	}
}
func TestEventQueries(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_MONGO_INTEGRATION") != "1" {
		t.Skip("Mongo integration")
	}
	ctx := t.Context()
	c, e := testmongo.Run(ctx, "mongo:8.3.18-noble@sha256:ac2c450993fad94bef1f29ce542544177aa677d7d3aae2301060f08a533eb52f")
	if e != nil {
		t.Fatal(e)
	}
	defer testcontainers.TerminateContainer(c)
	uri, e := c.ConnectionString(ctx)
	if e != nil {
		t.Fatal(e)
	}
	cl, e := mongo.Connect(options.Client().ApplyURI(uri).SetDirect(true))
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Disconnect(context.Background())
	db := cl.Database("events")
	query := func(op, since, want string, ok bool) {
		t.Helper()
		var b bytes.Buffer
		err := readEvents(ctx, db, "o", []string{"", op, "", since}, &b)
		if (err == nil) != ok || !strings.Contains(b.String(), want) || strings.Contains(b.String(), "hidden") {
			t.Fatal(op, err, b.String())
		}
	}
	query("idle", "", "true", true)
	query("approvals", "bad", "", false)
	for name, row := range map[string]bson.M{
		"audit_events":         {"_id": "event", "organization_id": "o", "action": "logged", "private": "hidden"},
		"product_applications": {"_id": "app", "project_id": "p", "organization_id": "o", "name": "checkout"},
		"builds":               {"_id": "job", "organization_id": "o", "project_id": "p", "application_id": "app", "status": "queued", "configuration_snapshot": bson.M{"pipeline": bson.M{"approval": true}}},
	} {
		if _, e = db.Collection(name).InsertOne(ctx, row); e != nil {
			t.Fatal(e)
		}
	}
	query("idle", "", "", false)
	query("audit", "", "logged", true)
	query("approvals", "0", "checkout", true)
}
