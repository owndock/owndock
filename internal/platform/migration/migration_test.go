package migration

import (
	"context"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestValidateMigrations(t *testing.T) {
	valid := []Migration{
		{Version: 2, Name: "two", Up: func(context.Context, *mongo.Database) error { return nil }},
		{Version: 1, Name: "one", Up: func(context.Context, *mongo.Database) error { return nil }},
	}
	if err := validate(sorted(valid)); err != nil {
		t.Fatalf("validate() error = %v", err)
	}
	invalid := []Migration{
		{Version: 1, Name: "one", Up: func(context.Context, *mongo.Database) error { return nil }},
		{Version: 1, Name: "duplicate", Up: func(context.Context, *mongo.Database) error { return nil }},
	}
	if err := validate(invalid); !errors.Is(err, ErrInvalidMigration) {
		t.Fatalf("validate() error = %v, want ErrInvalidMigration", err)
	}
}

func TestDefaultMigrationsPreserveInitialSchemaAndAddRegistryCollections(t *testing.T) {
	items := Default()
	if len(items) != 15 {
		t.Fatalf("Default() migration count = %d, want 15", len(items))
	}
	item := items[0]
	if item.Version != 1 || item.Name != "initial_owndock_schema" || item.Up == nil {
		t.Fatalf("initial migration = %+v", item)
	}
	if items[1].Version != 2 || items[1].Name != "internal_registry_grants" || items[1].Up == nil {
		t.Fatalf("registry migration = %+v", items[1])
	}
	if items[2].Version != 3 || items[2].Name != "internal_registry_image_candidates" || items[2].Up == nil {
		t.Fatalf("registry image candidate migration = %+v", items[2])
	}
	if items[3].Version != 4 || items[3].Name != "runtime_inventory_organization_summary" || items[3].Up == nil {
		t.Fatalf("runtime inventory organization summary migration = %+v", items[3])
	}
	if items[4].Version != 5 || items[4].Name != "organization_application_templates" || items[4].Up == nil {
		t.Fatalf("Application Template migration = %+v", items[4])
	}
	if items[5].Version != 6 || items[5].Name != "service_level_objectives" || items[5].Up == nil {
		t.Fatalf("SLO migration = %+v", items[5])
	}
	if items[6].Version != 7 || items[6].Name != "audit_event_search" || items[6].Up == nil {
		t.Fatalf("audit event search migration = %+v", items[6])
	}
	if items[7].Version != 8 || items[7].Name != "organization_settings" || items[7].Up == nil {
		t.Fatalf("organization settings migration = %+v", items[7])
	}
	if items[8].Version != 9 || items[8].Name != "password_resets" || items[8].Up == nil {
		t.Fatalf("password reset migration = %+v", items[8])
	}
	if items[11].Version != 12 || items[11].Name != "deployment_watch" || items[11].Up == nil {
		t.Fatal("missing watch indexes")
	}
	if items[10].Version != 11 || items[10].Name != "registry_cleanup_schedules" || items[10].Up == nil {
		t.Fatal("missing cleanup schedule index")
	}
	if items[9].Version != 10 || items[9].Name != "oidc_login" || items[9].Up == nil {
		t.Fatalf("OIDC login migration = %+v", items[9])
	}
}

func TestInitialIndexStepsPropagateCanceledDatabaseOperations(t *testing.T) {
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:1"))
	if err != nil {
		t.Fatalf("create disconnected MongoDB client: %v", err)
	}
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	database := client.Database("owndock_cancelled_schema")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	runner := NewRunner(database, "bridge")
	if err := runner.CheckCurrent(ctx, Default()); !errors.Is(err, context.Canceled) {
		t.Fatalf("upgrade check ignored canceled database read: %v", err)
	}
	if err := runner.CheckCurrent(ctx, nil); !errors.Is(err, ErrInvalidMigration) {
		t.Fatalf("upgrade accepted empty schema: %v", err)
	}

	steps := baselineSteps()
	for _, item := range Default()[1:] {
		steps = append(steps, schemaStep{name: item.Name, up: item.Up})
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			if err := step.up(ctx, database); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled index operation error = %v, want context.Canceled", err)
			}
		})
	}
}

func sorted(items []Migration) []Migration {
	result := append([]Migration(nil), items...)
	if result[0].Version > result[1].Version {
		result[0], result[1] = result[1], result[0]
	}
	return result
}
