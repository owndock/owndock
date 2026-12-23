package mongo

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/platform/config"
	"github.com/owndock/owndock/internal/platform/migration"
)

// TestAlertIncidentTransitionIntegration is a focused Replica Set gate that can
// reuse an already running development MongoDB without touching its application
// database. The full pinned-version gate calls the same verifier from
// TestMongoReplicaSetIntegration on a supported production kernel.
func TestAlertIncidentTransitionIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_ALERT_TRANSITION_INTEGRATION") != "1" {
		t.Skip("set OWNDOCK_RUN_ALERT_TRANSITION_INTEGRATION=1 to run the alert transition integration test")
	}
	if os.Getenv("OWNDOCK_ALERT_TRANSITION_MONGODB_URI") == "" {
		t.Fatal("OWNDOCK_ALERT_TRANSITION_MONGODB_URI is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	databaseName := fmt.Sprintf("owndock_alert_transition_%d", time.Now().UTC().UnixNano())
	client, err := Open(ctx, config.Mongo{
		Enabled: true, URIEnv: "OWNDOCK_ALERT_TRANSITION_MONGODB_URI", Database: databaseName,
		ConnectTimeout: "10s", OperationTimeout: "5s", MaxIdleTime: "1m", MaxPoolSize: 5,
	})
	if err != nil {
		t.Fatalf("open MongoDB: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if err := client.Database().Drop(cleanupContext); err != nil {
			t.Errorf("drop isolated alert transition database: %v", err)
		}
		if err := client.Close(cleanupContext); err != nil {
			t.Errorf("close MongoDB: %v", err)
		}
	})
	if err := migration.NewRunner(client.Database(), "alert-transition-integration").Run(ctx, migration.Default()); err != nil {
		t.Fatalf("run isolated schema: %v", err)
	}
	verifyAlertIncidentTransitionIntegration(t, ctx, client.Database())
}
