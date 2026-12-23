package data

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestScheduleLeaseIntegration(t *testing.T) {
	uri := os.Getenv("OWNDOCK_SCHEDULE_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("set OWNDOCK_SCHEDULE_TEST_MONGO_URI to run with MongoDB")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(context.Background())
	db := client.Database("owndock_schedule_test_" + bson.NewObjectID().Hex())
	defer db.Drop(context.Background())
	store := NewMongoRepository(db)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Millisecond)
	v := biz.Schedule{Organization: "o", Project: "p", Actor: "a", Enabled: true, Next: now, Keep: 1, Hour: 1}
	if err = store.SaveSchedule(ctx, v, now); err != nil {
		t.Fatal(err)
	}
	if err = store.SaveSchedule(ctx, v, now); !errors.Is(err, biz.ErrScheduleConflict) {
		t.Fatal("stale edit", err)
	}
	v, err = store.ReadSchedule(ctx, "o", "p")
	if err != nil || v.Version != 1 {
		t.Fatal(v, err)
	}
	other, err := store.ReadSchedule(ctx, "other", "p")
	if err != nil || other.Enabled || other.Version != 0 {
		t.Fatal("cross-tenant read")
	}
	winners := make(chan string, 12)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			token := fmt.Sprint(i)
			_, ok, e := store.ClaimDue(ctx, now, token)
			if e != nil {
				t.Error(e)
			} else if ok {
				winners <- token
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("owners %d", len(winners))
	}
	if err = store.SaveSchedule(ctx, v, now); !errors.Is(err, biz.ErrScheduleConflict) {
		t.Fatal("edit during execution")
	}
	later := now.Add(8 * time.Minute)
	if _, ok, e := store.ClaimDue(ctx, later, "new"); e != nil || !ok {
		t.Fatal("expired lease not reclaimed", e)
	}
	if err = store.Complete(ctx, v, <-winners); !errors.Is(err, biz.ErrScheduleConflict) {
		t.Fatal("stale completion")
	}
	v.Next = later.Add(time.Hour)
	if err = store.Complete(ctx, v, "new"); err != nil {
		t.Fatal(err)
	}
	if _, ok, e := store.ClaimDue(ctx, later, "another"); e != nil || ok {
		t.Fatal("duplicate run", e)
	}
}
