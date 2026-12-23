package data

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type EvaluatorLease struct{ leases *mongo.Collection }

func NewEvaluatorLease(database *mongo.Database) *EvaluatorLease {
	return &EvaluatorLease{leases: database.Collection("alert_worker_leases")}
}

func (l *EvaluatorLease) TryAcquire(ctx context.Context, owner string, now time.Time, ttl time.Duration) (bool, error) {
	filter := bson.D{{Key: "_id", Value: "alert-evaluator"}, {Key: "$or", Value: bson.A{
		bson.D{{Key: "owner", Value: owner}},
		bson.D{{Key: "expires_at", Value: bson.D{{Key: "$lte", Value: now.UTC()}}}},
	}}}
	update := bson.D{{Key: "$set", Value: bson.D{{Key: "owner", Value: owner},
		{Key: "expires_at", Value: now.UTC().Add(ttl)}, {Key: "updated_at", Value: now.UTC()}}}}
	var document struct {
		Owner string `bson:"owner"`
	}
	err := l.leases.FindOneAndUpdate(ctx, filter, update,
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&document)
	if mongo.IsDuplicateKeyError(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("acquire alert evaluator lease: %w", err)
	}
	return document.Owner == owner, nil
}
