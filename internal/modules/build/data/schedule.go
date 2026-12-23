package data

import (
	"context"
	"github.com/owndock/owndock/internal/modules/build/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"time"
)

// Reserve the due slot while resolving Git. The same slot can be retried after
// a crash. The build insert and advancement share the admission transaction.
func (r *MongoRepository) DueConfiguration(ctx context.Context, now time.Time) (biz.BuildConfiguration, error) {
	var doc buildConfigurationDocument
	err := r.configurations.FindOneAndUpdate(ctx, bson.M{"next_build": bson.M{"$lte": now}, "$or": bson.A{bson.M{"schedule_retry": bson.M{"$exists": false}}, bson.M{"schedule_retry": bson.M{"$lte": now}}}}, bson.M{"$set": bson.M{"schedule_retry": now.Add(time.Minute)}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "next_build", Value: 1}})).Decode(&doc)
	if err == mongo.ErrNoDocuments {
		return biz.BuildConfiguration{}, nil
	}
	if err != nil {
		return biz.BuildConfiguration{}, err
	}
	return doc.domain(), nil
}
func (r *MongoRepository) AdvanceSchedule(ctx context.Context, c biz.BuildConfiguration, now time.Time) error {
	next := c.Schedule.Next(now, c.NextBuild)
	if next.IsZero() {
		return biz.ErrInvalidBuildConfiguration
	}
	result, err := r.configurations.UpdateOne(ctx, bson.M{"_id": c.ID, "project_id": c.ProjectID, "application_id": c.ApplicationID, "version": c.Version, "next_build": c.NextBuild}, bson.M{"$set": bson.M{"next_build": next}, "$unset": bson.M{"schedule_retry": ""}})
	if err != nil {
		return err
	}
	if result.MatchedCount != 1 {
		return biz.ErrVersionConflict
	}
	return nil
}
