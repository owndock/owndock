package data

import (
	"context"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func (r *MongoRepository) schedules() *mongo.Collection {
	return r.candidates.Database().Collection("registry_cleanup_schedules")
}

func (r *MongoRepository) ReadSchedule(ctx context.Context, org, project string) (biz.Schedule, error) {
	var v biz.Schedule
	err := r.schedules().FindOne(ctx, bson.M{"_id": project, "organization": org}).Decode(&v)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Schedule{Organization: org, Project: project, Keep: 5, Days: 30, Hour: 19}, nil
	}
	return v, err
}

func (r *MongoRepository) SaveSchedule(ctx context.Context, v biz.Schedule, now time.Time) error {
	filter := bson.M{"_id": v.Project, "organization": v.Organization, "version": v.Version, "$or": bson.A{bson.M{"lease_until": bson.M{"$exists": false}}, bson.M{"lease_until": bson.M{"$lte": now}}}}
	fields := bson.M{"project": v.Project, "actor": v.Actor, "enabled": v.Enabled, "keep": v.Keep, "days": v.Days, "hour": v.Hour, "next": v.Next}
	result, err := r.schedules().UpdateOne(ctx, filter, bson.M{"$set": fields, "$inc": bson.M{"version": 1}, "$unset": bson.M{"lease": "", "lease_until": ""}}, options.UpdateOne().SetUpsert(v.Version == 0))
	if mongo.IsDuplicateKeyError(err) || err == nil && result.MatchedCount+result.UpsertedCount == 0 {
		return biz.ErrScheduleConflict
	}
	return err
}

func (r *MongoRepository) ClaimDue(ctx context.Context, now time.Time, token string) (biz.Schedule, bool, error) {
	var v biz.Schedule
	// The next due time doubles as the recovery deadline if a process dies.
	until := now.Add(7 * time.Minute)
	err := r.schedules().FindOneAndUpdate(ctx, bson.M{"enabled": true, "next": bson.M{"$lte": now}}, bson.M{"$set": bson.M{"next": until, "lease_until": until, "lease": token, "result": "running", "deleted": 0, "failed": 0}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "next", Value: 1}}).SetReturnDocument(options.After)).Decode(&v)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return v, false, nil
	}
	return v, err == nil, err
}

func (r *MongoRepository) Complete(ctx context.Context, v biz.Schedule, token string) error {
	fields := bson.M{"enabled": v.Enabled, "next": v.Next, "last": v.Last, "result": v.Result, "deleted": v.Deleted, "failed": v.Failed}
	res, err := r.schedules().UpdateOne(ctx, bson.M{"_id": v.Project, "organization": v.Organization, "version": v.Version, "lease": token}, bson.M{"$set": fields, "$unset": bson.M{"lease": "", "lease_until": ""}})
	if err == nil && res.MatchedCount == 0 {
		return biz.ErrScheduleConflict
	}
	return err
}
