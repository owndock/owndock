package data

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"time"
)

type ComposeStore struct{ jobs *mongo.Collection }

func NewComposeStore(db *mongo.Database) *ComposeStore {
	return &ComposeStore{db.Collection("compose_jobs")}
}
func (s *ComposeStore) Submit(ctx context.Context, j biz.ComposeJob) (biz.ComposeJob, error) {
	j.ID = fmt.Sprintf("%x", sha256.Sum256([]byte(j.Org+"\x00"+j.Project+"\x00"+j.Actor+"\x00"+j.ID)))[:32]
	_, err := s.jobs.InsertOne(ctx, j)
	if !mongo.IsDuplicateKeyError(err) {
		return j, err
	}
	var old biz.ComposeJob
	if err = s.jobs.FindOne(ctx, bson.M{"_id": j.ID}).Decode(&old); err != nil {
		return old, err
	}
	a, _ := json.Marshal(old.Plan)
	b, _ := json.Marshal(j.Plan)
	if old.Parent != j.Parent || old.Action != j.Action || string(a) != string(b) {
		return old, biz.ErrIdempotencyMismatch
	}
	return old, nil
}
func (s *ComposeStore) Get(ctx context.Context, org, project, id string) (biz.ComposeJob, error) {
	var j biz.ComposeJob
	err := s.jobs.FindOne(ctx, bson.M{"org": org, "project": project, "_id": id}).Decode(&j)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = biz.ErrNotFound
	}
	return j, err
}
func (s *ComposeStore) History(ctx context.Context, org, project, before string) ([]biz.ComposeJob, error) {
	rows := []biz.ComposeJob{}
	filter := bson.M{"org": org, "project": project}
	if before != "" {
		ref, err := s.Get(ctx, org, project, before)
		if err != nil {
			return nil, err
		}
		filter["$or"] = bson.A{bson.M{"started": bson.M{"$lt": ref.Started}}, bson.M{"started": ref.Started, "_id": bson.M{"$lt": ref.ID}}}
	}
	cur, err := s.jobs.Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "started", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(20))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	err = cur.All(ctx, &rows)
	return rows, err
}
func (s *ComposeStore) Claim(ctx context.Context) (biz.ComposeJob, error) {
	var j biz.ComposeJob
	now := time.Now()
	err := s.jobs.FindOneAndUpdate(ctx, bson.M{"status": "running", "$or": bson.A{bson.M{"due": nil}, bson.M{"due": bson.M{"$lte": now}}}}, bson.M{"$set": bson.M{"due": now.Add(35 * time.Second)}, "$inc": bson.M{"version": 1}}, options.FindOneAndUpdate().SetReturnDocument(options.After).SetSort(bson.D{{Key: "due", Value: 1}})).Decode(&j)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return j, nil
	}
	return j, err
}
func (s *ComposeStore) Save(ctx context.Context, j biz.ComposeJob) error {
	_, err := s.jobs.UpdateOne(ctx, bson.M{"_id": j.ID, "version": j.Version}, bson.M{"$set": bson.M{"status": j.Status, "failure": j.Failure, "completed": j.Completed, "prepared": j.Prepared, "deployments": j.Deployments, "due": time.Now().Add(time.Second)}})
	return err
}
