package data

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/shared/rollout"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"time"
)

func (r *MongoRepository) ClaimWatch(ctx context.Context, now time.Time) (biz.Deployment, error) {
	var doc deploymentDocument
	err := r.deployments.FindOneAndUpdate(ctx, bson.M{"watch_due": bson.M{"$lte": now}, "rollout.watch": true, "status": "succeeded"},
		bson.M{"$set": bson.M{"watch_due": now.Add(time.Minute), "watch_lease": now}},
		options.FindOneAndUpdate().SetSort(bson.D{{Key: "watch_due", Value: 1}})).Decode(&doc)
	if err == mongo.ErrNoDocuments {
		return biz.Deployment{}, nil
	}
	if err != nil {
		return biz.Deployment{}, err
	}
	return doc.domain()
}

func (r *MongoRepository) WatchScope(ctx context.Context, d biz.Deployment) (biz.Deployment, string, []string, error) {
	var prev deploymentDocument
	var target struct {
		ID string `bson:"managed_host_id"`
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(d.CutoverScope())))
	var counter struct {
		Sequence uint64 `bson:"sequence"`
	}
	err := r.cutoverSequences.FindOne(ctx, bson.M{"_id": key}).Decode(&counter)
	if err != nil {
		return biz.Deployment{}, "", nil, err
	}
	if counter.Sequence != d.CutoverSequence {
		return biz.Deployment{}, "", nil, biz.ErrStaleExecution
	}
	scope := bson.M{"organization_id": d.OrganizationID, "project_id": d.ProjectID, "application_id": d.ApplicationID, "environment_id": d.EnvironmentID, "runtime_target_id": d.RuntimeTargetID}
	db := r.deployments.Database()
	err = db.Collection("runtime_targets").FindOne(ctx, bson.M{"project_id": d.ProjectID, "_id": d.RuntimeTargetID}).Decode(&target)
	if err != nil {
		return biz.Deployment{}, "", nil, err
	}
	scope["status"] = bson.M{"$in": bson.A{"ready", "degraded"}}
	cur, err := db.Collection("application_routes").Find(ctx, scope, options.Find().SetLimit(129))
	if err != nil {
		return biz.Deployment{}, "", nil, err
	}
	defer cur.Close(ctx)
	var hosts []string
	for cur.Next(ctx) {
		var route struct {
			Hostname    string
			Observation struct {
				ID string `bson:"deployment_id"`
			}
		}
		if err := cur.Decode(&route); err != nil {
			return biz.Deployment{}, "", nil, err
		}
		if route.Observation.ID != d.ID {
			return biz.Deployment{}, "", nil, rollout.ErrRolloutSamples
		}
		hosts = append(hosts, route.Hostname)
	}
	if err := cur.Err(); err != nil {
		return biz.Deployment{}, "", nil, err
	}
	scope["status"] = "succeeded"
	scope["cutover_sequence"] = bson.M{"$lt": d.CutoverSequence}
	err = r.deployments.FindOne(ctx, scope, options.FindOne().SetSort(bson.D{{Key: "cutover_sequence", Value: -1}})).Decode(&prev)
	if err == mongo.ErrNoDocuments {
		return biz.Deployment{}, target.ID, hosts, nil
	}
	if err != nil {
		return biz.Deployment{}, "", nil, err
	}
	old, err := prev.domain()
	return old, target.ID, hosts, err
}

func (r *MongoRepository) SaveWatch(ctx context.Context, d biz.Deployment, report rollout.Report, next time.Time) error {
	set := bson.M{"report": report}
	unset := bson.M{"watch_lease": ""}
	if report.State == "requested" && d.TriggerSource == biz.TriggerSourceAutomatic && report.RollbackID != "" {
		set["recover_group"] = true
	}
	if next.IsZero() {
		unset["watch_due"] = ""
	} else {
		set["watch_due"] = next
	}
	result, err := r.deployments.UpdateOne(ctx, bson.M{"_id": d.ID, "watch_lease": report.Checked}, bson.M{"$set": set, "$unset": unset})
	if err != nil {
		return err
	}
	if result.MatchedCount != 1 {
		return biz.ErrStaleExecution
	}
	return nil
}
