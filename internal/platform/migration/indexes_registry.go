package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexRegistryCredentials(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("registry_credentials").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex(
			"uniq_registry_credential_name",
			bson.D{{Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1}},
		),
		{
			Keys: bson.D{
				{Key: "project_id", Value: 1},
				{Key: "server", Value: 1},
				{Key: "created_at", Value: 1},
			},
			Options: options.Index().SetName("idx_registry_credential_server"),
		},
	})
	if err != nil {
		return fmt.Errorf("create registry credential indexes: %w", err)
	}
	return nil
}

func indexInternalRegistryGrants(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("internal_registry_grants").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "username", Value: 1}}, Options: options.Index().SetName("uniq_internal_registry_grant_username").SetUnique(true)},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "created_at", Value: -1}}, Options: options.Index().SetName("idx_internal_registry_grant_project")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("ttl_internal_registry_grant_expiry").SetExpireAfterSeconds(0)},
	})
	if err != nil {
		return fmt.Errorf("create internal registry grant indexes: %w", err)
	}
	return nil
}

func indexInternalRegistryImageCandidates(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("internal_registry_image_candidates").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "pushed_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_internal_registry_candidate_project")},
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "repository", Value: 1}, {Key: "digest", Value: 1}}, Options: options.Index().SetName("idx_internal_registry_candidate_digest")},
	})
	if err != nil {
		return fmt.Errorf("create internal registry image candidate indexes: %w", err)
	}
	return nil
}

func indexRegistryCleanupSchedules(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("registry_cleanup_schedules").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "enabled", Value: 1}, {Key: "next", Value: 1}},
		Options: options.Index().SetName("idx_registry_cleanup_due"),
	})
	return err
}
