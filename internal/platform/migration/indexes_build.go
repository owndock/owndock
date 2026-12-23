package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexBoundedBuildLogs(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("build_log_streams").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "_id", Value: 1}},
			Options: options.Index().SetName("idx_build_log_stream_project")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetName("ttl_build_log_stream").SetExpireAfterSeconds(0)},
	})
	if err != nil {
		return fmt.Errorf("create build log stream indexes: %w", err)
	}
	_, err = database.Collection("build_log_chunks").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_build_log_sequence", bson.D{{Key: "build_id", Value: 1}, {Key: "sequence", Value: 1}}),
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "build_id", Value: 1}, {Key: "sequence", Value: 1}},
			Options: options.Index().SetName("idx_build_log_read")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetName("ttl_build_log_chunk").SetExpireAfterSeconds(0)},
	})
	if err != nil {
		return fmt.Errorf("create build log chunk indexes: %w", err)
	}
	return nil
}

func indexBuildPushResults(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("builds").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "status", Value: 1}, {Key: "image_digest", Value: 1},
			{Key: "lease.expires_at", Value: 1}, {Key: "created_at", Value: 1}, {Key: "_id", Value: 1},
		},
		Options: options.Index().SetName("idx_build_push_result_queue"),
	})
	if err != nil {
		return fmt.Errorf("create build push result index: %w", err)
	}
	return nil
}

func indexBuildHooks(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("build_hooks").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_build_hook_project_name", bson.D{{Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1}}),
		{Keys: bson.D{
			{Key: "project_id", Value: 1}, {Key: "application_id", Value: 1},
			{Key: "build_configuration_id", Value: 1}, {Key: "created_at", Value: 1}, {Key: "_id", Value: 1},
		}, Options: options.Index().SetName("idx_build_hook_configuration_created")},
	})
	if err != nil {
		return fmt.Errorf("create build hook indexes: %w", err)
	}
	_, err = database.Collection("webhook_deliveries").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_webhook_delivery", bson.D{{Key: "hook_id", Value: 1}, {Key: "provider", Value: 1}, {Key: "delivery_id", Value: 1}}),
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}},
			Options: options.Index().SetName("idx_webhook_delivery_project_created")},
		{Keys: bson.D{{Key: "build_id", Value: 1}}, Options: options.Index().SetName("idx_webhook_delivery_build")},
	})
	if err != nil {
		return fmt.Errorf("create webhook delivery indexes: %w", err)
	}
	return nil
}

func indexBuildTriggers(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("build_triggers").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_build_trigger_project_name", bson.D{
			{Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1},
		}),
		uniqueIndex("uniq_build_trigger_token_hash", bson.D{{Key: "token_hash", Value: 1}}),
		{
			Keys: bson.D{
				{Key: "project_id", Value: 1}, {Key: "application_id", Value: 1},
				{Key: "build_configuration_id", Value: 1}, {Key: "created_at", Value: 1},
			},
			Options: options.Index().SetName("idx_build_trigger_configuration_created"),
		},
	})
	if err != nil {
		return fmt.Errorf("create build trigger indexes: %w", err)
	}
	_, err = database.Collection("build_trigger_rate_limits").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "expires_at", Value: 1}},
		Options: options.Index().SetName("ttl_build_trigger_rate_limit").SetExpireAfterSeconds(0),
	})
	if err != nil {
		return fmt.Errorf("create build trigger rate limit index: %w", err)
	}
	return nil
}

func indexBuilds(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("builds").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex("uniq_build_idempotency", bson.D{
				{Key: "project_id", Value: 1},
				{Key: "idempotency_key", Value: 1},
			}),
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "created_at", Value: -1},
					{Key: "_id", Value: -1},
				},
				Options: options.Index().SetName("idx_build_project_created"),
			},
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "application_id", Value: 1},
					{Key: "created_at", Value: -1},
					{Key: "_id", Value: -1},
				},
				Options: options.Index().SetName("idx_build_application_created"),
			},
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "build_configuration_id", Value: 1},
					{Key: "created_at", Value: -1},
				},
				Options: options.Index().SetName("idx_build_configuration_created"),
			},
		},
	)
	if err != nil {
		return fmt.Errorf("create build indexes: %w", err)
	}
	return nil
}

func indexBuildConfigurations(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("build_configurations").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex("uniq_build_configuration_application_name", bson.D{
				{Key: "project_id", Value: 1},
				{Key: "application_id", Value: 1},
				{Key: "name_normalized", Value: 1},
			}),
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "application_id", Value: 1},
					{Key: "created_at", Value: 1},
					{Key: "_id", Value: 1},
				},
				Options: options.Index().SetName("idx_build_configuration_application_created"),
			},
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "source_repository_id", Value: 1},
				},
				Options: options.Index().SetName("idx_build_configuration_source"),
			},
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "registry_credential_id", Value: 1},
				},
				Options: options.Index().SetName("idx_build_configuration_registry"),
			},
		},
	)
	if err != nil {
		return fmt.Errorf("create build configuration indexes: %w", err)
	}
	return nil
}

func indexSourceRepositories(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("repository_credentials").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex("uniq_repository_credential_project_name", bson.D{
				{Key: "project_id", Value: 1},
				{Key: "name_normalized", Value: 1},
			}),
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "created_at", Value: 1},
					{Key: "_id", Value: 1},
				},
				Options: options.Index().SetName("idx_repository_credential_project_created"),
			},
		},
	)
	if err != nil {
		return fmt.Errorf("create repository credential indexes: %w", err)
	}
	_, err = database.Collection("source_repositories").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex("uniq_source_repository_project_name", bson.D{
				{Key: "project_id", Value: 1},
				{Key: "name_normalized", Value: 1},
			}),
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "created_at", Value: 1},
					{Key: "_id", Value: 1},
				},
				Options: options.Index().SetName("idx_source_repository_project_created"),
			},
			{
				Keys: bson.D{
					{Key: "project_id", Value: 1},
					{Key: "credential_id", Value: 1},
				},
				Options: options.Index().SetName("idx_source_repository_credential"),
			},
		},
	)
	if err != nil {
		return fmt.Errorf("create source repository indexes: %w", err)
	}
	return nil
}

func indexBuildSchedule(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("build_configurations").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "next_build", Value: 1}}, Options: options.Index().SetName("idx_next_git_build").SetSparse(true)})
	return err
}
