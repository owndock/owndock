package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexApplicationTemplates(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("application_templates").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "template_id", Value: 1}},
			Options: options.Index().SetName("uniq_application_template_id").SetUnique(true)},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "template_id", Value: 1},
			{Key: "version", Value: 1}}, Options: options.Index().SetName("idx_application_template_list")},
	})
	if err != nil {
		return fmt.Errorf("create Application Template indexes: %w", err)
	}
	return nil
}

func indexApplicationArtifactReleaseRetirement(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("artifacts").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "organization_id", Value: 1},
			{Key: "project_id", Value: 1},
			{Key: "application_id", Value: 1},
			{Key: "release_status", Value: 1},
			{Key: "created_at", Value: 1},
			{Key: "_id", Value: 1},
		},
		Options: options.Index().SetName("idx_artifact_application_release_retirement"),
	})
	if err != nil {
		return fmt.Errorf("create Application Artifact release retirement index: %w", err)
	}
	return nil
}

func indexApplicationBuildRetirement(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("builds").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "organization_id", Value: 1},
			{Key: "project_id", Value: 1},
			{Key: "application_id", Value: 1},
			{Key: "status", Value: 1},
			{Key: "created_at", Value: 1},
			{Key: "_id", Value: 1},
		},
		Options: options.Index().SetName("idx_build_application_retirement"),
	})
	if err != nil {
		return fmt.Errorf("create application build retirement index: %w", err)
	}
	return nil
}

func scheduleRuntimeTargetRetirements(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("runtime_targets").Indexes().CreateOne(
		ctx,
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "status", Value: 1},
				{Key: "retirement.started_at", Value: 1},
				{Key: "_id", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_target_retirement_queue"),
		},
	)
	if err != nil {
		return fmt.Errorf("create Runtime Target retirement queue index: %w", err)
	}
	return nil
}

func indexDeploymentPolicies(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("deployment_policies").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "scope", Value: 1}, {Key: "environment_id", Value: 1}},
			Options: options.Index().SetName("uniq_deployment_policy_scope").SetUnique(true)},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "enabled", Value: 1}, {Key: "scope", Value: 1}, {Key: "environment_id", Value: 1}},
			Options: options.Index().SetName("idx_deployment_policy_evaluation")},
	})
	if err != nil {
		return fmt.Errorf("create deployment policy indexes: %w", err)
	}
	return nil
}

func indexDeploymentRollbackLookup(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("deployments").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "project_id", Value: 1},
			{Key: "application_id", Value: 1},
			{Key: "environment_id", Value: 1},
			{Key: "runtime_target_id", Value: 1},
			{Key: "release_id", Value: 1},
			{Key: "status", Value: 1},
			{Key: "created_at", Value: -1},
		},
		Options: options.Index().SetName("idx_deployment_rollback_lookup"),
	})
	if err != nil {
		return fmt.Errorf("create deployment rollback lookup index: %w", err)
	}
	return nil
}

func indexDeploymentWatch(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("deployments").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "watch_due", Value: 1}}, Options: options.Index().SetName("idx_watch_due").SetSparse(true)},
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "application_id", Value: 1}, {Key: "environment_id", Value: 1}, {Key: "runtime_target_id", Value: 1}, {Key: "status", Value: 1}, {Key: "cutover_sequence", Value: -1}}, Options: options.Index().SetName("idx_previous_deployment")},
	})
	return err
}

func indexRollingRecovery(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("deployments").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "recover_group", Value: 1}, {Key: "retry_group", Value: 1}}, Options: options.Index().SetName("idx_rolling_recovery").SetPartialFilterExpression(bson.M{"recover_group": true})},
		{Keys: bson.D{{Key: "after_id", Value: 1}}, Options: options.Index().SetName("idx_rolling_after").SetSparse(true)},
	})
	return err
}
