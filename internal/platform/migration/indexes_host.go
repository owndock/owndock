package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexAgentEnrollmentAndIdentity(
	ctx context.Context,
	database *mongo.Database,
) error {
	if _, err := database.Collection("agent_enrollments").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex(
				"uniq_agent_enrollment_token",
				bson.D{{Key: "token_hash", Value: 1}},
			),
			{
				Keys: bson.D{{Key: "expires_at", Value: 1}},
				Options: options.Index().
					SetName("ttl_agent_enrollment_expiry").
					SetExpireAfterSeconds(0),
			},
			{
				Keys: bson.D{
					{Key: "managed_host_id", Value: 1},
					{Key: "created_at", Value: -1},
				},
				Options: options.Index().SetName("idx_agent_enrollment_host"),
			},
		},
	); err != nil {
		return fmt.Errorf("create agent enrollment indexes: %w", err)
	}
	if _, err := database.Collection("agent_identities").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex(
				"uniq_agent_certificate_serial",
				bson.D{{Key: "certificate_serial", Value: 1}},
			),
			uniqueIndex(
				"uniq_agent_certificate_fingerprint",
				bson.D{{Key: "certificate_sha256", Value: 1}},
			),
			{
				Keys: bson.D{
					{Key: "managed_host_id", Value: 1},
					{Key: "issued_at", Value: -1},
				},
				Options: options.Index().SetName("idx_agent_identity_host"),
			},
		},
	); err != nil {
		return fmt.Errorf("create agent identity indexes: %w", err)
	}
	return nil
}

func indexManagedHostsAndTargetConnections(
	ctx context.Context,
	database *mongo.Database,
) error {
	if _, err := database.Collection("managed_hosts").Indexes().CreateMany(
		ctx,
		[]mongo.IndexModel{
			uniqueIndex(
				"uniq_managed_host_name",
				bson.D{
					{Key: "organization_id", Value: 1},
					{Key: "name_normalized", Value: 1},
				},
			),
			{
				Keys: bson.D{
					{Key: "organization_id", Value: 1},
					{Key: "status", Value: 1},
					{Key: "updated_at", Value: -1},
				},
				Options: options.Index().SetName("idx_managed_host_status"),
			},
		},
	); err != nil {
		return fmt.Errorf("create managed host indexes: %w", err)
	}
	if _, err := database.Collection("runtime_targets").Indexes().CreateOne(
		ctx,
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "managed_host_id", Value: 1},
				{Key: "project_id", Value: 1},
				{Key: "created_at", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_target_host"),
		},
	); err != nil {
		return fmt.Errorf("create runtime target host index: %w", err)
	}
	return nil
}

func addTerminalAccessAndSessions(ctx context.Context, database *mongo.Database) error {
	policies := database.Collection("terminal_access_policies")
	if _, err := policies.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}}, Options: options.Index().
			SetName("uniq_terminal_project_policy").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "scope", Value: "project"}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}}, Options: options.Index().
			SetName("uniq_terminal_organization_policy").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "scope", Value: "organization"}})},
	}); err != nil {
		return fmt.Errorf("create terminal access policy indexes: %w", err)
	}
	sessions := database.Collection("terminal_sessions")
	if _, err := sessions.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "ticket_hash", Value: 1}}, Options: options.Index().
			SetName("uniq_terminal_ticket_hash").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "ticket_hash", Value: bson.D{{Key: "$type", Value: "string"}}}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "actor_id", Value: 1}, {Key: "user_concurrency_slot", Value: 1}}, Options: options.Index().
			SetName("uniq_active_terminal_user_slot").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "active", Value: true}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "target_scope", Value: 1}, {Key: "target_concurrency_slot", Value: 1}}, Options: options.Index().
			SetName("uniq_active_terminal_target_slot").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "active", Value: true}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().
			SetName("idx_terminal_project_created")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "actor_id", Value: 1}, {Key: "created_at", Value: -1}}, Options: options.Index().
			SetName("idx_terminal_actor_created")},
		{Keys: bson.D{{Key: "active", Value: 1}, {Key: "maximum_deadline", Value: 1}, {Key: "idle_deadline", Value: 1}}, Options: options.Index().
			SetName("idx_terminal_expiry_reconciliation")},
	}); err != nil {
		return fmt.Errorf("create terminal session indexes: %w", err)
	}
	return nil
}

func indexRuntimeTargetTerminalConvergence(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("terminal_sessions").Indexes().CreateOne(
		ctx,
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "organization_id", Value: 1},
				{Key: "project_id", Value: 1},
				{Key: "runtime_target_id", Value: 1},
				{Key: "active", Value: 1},
				{Key: "created_at", Value: 1},
				{Key: "_id", Value: 1},
			},
			Options: options.Index().SetName("idx_terminal_runtime_target_active").
				SetPartialFilterExpression(bson.D{{Key: "active", Value: true}}),
		},
	)
	if err != nil {
		return fmt.Errorf("create Runtime Target terminal convergence index: %w", err)
	}
	return nil
}
