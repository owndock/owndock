package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func createRuntimeInventoryViewIndexes(
	ctx context.Context,
	database *mongo.Database,
) error {
	projectKeys := bson.D{
		{Key: "organization_id", Value: 1},
		{Key: "project_id", Value: 1},
		{Key: "managed", Value: 1},
		{Key: "runtime_target_id", Value: 1},
		{Key: "kind", Value: 1},
		{Key: "name", Value: 1},
		{Key: "runtime_id", Value: 1},
		{Key: "presence", Value: 1},
	}
	hostKeys := bson.D{
		{Key: "organization_id", Value: 1},
		{Key: "managed_host_id", Value: 1},
		{Key: "runtime_target_id", Value: 1},
		{Key: "kind", Value: 1},
		{Key: "name", Value: 1},
		{Key: "runtime_id", Value: 1},
		{Key: "presence", Value: 1},
	}
	summaryKeys := bson.D{
		{Key: "organization_id", Value: 1},
		{Key: "project_id", Value: 1},
		{Key: "managed", Value: 1},
		{Key: "kind", Value: 1},
		{Key: "presence", Value: 1},
		{Key: "container.state", Value: 1},
		{Key: "container.health", Value: 1},
	}
	_, err := database.Collection("runtime_inventory_current").
		Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    projectKeys,
			Options: options.Index().SetName("idx_runtime_inventory_project_view"),
		},
		{
			Keys:    hostKeys,
			Options: options.Index().SetName("idx_runtime_inventory_host_view"),
		},
		{
			Keys:    summaryKeys,
			Options: options.Index().SetName("idx_runtime_inventory_organization_summary"),
		},
	})
	if err != nil {
		return fmt.Errorf("create runtime inventory view indexes: %w", err)
	}
	return nil
}

func scheduleRuntimeInventoryEvents(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("runtime_inventory_schedule").
		Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "event_next_poll_at", Value: 1},
			{Key: "event_lease_expires_at", Value: 1},
			{Key: "_id", Value: 1},
		},
		Options: options.Index().SetName("idx_runtime_inventory_event_schedule_due"),
	})
	if err != nil {
		return fmt.Errorf("create runtime inventory event schedule index: %w", err)
	}
	return nil
}

func scheduleRuntimeInventory(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("runtime_inventory_schedule").
		Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys: bson.D{
				{Key: "next_due_at", Value: 1},
				{Key: "lease_expires_at", Value: 1},
				{Key: "_id", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_inventory_schedule_due"),
		},
		{
			Keys: bson.D{
				{Key: "organization_id", Value: 1},
				{Key: "managed_host_id", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_inventory_schedule_host"),
		},
	})
	if err != nil {
		return fmt.Errorf("create runtime inventory schedule indexes: %w", err)
	}
	return nil
}

func indexRuntimeInventory(
	ctx context.Context,
	database *mongo.Database,
) error {
	if _, err := database.Collection("runtime_inventory_observations").
		Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys: bson.D{
				{Key: "runtime_target_id", Value: 1},
				{Key: "status", Value: 1},
				{Key: "started_at", Value: -1},
			},
			Options: options.Index().SetName("idx_runtime_inventory_observation_target"),
		},
		{
			Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().
				SetName("ttl_runtime_inventory_observations").
				SetExpireAfterSeconds(0),
		},
	}); err != nil {
		return fmt.Errorf("create runtime inventory observation indexes: %w", err)
	}
	if _, err := database.Collection("runtime_inventory_chunks").
		Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex(
			"uniq_runtime_inventory_chunk",
			bson.D{
				{Key: "observation_id", Value: 1},
				{Key: "index", Value: 1},
			},
		),
		{
			Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().
				SetName("ttl_runtime_inventory_chunks").
				SetExpireAfterSeconds(0),
		},
	}); err != nil {
		return fmt.Errorf("create runtime inventory chunk indexes: %w", err)
	}
	if _, err := database.Collection("runtime_inventory_resources").
		Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex(
			"uniq_runtime_inventory_resource",
			bson.D{
				{Key: "runtime_target_id", Value: 1},
				{Key: "observation_id", Value: 1},
				{Key: "kind", Value: 1},
				{Key: "runtime_id", Value: 1},
			},
		),
		{
			Keys: bson.D{
				{Key: "observation_id", Value: 1},
				{Key: "organization_id", Value: 1},
				{Key: "runtime_target_id", Value: 1},
				{Key: "kind", Value: 1},
				{Key: "name", Value: 1},
				{Key: "runtime_id", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_inventory_current"),
		},
		{
			Keys: bson.D{
				{Key: "organization_id", Value: 1},
				{Key: "project_id", Value: 1},
				{Key: "managed", Value: 1},
				{Key: "kind", Value: 1},
			},
			Options: options.Index().SetName("idx_runtime_inventory_project"),
		},
		{
			Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().
				SetName("ttl_runtime_inventory_resources").
				SetExpireAfterSeconds(0),
		},
	}); err != nil {
		return fmt.Errorf("create runtime inventory resource indexes: %w", err)
	}
	if _, err := database.Collection("runtime_inventory_heads").
		Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "organization_id", Value: 1},
			{Key: "runtime_target_id", Value: 1},
		},
		Options: options.Index().
			SetName("uniq_runtime_inventory_head").
			SetUnique(true),
	}); err != nil {
		return fmt.Errorf("create runtime inventory head index: %w", err)
	}
	if _, err := database.Collection("runtime_inventory_counters").
		Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{
			{Key: "organization_id", Value: 1},
			{Key: "runtime_target_id", Value: 1},
		},
		Options: options.Index().
			SetName("uniq_runtime_inventory_counter").
			SetUnique(true),
	}); err != nil {
		return fmt.Errorf("create runtime inventory counter index: %w", err)
	}
	return nil
}
