package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexDiagnosticJobs(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("diagnostic_jobs").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}},
			Options: options.Index().SetName("idx_diagnostic_job_list")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "route_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}},
			Options: options.Index().SetName("idx_diagnostic_job_route_list")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetName("ttl_diagnostic_job_expiry").SetExpireAfterSeconds(0)},
	})
	if err != nil {
		return fmt.Errorf("create diagnostic job indexes: %w", err)
	}
	return nil
}

func indexServiceLevelObjectives(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("service_level_objectives").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_slo_project_name", bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1}}),
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}, Options: options.Index().SetName("idx_slo_project_created")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "application_id", Value: 1}, {Key: "environment_id", Value: 1}, {Key: "enabled", Value: 1}}, Options: options.Index().SetName("idx_slo_scope_enabled")},
	})
	if err != nil {
		return fmt.Errorf("create service level objective indexes: %w", err)
	}
	return nil
}

func indexAuditEventSearch(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("audit_events").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_audit_cursor")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "actor_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_audit_actor_cursor")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "action", Value: 1}, {Key: "resource_type", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_audit_action_cursor")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "resource_type", Value: 1}, {Key: "resource_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_audit_resource_cursor")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "request_id", Value: 1}, {Key: "created_at", Value: -1}}, Options: options.Index().SetName("idx_audit_request")},
	})
	if err != nil {
		return fmt.Errorf("create audit event search indexes: %w", err)
	}
	return nil
}

func indexAlertRulesAndIncidents(ctx context.Context, database *mongo.Database) error {
	if _, err := database.Collection("alert_rules").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_alert_rule_name", bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1}}),
		{Keys: bson.D{{Key: "enabled", Value: 1}, {Key: "updated_at", Value: 1}, {Key: "_id", Value: 1}}, Options: options.Index().SetName("idx_alert_rule_evaluation")},
	}); err != nil {
		return fmt.Errorf("create alert rule indexes: %w", err)
	}
	if _, err := database.Collection("alert_incidents").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "rule_id", Value: 1}}, Options: options.Index().SetName("uniq_active_alert_incident_rule").SetUnique(true).SetPartialFilterExpression(bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: bson.A{"open", "acknowledged", "silenced"}}}}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "status", Value: 1}, {Key: "severity", Value: 1}, {Key: "updated_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_alert_incident_scope_updated")},
	}); err != nil {
		return fmt.Errorf("create alert incident indexes: %w", err)
	}
	if _, err := database.Collection("alert_maintenance_windows").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "starts_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_alert_maintenance_window_list")},
		{Keys: bson.D{{Key: "enabled", Value: 1}, {Key: "starts_at", Value: 1}, {Key: "ends_at", Value: 1}}, Options: options.Index().SetName("idx_alert_maintenance_window_active")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("ttl_alert_maintenance_window_expiry").SetExpireAfterSeconds(0)},
	}); err != nil {
		return fmt.Errorf("create alert maintenance window indexes: %w", err)
	}
	if _, err := database.Collection("alert_notification_channels").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_alert_notification_channel_name", bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "name_normalized", Value: 1}}),
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "enabled", Value: 1}, {Key: "created_at", Value: 1}}, Options: options.Index().SetName("idx_alert_notification_channel_enabled")},
	}); err != nil {
		return fmt.Errorf("create alert notification channel indexes: %w", err)
	}
	if _, err := database.Collection("alert_notification_events").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "status", Value: 1}, {Key: "next_attempt_at", Value: 1}, {Key: "lease_until", Value: 1}, {Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}, Options: options.Index().SetName("idx_alert_notification_event_queue")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("ttl_alert_notification_event_expiry").SetExpireAfterSeconds(0)},
	}); err != nil {
		return fmt.Errorf("create alert notification event indexes: %w", err)
	}
	if _, err := database.Collection("alert_notification_deliveries").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "incident_id", Value: 1}, {Key: "updated_at", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_alert_notification_delivery_incident")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("ttl_alert_notification_delivery_expiry").SetExpireAfterSeconds(0)},
	}); err != nil {
		return fmt.Errorf("create alert notification delivery indexes: %w", err)
	}
	return nil
}
