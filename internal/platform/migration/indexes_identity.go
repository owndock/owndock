package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexOIDCLogin(ctx context.Context, database *mongo.Database) error {
	if _, err := database.Collection("oidc_identities").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "issuer", Value: 1}, {Key: "subject", Value: 1}},
			Options: options.Index().SetName("uniq_oidc_issuer_subject").SetUnique(true)},
		{Keys: bson.D{{Key: "issuer", Value: 1}, {Key: "user_id", Value: 1}},
			Options: options.Index().SetName("uniq_oidc_issuer_user").SetUnique(true)},
	}); err != nil {
		return fmt.Errorf("create OIDC identity indexes: %w", err)
	}
	if _, err := database.Collection("oidc_login_exchanges").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().
			SetName("uniq_oidc_exchange_token").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "token_hash", Value: bson.D{{Key: "$type", Value: "string"}}}})},
		{Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetName("ttl_oidc_exchange_expiry").SetExpireAfterSeconds(0)},
	}); err != nil {
		return fmt.Errorf("create OIDC login exchange indexes: %w", err)
	}
	return nil
}

func addProjectMembers(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("project_members").Indexes().CreateMany(ctx, []mongo.IndexModel{
		uniqueIndex("uniq_project_member_user", bson.D{{Key: "project_id", Value: 1}, {Key: "user_id", Value: 1}}),
		uniqueIndex("uniq_project_member_email", bson.D{{Key: "project_id", Value: 1}, {Key: "email", Value: 1}}),
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "user_id", Value: 1}, {Key: "project_id", Value: 1}},
			Options: options.Index().SetName("idx_project_member_user_projects")},
	})
	if err != nil {
		return fmt.Errorf("create project member indexes: %w", err)
	}
	return nil
}

func addUserInvitations(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("user_invitations").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().
			SetName("uniq_user_invitation_token_hash").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "token_hash", Value: bson.D{{Key: "$type", Value: "string"}}}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "created_at", Value: -1}, {Key: "_id", Value: -1}},
			Options: options.Index().SetName("idx_user_invitation_organization_created")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().
			SetName("ttl_active_user_invitation").SetExpireAfterSeconds(0).
			SetPartialFilterExpression(bson.D{{Key: "status", Value: "active"}})},
	})
	if err != nil {
		return fmt.Errorf("create user invitation indexes: %w", err)
	}
	return nil
}

func indexPasswordResets(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("password_resets").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().
			SetName("uniq_password_reset_token_hash").SetUnique(true).
			SetPartialFilterExpression(bson.D{{Key: "token_hash", Value: bson.D{{Key: "$type", Value: "string"}}}})},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "user_id", Value: 1}, {Key: "status", Value: 1}},
			Options: options.Index().SetName("idx_password_reset_user_status")},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().
			SetName("ttl_password_reset").SetExpireAfterSeconds(0)},
	})
	if err != nil {
		return fmt.Errorf("create password reset indexes: %w", err)
	}
	return nil
}

func indexLoginAttemptExpiry(
	ctx context.Context,
	database *mongo.Database,
) error {
	_, err := database.Collection("login_attempts").Indexes().CreateOne(
		ctx,
		mongo.IndexModel{
			Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().
				SetName("ttl_login_attempt_expiry").
				SetExpireAfterSeconds(0),
		},
	)
	if err != nil {
		return fmt.Errorf("create login attempt expiry index: %w", err)
	}
	return nil
}

func addIngressRateLimits(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("ingress_rate_limits").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "expires_at", Value: 1}},
		Options: options.Index().SetName("ttl_ingress_rate_limit").SetExpireAfterSeconds(0),
	})
	if err != nil {
		return fmt.Errorf("create ingress rate limit index: %w", err)
	}
	return nil
}

func backfillOrganizationSettings(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("organizations").UpdateMany(ctx, bson.D{}, mongo.Pipeline{
		bson.D{{Key: "$set", Value: bson.D{
			{Key: "version", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$version", 1}}}},
			{Key: "updated_at", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$updated_at", "$created_at"}}}},
		}}},
	})
	if err != nil {
		return fmt.Errorf("backfill organization settings: %w", err)
	}
	return nil
}
