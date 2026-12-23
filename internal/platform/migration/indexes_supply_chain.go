package migration

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func indexVulnerabilityWaivers(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("vulnerability_waivers").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}},
			Options: options.Index().SetName("idx_vulnerability_waiver_list")},
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "vulnerability_id", Value: 1}, {Key: "scope", Value: 1},
			{Key: "artifact_id", Value: 1}, {Key: "expires_at", Value: 1}, {Key: "revoked_at", Value: 1}},
			Options: options.Index().SetName("idx_vulnerability_waiver_applicability")},
	})
	if err != nil {
		return fmt.Errorf("create vulnerability waiver indexes: %w", err)
	}
	return nil
}

func indexVulnerabilityObservations(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("vulnerability_observations").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "artifact_id", Value: 1},
			{Key: "scanner", Value: 1}}, Options: options.Index().SetName("uniq_vulnerability_observation_latest").SetUnique(true)},
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "fresh_until", Value: 1},
			{Key: "highest_severity", Value: 1}}, Options: options.Index().SetName("idx_vulnerability_observation_policy")},
		{Keys: bson.D{{Key: "subject_digest", Value: 1}, {Key: "descriptor_digest", Value: 1}},
			Options: options.Index().SetName("idx_vulnerability_observation_evidence")},
	})
	if err != nil {
		return fmt.Errorf("create vulnerability observation indexes: %w", err)
	}
	return nil
}

func indexSignatureSigningProfiles(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("signature_signing_profiles").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
			{Key: "name", Value: 1}}, Options: options.Index().SetName("uniq_signature_signing_profile_name").SetUnique(true)},
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "trust_policy_id", Value: 1}},
			Options: options.Index().SetName("uniq_signature_signing_profile_policy").SetUnique(true)},
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "enabled", Value: 1},
			{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}},
			Options: options.Index().SetName("idx_signature_signing_profile_list")},
	})
	if err != nil {
		return fmt.Errorf("create signature signing profile indexes: %w", err)
	}
	return nil
}

func indexEvidenceVerifications(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("evidence_verifications").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "artifact_id", Value: 1},
			{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}},
			Options: options.Index().SetName("idx_evidence_verification_list")},
		{Keys: bson.D{{Key: "artifact_id", Value: 1}, {Key: "subject_digest", Value: 1},
			{Key: "policy_id", Value: 1}, {Key: "policy_version", Value: 1},
			{Key: "bundle_set_digest", Value: 1}},
			Options: options.Index().SetName("uniq_evidence_verification_snapshot").SetUnique(true)},
	})
	if err != nil {
		return fmt.Errorf("create evidence verification indexes: %w", err)
	}
	return nil
}

func indexSignatureTrustPolicies(ctx context.Context, database *mongo.Database) error {
	_, err := database.Collection("signature_trust_policies").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys: bson.D{{Key: "organization_id", Value: 1}, {Key: "project_id", Value: 1},
				{Key: "name", Value: 1}},
			Options: options.Index().SetName("uniq_signature_trust_policy_name").SetUnique(true),
		},
		{
			Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "enabled", Value: 1},
				{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}},
			Options: options.Index().SetName("idx_signature_trust_policy_list"),
		},
	})
	if err != nil {
		return fmt.Errorf("create signature trust policy indexes: %w", err)
	}
	return nil
}
