package data

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoRepository struct {
	grants     *mongo.Collection
	candidates *mongo.Collection
}

func NewMongoRepository(database *mongo.Database) *MongoRepository {
	return &MongoRepository{
		grants:     database.Collection("internal_registry_grants"),
		candidates: database.Collection("internal_registry_image_candidates"),
	}
}

func (r *MongoRepository) Create(ctx context.Context, grant biz.Grant) error {
	_, err := r.grants.InsertOne(ctx, grantDocumentFromDomain(grant))
	if err != nil {
		return fmt.Errorf("insert internal registry grant: %w", err)
	}
	return nil
}

func (r *MongoRepository) GetByUsername(ctx context.Context, username string) (biz.Grant, error) {
	var document grantDocument
	err := r.grants.FindOne(ctx, bson.D{{Key: "username", Value: username}}).Decode(&document)
	if err == mongo.ErrNoDocuments {
		return biz.Grant{}, biz.ErrInvalidCredentials
	}
	if err != nil {
		return biz.Grant{}, fmt.Errorf("find internal registry grant: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) CreateImageCandidate(ctx context.Context, candidate biz.ImageCandidate) error {
	_, err := r.candidates.InsertOne(ctx, imageCandidateDocumentFromDomain(candidate))
	if mongo.IsDuplicateKeyError(err) {
		return biz.ErrDuplicateEvent
	}
	if err != nil {
		return fmt.Errorf("insert internal registry image candidate: %w", err)
	}
	return nil
}

func (r *MongoRepository) GetImageCandidate(ctx context.Context, eventID string) (biz.ImageCandidate, error) {
	var document imageCandidateDocument
	err := r.candidates.FindOne(ctx, bson.D{{Key: "_id", Value: eventID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.ImageCandidate{}, biz.ErrInvalidRequest
	}
	if err != nil {
		return biz.ImageCandidate{}, fmt.Errorf("find internal registry image candidate: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) ListImageCandidates(ctx context.Context, projectID string, limit int64) ([]biz.ImageCandidate, error) {
	cursor, err := r.candidates.Find(ctx, bson.D{{Key: "project_id", Value: projectID}},
		options.Find().SetSort(bson.D{{Key: "pushed_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("list internal registry image candidates: %w", err)
	}
	defer func() { _ = cursor.Close(ctx) }()
	var documents []imageCandidateDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode internal registry image candidates: %w", err)
	}
	result := make([]biz.ImageCandidate, len(documents))
	for index, document := range documents {
		result[index] = document.domain()
	}
	return result, nil
}

func (r *MongoRepository) ClaimImageCandidate(ctx context.Context, eventID, applicationID, artifactID string, importedAt time.Time) error {
	result, err := r.candidates.UpdateOne(ctx,
		bson.D{{Key: "_id", Value: eventID}, {Key: "artifact_id", Value: bson.D{{Key: "$in", Value: bson.A{"", nil}}}}},
		bson.D{{Key: "$set", Value: bson.D{
			{Key: "application_id", Value: applicationID}, {Key: "artifact_id", Value: artifactID},
			{Key: "imported_at", Value: bson.NewDateTimeFromTime(importedAt)},
		}}})
	if err != nil {
		return fmt.Errorf("claim internal registry image candidate: %w", err)
	}
	if result.MatchedCount == 0 {
		return biz.ErrDuplicateEvent
	}
	return nil
}

type grantDocument struct {
	ID             string        `bson:"_id"`
	OrganizationID string        `bson:"organization_id"`
	ProjectID      string        `bson:"project_id"`
	ActorID        string        `bson:"actor_id"`
	Username       string        `bson:"username"`
	PasswordHash   string        `bson:"password_hash"`
	Repository     string        `bson:"repository"`
	ProjectScope   bool          `bson:"project_scope,omitempty"`
	Actions        []string      `bson:"actions"`
	CreatedAt      bson.DateTime `bson:"created_at"`
	ExpiresAt      bson.DateTime `bson:"expires_at"`
}

func grantDocumentFromDomain(grant biz.Grant) grantDocument {
	return grantDocument{
		ID: grant.ID, OrganizationID: grant.OrganizationID, ProjectID: grant.ProjectID,
		ActorID: grant.ActorID, Username: grant.Username, PasswordHash: grant.PasswordHash,
		Repository: grant.Repository, ProjectScope: grant.ProjectScope, Actions: append([]string{}, grant.Actions...),
		CreatedAt: bson.NewDateTimeFromTime(grant.CreatedAt), ExpiresAt: bson.NewDateTimeFromTime(grant.ExpiresAt),
	}
}

func (d grantDocument) domain() biz.Grant {
	return biz.Grant{
		ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		ActorID: d.ActorID, Username: d.Username, PasswordHash: d.PasswordHash,
		Repository: d.Repository, ProjectScope: d.ProjectScope, Actions: append([]string{}, d.Actions...),
		CreatedAt: d.CreatedAt.Time(), ExpiresAt: d.ExpiresAt.Time(),
	}
}

type imageCandidateDocument struct {
	TagRemoved     bool           `bson:"tag_removed,omitempty"`
	EventID        string         `bson:"_id"`
	OrganizationID string         `bson:"organization_id"`
	ProjectID      string         `bson:"project_id"`
	Repository     string         `bson:"repository"`
	Digest         string         `bson:"digest"`
	MediaType      string         `bson:"media_type"`
	Tag            string         `bson:"tag,omitempty"`
	Size           int64          `bson:"size"`
	PushedBy       string         `bson:"pushed_by,omitempty"`
	PushedAt       bson.DateTime  `bson:"pushed_at"`
	ReceivedAt     bson.DateTime  `bson:"received_at"`
	ArtifactID     string         `bson:"artifact_id,omitempty"`
	ApplicationID  string         `bson:"application_id,omitempty"`
	ImportedAt     *bson.DateTime `bson:"imported_at,omitempty"`
}

func imageCandidateDocumentFromDomain(candidate biz.ImageCandidate) imageCandidateDocument {
	document := imageCandidateDocument{
		EventID: candidate.EventID, OrganizationID: candidate.OrganizationID, ProjectID: candidate.ProjectID,
		Repository: candidate.Repository, Digest: candidate.Digest, MediaType: candidate.MediaType,
		Tag: candidate.Tag, Size: candidate.Size, PushedBy: candidate.PushedBy,
		PushedAt:   bson.NewDateTimeFromTime(candidate.PushedAt),
		ReceivedAt: bson.NewDateTimeFromTime(candidate.ReceivedAt),
		ArtifactID: candidate.ArtifactID, ApplicationID: candidate.ApplicationID,
	}
	if !candidate.ImportedAt.IsZero() {
		value := bson.NewDateTimeFromTime(candidate.ImportedAt)
		document.ImportedAt = &value
	}
	return document
}

func (d imageCandidateDocument) domain() biz.ImageCandidate {
	item := biz.ImageCandidate{TagRemoved: d.TagRemoved,
		EventID: d.EventID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID, Repository: d.Repository,
		Digest: d.Digest, MediaType: d.MediaType, Tag: d.Tag, Size: d.Size,
		PushedBy: d.PushedBy, PushedAt: d.PushedAt.Time(), ReceivedAt: d.ReceivedAt.Time(),
		ArtifactID: d.ArtifactID, ApplicationID: d.ApplicationID,
	}
	if d.ImportedAt != nil {
		item.ImportedAt = d.ImportedAt.Time()
	}
	return item
}

var _ biz.Repository = (*MongoRepository)(nil)

func (r *MongoRepository) Referenced(ctx context.Context, project, repo, digest string) (bool, error) {
	for _, q := range []struct {
		collection *mongo.Collection
		filter     bson.M
	}{
		{r.candidates, bson.M{"project_id": project, "repository": repo, "digest": strings.SplitN(digest, "@", 2)[1], "artifact_id": bson.M{"$gt": ""}}},
		{r.candidates.Database().Collection("artifacts"), bson.M{"project_id": project, "image_digest": digest}},
	} {
		err := q.collection.FindOne(ctx, q.filter, options.FindOne().SetProjection(bson.M{"_id": 1})).Err()
		if errors.Is(err, mongo.ErrNoDocuments) {
			continue
		}
		return err == nil, err
	}
	return false, nil
}
func (r *MongoRepository) MarkRemoved(ctx context.Context, v biz.ImageCandidate) error {
	res, err := r.candidates.UpdateOne(ctx, bson.M{"_id": v.EventID, "project_id": v.ProjectID, "digest": v.Digest, "tag": v.Tag}, bson.M{"$set": bson.M{"tag_removed": true}})
	if err != nil {
		return err
	}
	if res.MatchedCount != 1 {
		return biz.ErrImageNotFound
	}
	return nil
}
