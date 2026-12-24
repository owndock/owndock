package data

import (
	"context"
	"errors"
	"fmt"
	"github.com/owndock/owndock/internal/platform/mongopage"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/slo/biz"
	"github.com/owndock/owndock/internal/platform/mongotx"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoRepository struct {
	objectives *mongo.Collection
	audits     *mongo.Collection
}

func NewMongoRepository(database *mongo.Database) *MongoRepository {
	return &MongoRepository{objectives: database.Collection("service_level_objectives"), audits: database.Collection("audit_events")}
}

type objectiveDocument struct {
	ID                 string        `bson:"_id"`
	OrganizationID     string        `bson:"organization_id"`
	ProjectID          string        `bson:"project_id"`
	Name               string        `bson:"name"`
	NameNormalized     string        `bson:"name_normalized"`
	Description        string        `bson:"description,omitempty"`
	Enabled            bool          `bson:"enabled"`
	Indicator          biz.Indicator `bson:"indicator,omitempty"`
	LatencyThresholdMS uint64        `bson:"latency_threshold_ms,omitempty"`
	ObjectivePercent   float64       `bson:"objective_percent"`
	Window             biz.Window    `bson:"window"`
	ApplicationID      string        `bson:"application_id"`
	EnvironmentID      string        `bson:"environment_id,omitempty"`
	Version            uint64        `bson:"version"`
	CreatedBy          string        `bson:"created_by"`
	UpdatedBy          string        `bson:"updated_by"`
	CreatedAt          time.Time     `bson:"created_at"`
	UpdatedAt          time.Time     `bson:"updated_at"`
}

func documentFromDomain(item biz.Objective) objectiveDocument {
	return objectiveDocument{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, NameNormalized: strings.ToLower(item.Name), Description: item.Description, Enabled: item.Enabled,
		Indicator: item.Indicator, LatencyThresholdMS: item.LatencyThresholdMS,
		ObjectivePercent: item.ObjectivePercent, Window: item.Window, ApplicationID: item.ApplicationID,
		EnvironmentID: item.EnvironmentID, Version: item.Version, CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
}

func (d objectiveDocument) domain() biz.Objective {
	return biz.Objective{ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		Name: d.Name, Description: d.Description, Enabled: d.Enabled, Indicator: d.Indicator,
		LatencyThresholdMS: d.LatencyThresholdMS, ObjectivePercent: d.ObjectivePercent,
		Window: d.Window, ApplicationID: d.ApplicationID, EnvironmentID: d.EnvironmentID, Version: d.Version,
		CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

func (r *MongoRepository) Create(ctx context.Context, item biz.Objective, event sharedaudit.Event) (biz.Objective, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		count, err := r.objectives.CountDocuments(tx, bson.D{{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID}})
		if err != nil {
			return fmt.Errorf("count service level objectives: %w", err)
		}
		if count >= biz.MaximumSLOsPerProject {
			return biz.ErrInvalidSLO
		}
		if _, err := r.objectives.InsertOne(tx, documentFromDomain(item)); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return biz.ErrConflict
			}
			return fmt.Errorf("insert service level objective: %w", err)
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) Save(ctx context.Context, item biz.Objective, expectedVersion uint64, event sharedaudit.Event) (biz.Objective, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		result, err := r.objectives.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID},
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "version", Value: expectedVersion}}, documentFromDomain(item))
		if mongo.IsDuplicateKeyError(err) {
			return biz.ErrConflict
		}
		if err != nil {
			return fmt.Errorf("save service level objective: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrConflict
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) List(ctx context.Context, organizationID, projectID string) ([]biz.Objective, error) {
	cursor, err := mongopage.Find(ctx, r.objectives, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(biz.MaximumSLOsPerProject+1), "name")
	if err != nil {
		return nil, fmt.Errorf("find service level objectives: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []objectiveDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode service level objectives: %w", err)
	}
	if len(documents) > biz.MaximumSLOsPerProject {
		return nil, biz.ErrInvalidSLO
	}
	items := make([]biz.Objective, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) Get(ctx context.Context, organizationID, projectID, objectiveID string) (biz.Objective, error) {
	var document objectiveDocument
	err := r.objectives.FindOne(ctx, bson.D{{Key: "_id", Value: objectiveID}, {Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Objective{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Objective{}, fmt.Errorf("find service level objective: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) transaction(ctx context.Context, operation func(context.Context) error) error {
	if mongo.SessionFromContext(ctx) != nil {
		return operation(ctx)
	}
	session, err := r.objectives.Database().Client().StartSession()
	if err != nil {
		return fmt.Errorf("start service level objective transaction: %w", err)
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) { return nil, operation(tx) }, mongotx.Options())
	return err
}

func (r *MongoRepository) insertAudit(ctx context.Context, event sharedaudit.Event) error {
	_, err := r.audits.InsertOne(ctx, bson.D{{Key: "_id", Value: event.ID}, {Key: "organization_id", Value: event.OrganizationID},
		{Key: "project_id", Value: event.ProjectID}, {Key: "actor_id", Value: event.ActorID}, {Key: "action", Value: event.Action},
		{Key: "resource_type", Value: event.ResourceType}, {Key: "resource_id", Value: event.ResourceID},
		{Key: "request_id", Value: event.RequestID}, {Key: "created_at", Value: event.CreatedAt.UTC()}})
	if err != nil {
		return fmt.Errorf("insert service level objective audit event: %w", err)
	}
	return nil
}
