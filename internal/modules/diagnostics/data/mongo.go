package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/diagnostics/biz"
	"github.com/owndock/owndock/internal/platform/mongotx"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoRepository struct {
	jobs   *mongo.Collection
	audits *mongo.Collection
}

func NewMongoRepository(database *mongo.Database) *MongoRepository {
	return &MongoRepository{jobs: database.Collection("diagnostic_jobs"), audits: database.Collection("audit_events")}
}

type stepDocument struct {
	Name                 string                             `bson:"name"`
	Status               agentprotocol.DiagnosticStepStatus `bson:"status"`
	DurationMilliseconds int64                              `bson:"duration_milliseconds"`
	ErrorCode            string                             `bson:"error_code,omitempty"`
	HTTPStatus           int                                `bson:"http_status,omitempty"`
	TLSVersion           string                             `bson:"tls_version,omitempty"`
	CertificateNotAfter  time.Time                          `bson:"certificate_not_after,omitempty"`
}

type jobDocument struct {
	ID                string         `bson:"_id"`
	OrganizationID    string         `bson:"organization_id"`
	ProjectID         string         `bson:"project_id"`
	RouteID           string         `bson:"route_id"`
	ApplicationID     string         `bson:"application_id"`
	EnvironmentID     string         `bson:"environment_id"`
	RuntimeTargetID   string         `bson:"runtime_target_id"`
	ManagedHostID     string         `bson:"managed_host_id"`
	Hostname          string         `bson:"hostname"`
	Port              uint16         `bson:"port"`
	UseTLS            bool           `bson:"use_tls"`
	Status            biz.Status     `bson:"status"`
	FailureCode       string         `bson:"failure_code,omitempty"`
	ResolvedAddresses []string       `bson:"resolved_addresses"`
	Steps             []stepDocument `bson:"steps"`
	CreatedBy         string         `bson:"created_by"`
	CreatedAt         time.Time      `bson:"created_at"`
	CompletedAt       *time.Time     `bson:"completed_at,omitempty"`
	ExpiresAt         time.Time      `bson:"expires_at"`
}

func documentFromJob(item biz.Job) jobDocument {
	steps := make([]stepDocument, len(item.Steps))
	for index, step := range item.Steps {
		steps[index] = stepDocument{Name: step.Name, Status: step.Status,
			DurationMilliseconds: step.DurationMilliseconds, ErrorCode: step.ErrorCode,
			HTTPStatus: step.HTTPStatus, TLSVersion: step.TLSVersion,
			CertificateNotAfter: step.CertificateNotAfter}
	}
	return jobDocument{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		RouteID: item.RouteID, ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID,
		RuntimeTargetID: item.RuntimeTargetID, ManagedHostID: item.ManagedHostID,
		Hostname: item.Hostname, Port: item.Port, UseTLS: item.UseTLS, Status: item.Status,
		FailureCode: item.FailureCode, ResolvedAddresses: append([]string(nil), item.ResolvedAddresses...),
		Steps: steps, CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt, CompletedAt: item.CompletedAt,
		ExpiresAt: item.ExpiresAt}
}

func (d jobDocument) domain() biz.Job {
	steps := make([]agentprotocol.DiagnosticStep, len(d.Steps))
	for index, step := range d.Steps {
		steps[index] = agentprotocol.DiagnosticStep{Name: step.Name, Status: step.Status,
			DurationMilliseconds: step.DurationMilliseconds, ErrorCode: step.ErrorCode,
			HTTPStatus: step.HTTPStatus, TLSVersion: step.TLSVersion,
			CertificateNotAfter: step.CertificateNotAfter}
	}
	return biz.Job{ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		RouteID: d.RouteID, ApplicationID: d.ApplicationID, EnvironmentID: d.EnvironmentID,
		RuntimeTargetID: d.RuntimeTargetID, ManagedHostID: d.ManagedHostID, Hostname: d.Hostname,
		Port: d.Port, UseTLS: d.UseTLS, Status: d.Status, FailureCode: d.FailureCode,
		ResolvedAddresses: append([]string(nil), d.ResolvedAddresses...), Steps: steps,
		CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt, CompletedAt: d.CompletedAt, ExpiresAt: d.ExpiresAt}
}

func (r *MongoRepository) Create(ctx context.Context, item biz.Job, event sharedaudit.Event) (biz.Job, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		if _, err := r.jobs.InsertOne(tx, documentFromJob(item)); err != nil {
			return fmt.Errorf("insert diagnostic job: %w", err)
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) Complete(ctx context.Context, item biz.Job, event sharedaudit.Event) (biz.Job, error) {
	err := r.transaction(ctx, func(tx context.Context) error {
		document := documentFromJob(item)
		result, err := r.jobs.ReplaceOne(tx, bson.D{{Key: "_id", Value: item.ID},
			{Key: "organization_id", Value: item.OrganizationID}, {Key: "project_id", Value: item.ProjectID},
			{Key: "status", Value: biz.StatusRunning}}, document)
		if err != nil {
			return fmt.Errorf("complete diagnostic job: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrNotFound
		}
		return r.insertAudit(tx, event)
	})
	return item, err
}

func (r *MongoRepository) Get(ctx context.Context, organizationID, projectID, jobID string) (biz.Job, error) {
	var document jobDocument
	err := r.jobs.FindOne(ctx, bson.D{{Key: "_id", Value: jobID},
		{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.Job{}, biz.ErrNotFound
	}
	if err != nil {
		return biz.Job{}, fmt.Errorf("find diagnostic job: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoRepository) List(ctx context.Context, organizationID, projectID, routeID string, limit int) ([]biz.Job, error) {
	filter := bson.D{{Key: "organization_id", Value: organizationID}, {Key: "project_id", Value: projectID}}
	if routeID != "" {
		filter = append(filter, bson.E{Key: "route_id", Value: routeID})
	}
	cursor, err := r.jobs.Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("list diagnostic jobs: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []jobDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode diagnostic jobs: %w", err)
	}
	items := make([]biz.Job, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoRepository) transaction(ctx context.Context, operation func(context.Context) error) error {
	if mongo.SessionFromContext(ctx) != nil {
		return operation(ctx)
	}
	session, err := r.jobs.Database().Client().StartSession()
	if err != nil {
		return fmt.Errorf("start diagnostic transaction: %w", err)
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) { return nil, operation(tx) }, mongotx.Options())
	return err
}

func (r *MongoRepository) insertAudit(ctx context.Context, event sharedaudit.Event) error {
	_, err := r.audits.InsertOne(ctx, bson.D{{Key: "_id", Value: event.ID},
		{Key: "organization_id", Value: event.OrganizationID}, {Key: "project_id", Value: event.ProjectID},
		{Key: "actor_id", Value: event.ActorID}, {Key: "action", Value: event.Action},
		{Key: "resource_type", Value: event.ResourceType}, {Key: "resource_id", Value: event.ResourceID},
		{Key: "request_id", Value: event.RequestID}, {Key: "created_at", Value: event.CreatedAt.UTC()}})
	if err != nil {
		return fmt.Errorf("insert diagnostic audit event: %w", err)
	}
	return nil
}
