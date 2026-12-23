package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
	"github.com/owndock/owndock/internal/platform/mongotx"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const exportChunkSize = 1024 * 1024

type MongoExportRepository struct {
	jobs   *mongo.Collection
	chunks *mongo.Collection
	audits *mongo.Collection
}

func NewMongoExportRepository(database *mongo.Database) *MongoExportRepository {
	return &MongoExportRepository{jobs: database.Collection("log_export_jobs"),
		chunks: database.Collection("log_export_chunks"), audits: database.Collection("audit_events")}
}

type exportLeaseDocument struct {
	Owner     string    `bson:"owner"`
	ExpiresAt time.Time `bson:"expires_at"`
}

type exportJobDocument struct {
	ID               string              `bson:"_id"`
	OrganizationID   string              `bson:"organization_id"`
	ProjectID        string              `bson:"project_id"`
	Query            biz.Query           `bson:"query"`
	Status           biz.ExportStatus    `bson:"status"`
	FailureCode      string              `bson:"failure_code,omitempty"`
	RecordCount      int                 `bson:"record_count"`
	UncompressedSize int64               `bson:"uncompressed_size"`
	CompressedSize   int64               `bson:"compressed_size"`
	SHA256           string              `bson:"sha256,omitempty"`
	CreatedBy        string              `bson:"created_by"`
	RequestID        string              `bson:"request_id,omitempty"`
	CreatedAt        time.Time           `bson:"created_at"`
	StartedAt        *time.Time          `bson:"started_at,omitempty"`
	CompletedAt      *time.Time          `bson:"completed_at,omitempty"`
	ExpiresAt        time.Time           `bson:"expires_at"`
	Attempts         int                 `bson:"attempts"`
	NextAttemptAt    time.Time           `bson:"next_attempt_at"`
	Lease            exportLeaseDocument `bson:"lease,omitempty"`
}

type exportChunkDocument struct {
	ID             string    `bson:"_id"`
	OrganizationID string    `bson:"organization_id"`
	ExportID       string    `bson:"export_id"`
	Sequence       int       `bson:"sequence"`
	Content        []byte    `bson:"content"`
	ExpiresAt      time.Time `bson:"expires_at"`
}

func exportDocument(item biz.ExportJob) exportJobDocument {
	return exportJobDocument{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Query: item.Query, Status: item.Status, FailureCode: item.FailureCode,
		RecordCount: item.RecordCount, UncompressedSize: item.UncompressedSize,
		CompressedSize: item.CompressedSize, SHA256: item.SHA256, CreatedBy: item.CreatedBy,
		RequestID: item.RequestID, CreatedAt: item.CreatedAt, StartedAt: item.StartedAt,
		CompletedAt: item.CompletedAt, ExpiresAt: item.ExpiresAt, Attempts: item.Attempts,
		NextAttemptAt: item.CreatedAt}
}

func (d exportJobDocument) domain() biz.ExportJob {
	return biz.ExportJob{ID: d.ID, OrganizationID: d.OrganizationID, ProjectID: d.ProjectID,
		Query: d.Query, Status: d.Status, FailureCode: d.FailureCode,
		RecordCount: d.RecordCount, UncompressedSize: d.UncompressedSize,
		CompressedSize: d.CompressedSize, SHA256: d.SHA256, CreatedBy: d.CreatedBy,
		RequestID: d.RequestID, CreatedAt: d.CreatedAt, StartedAt: d.StartedAt,
		CompletedAt: d.CompletedAt, ExpiresAt: d.ExpiresAt, Attempts: d.Attempts}
}

func (r *MongoExportRepository) CreateExport(ctx context.Context, item biz.ExportJob, event sharedaudit.Event) error {
	return r.transaction(ctx, func(tx context.Context) error {
		if _, err := r.jobs.InsertOne(tx, exportDocument(item)); err != nil {
			return fmt.Errorf("insert log export job: %w", err)
		}
		return r.insertAudit(tx, event)
	})
}

func (r *MongoExportRepository) GetExport(ctx context.Context, organizationID, id string) (biz.ExportJob, error) {
	var document exportJobDocument
	err := r.jobs.FindOne(ctx, bson.D{{Key: "_id", Value: id}, {Key: "organization_id", Value: organizationID}}).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.ExportJob{}, biz.ErrExportNotFound
	}
	if err != nil {
		return biz.ExportJob{}, fmt.Errorf("find log export: %w", err)
	}
	return document.domain(), nil
}

func (r *MongoExportRepository) ListExports(ctx context.Context, organizationID string, projectIDs []string, limit int) ([]biz.ExportJob, error) {
	if len(projectIDs) == 0 {
		return []biz.ExportJob{}, nil
	}
	cursor, err := r.jobs.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID},
		{Key: "project_id", Value: bson.D{{Key: "$in", Value: projectIDs}}}},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("list log exports: %w", err)
	}
	defer cursor.Close(ctx)
	var documents []exportJobDocument
	if err := cursor.All(ctx, &documents); err != nil {
		return nil, fmt.Errorf("decode log exports: %w", err)
	}
	items := make([]biz.ExportJob, len(documents))
	for index, document := range documents {
		items[index] = document.domain()
	}
	return items, nil
}

func (r *MongoExportRepository) ClaimExport(ctx context.Context, owner string, now time.Time, lease time.Duration) (biz.ExportJob, bool, error) {
	filter := bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: bson.A{biz.ExportQueued, biz.ExportRunning}}}},
		{Key: "next_attempt_at", Value: bson.D{{Key: "$lte", Value: now}}},
		{Key: "$or", Value: bson.A{bson.D{{Key: "lease.expires_at", Value: bson.D{{Key: "$lte", Value: now}}}}, bson.D{{Key: "lease", Value: bson.D{{Key: "$exists", Value: false}}}}}},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now}}}}
	attempts := bson.D{{Key: "$cond", Value: bson.A{
		bson.D{{Key: "$eq", Value: bson.A{"$status", biz.ExportQueued}}},
		bson.D{{Key: "$add", Value: bson.A{"$attempts", 1}}}, "$attempts",
	}}}
	startedAt := bson.D{{Key: "$ifNull", Value: bson.A{"$started_at", now}}}
	update := mongo.Pipeline{bson.D{{Key: "$set", Value: bson.D{
		{Key: "status", Value: biz.ExportRunning},
		{Key: "lease", Value: exportLeaseDocument{Owner: owner, ExpiresAt: now.Add(lease)}},
		{Key: "started_at", Value: startedAt}, {Key: "attempts", Value: attempts},
	}}}}
	var document exportJobDocument
	err := r.jobs.FindOneAndUpdate(ctx, filter, update, options.FindOneAndUpdate().
		SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetReturnDocument(options.After)).Decode(&document)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return biz.ExportJob{}, false, nil
	}
	if err != nil {
		return biz.ExportJob{}, false, fmt.Errorf("claim log export: %w", err)
	}
	return document.domain(), true, nil
}

func (r *MongoExportRepository) CompleteExport(ctx context.Context, item biz.ExportJob, owner string, now time.Time, content []byte) error {
	if len(content) == 0 || len(content) > biz.MaximumExportBytes {
		return biz.ErrInvalidExport
	}
	documents := make([]any, 0, (len(content)+exportChunkSize-1)/exportChunkSize)
	for sequence, offset := 0, 0; offset < len(content); sequence, offset = sequence+1, offset+exportChunkSize {
		end := min(offset+exportChunkSize, len(content))
		documents = append(documents, exportChunkDocument{ID: fmt.Sprintf("%s:%06d", item.ID, sequence),
			OrganizationID: item.OrganizationID, ExportID: item.ID, Sequence: sequence,
			Content: append([]byte(nil), content[offset:end]...), ExpiresAt: item.ExpiresAt})
	}
	chunkFilter := bson.D{{Key: "organization_id", Value: item.OrganizationID}, {Key: "export_id", Value: item.ID}}
	return r.transaction(ctx, func(tx context.Context) error {
		jobFilter := bson.D{{Key: "_id", Value: item.ID}, {Key: "organization_id", Value: item.OrganizationID},
			{Key: "status", Value: biz.ExportRunning}, {Key: "lease.owner", Value: owner},
			{Key: "lease.expires_at", Value: bson.D{{Key: "$gt", Value: now}}}}
		if count, err := r.jobs.CountDocuments(tx, jobFilter, options.Count().SetLimit(1)); err != nil {
			return fmt.Errorf("verify log export lease: %w", err)
		} else if count != 1 {
			return biz.ErrExportNotFound
		}
		if _, err := r.chunks.DeleteMany(tx, chunkFilter); err != nil {
			return fmt.Errorf("replace log export content: %w", err)
		}
		if _, err := r.chunks.InsertMany(tx, documents); err != nil {
			return fmt.Errorf("store log export content: %w", err)
		}
		result, err := r.jobs.UpdateOne(tx, jobFilter, bson.D{{Key: "$set", Value: bson.D{
			{Key: "status", Value: biz.ExportReady}, {Key: "record_count", Value: item.RecordCount},
			{Key: "uncompressed_size", Value: item.UncompressedSize}, {Key: "compressed_size", Value: item.CompressedSize},
			{Key: "sha256", Value: item.SHA256}, {Key: "completed_at", Value: item.CompletedAt}}},
			{Key: "$unset", Value: bson.D{{Key: "lease", Value: ""}, {Key: "failure_code", Value: ""}}}})
		if err != nil {
			return fmt.Errorf("complete log export: %w", err)
		}
		if result.MatchedCount != 1 {
			return biz.ErrExportNotFound
		}
		return nil
	})
}

func (r *MongoExportRepository) FailExport(ctx context.Context, item biz.ExportJob, owner, failureCode string, now, retryAt time.Time, terminal bool) error {
	status := biz.ExportQueued
	if terminal {
		status = biz.ExportFailed
	}
	update := bson.D{{Key: "$set", Value: bson.D{{Key: "status", Value: status},
		{Key: "failure_code", Value: failureCode}, {Key: "next_attempt_at", Value: retryAt}}},
		{Key: "$unset", Value: bson.D{{Key: "lease", Value: ""}}}}
	if terminal {
		update[0].Value = append(update[0].Value.(bson.D), bson.E{Key: "completed_at", Value: now})
	}
	result, err := r.jobs.UpdateOne(ctx, bson.D{{Key: "_id", Value: item.ID}, {Key: "status", Value: biz.ExportRunning},
		{Key: "lease.owner", Value: owner}, {Key: "lease.expires_at", Value: bson.D{{Key: "$gt", Value: now}}}}, update)
	if err != nil {
		return fmt.Errorf("fail log export: %w", err)
	}
	if result.MatchedCount != 1 {
		return biz.ErrExportNotFound
	}
	return nil
}

func (r *MongoExportRepository) ReadExportContent(ctx context.Context, organizationID, id string) ([]byte, error) {
	cursor, err := r.chunks.Find(ctx, bson.D{{Key: "organization_id", Value: organizationID}, {Key: "export_id", Value: id}},
		options.Find().SetSort(bson.D{{Key: "sequence", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("read log export content: %w", err)
	}
	defer cursor.Close(ctx)
	content := make([]byte, 0)
	for cursor.Next(ctx) {
		var chunk exportChunkDocument
		if cursor.Decode(&chunk) != nil || len(content)+len(chunk.Content) > biz.MaximumExportBytes {
			return nil, biz.ErrInvalidExport
		}
		content = append(content, chunk.Content...)
	}
	if err := cursor.Err(); err != nil {
		return nil, fmt.Errorf("decode log export content: %w", err)
	}
	if len(content) == 0 {
		return nil, biz.ErrExportNotFound
	}
	return content, nil
}

func (r *MongoExportRepository) RecordExportDownload(ctx context.Context, _ biz.ExportJob, event sharedaudit.Event) error {
	return r.insertAudit(ctx, event)
}

func (r *MongoExportRepository) transaction(ctx context.Context, operation func(context.Context) error) error {
	if mongo.SessionFromContext(ctx) != nil {
		return operation(ctx)
	}
	session, err := r.jobs.Database().Client().StartSession()
	if err != nil {
		return fmt.Errorf("start log export transaction: %w", err)
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(tx context.Context) (any, error) { return nil, operation(tx) }, mongotx.Options())
	return err
}

func (r *MongoExportRepository) insertAudit(ctx context.Context, event sharedaudit.Event) error {
	_, err := r.audits.InsertOne(ctx, bson.D{{Key: "_id", Value: event.ID},
		{Key: "organization_id", Value: event.OrganizationID}, {Key: "project_id", Value: event.ProjectID},
		{Key: "actor_id", Value: event.ActorID}, {Key: "action", Value: event.Action},
		{Key: "resource_type", Value: event.ResourceType}, {Key: "resource_id", Value: event.ResourceID},
		{Key: "request_id", Value: event.RequestID}, {Key: "created_at", Value: event.CreatedAt.UTC()}})
	if err != nil {
		return fmt.Errorf("insert log export audit event: %w", err)
	}
	return nil
}
