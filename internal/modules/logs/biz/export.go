package biz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrExportNotFound = errors.New("log export was not found")
	ErrInvalidExport  = errors.New("log export is invalid")
)

const (
	MaximumExportRecords = 10_000
	MaximumExportBytes   = 16 * 1024 * 1024
	MaximumExportList    = 50
	ExportRetention      = 24 * time.Hour
)

type ExportStatus string

const (
	ExportQueued  ExportStatus = "queued"
	ExportRunning ExportStatus = "running"
	ExportReady   ExportStatus = "ready"
	ExportFailed  ExportStatus = "failed"
)

type ExportJob struct {
	ID               string
	OrganizationID   string
	ProjectID        string
	Query            Query
	Status           ExportStatus
	FailureCode      string
	RecordCount      int
	UncompressedSize int64
	CompressedSize   int64
	SHA256           string
	CreatedBy        string
	RequestID        string
	CreatedAt        time.Time
	StartedAt        *time.Time
	CompletedAt      *time.Time
	ExpiresAt        time.Time
	Attempts         int
}

type ExportRepository interface {
	CreateExport(context.Context, ExportJob, sharedaudit.Event) error
	GetExport(context.Context, string, string) (ExportJob, error)
	ListExports(context.Context, string, []string, int) ([]ExportJob, error)
	RecordExportDownload(context.Context, ExportJob, sharedaudit.Event) error
	ReadExportContent(context.Context, string, string) ([]byte, error)
}

type ExportUseCase struct {
	repository ExportRepository
	newID      func() (string, error)
	now        func() time.Time
	retention  time.Duration
}

func NewExportUseCase(repository ExportRepository, newID func() (string, error), now func() time.Time, retention time.Duration) (*ExportUseCase, error) {
	if repository == nil || newID == nil || retention < time.Hour || retention > 90*24*time.Hour {
		return nil, ErrInvalidExport
	}
	if now == nil {
		now = time.Now
	}
	return &ExportUseCase{repository: repository, newID: newID, now: now, retention: retention}, nil
}

func (u *ExportUseCase) Create(ctx context.Context, principal security.Principal, allowedProjects []string, query Query, requestID string) (ExportJob, error) {
	if err := principal.Require(security.PermissionLogExport); err != nil {
		return ExportJob{}, err
	}
	now := u.now().UTC()
	query.ProjectID = strings.TrimSpace(query.ProjectID)
	query.Limit = MaximumLimit
	query.Before, query.BeforeEventID = time.Time{}, ""
	if query.ProjectID == "" || !slices.Contains(allowedProjects, query.ProjectID) {
		return ExportJob{}, security.ErrForbidden
	}
	if query.Validate(now, u.retention) != nil {
		return ExportJob{}, ErrInvalidExport
	}
	id, err := u.newID()
	if err != nil {
		return ExportJob{}, err
	}
	job := ExportJob{ID: id, OrganizationID: principal.OrganizationID, ProjectID: query.ProjectID,
		Query: query, Status: ExportQueued, CreatedBy: principal.UserID, RequestID: requestID,
		CreatedAt: now, ExpiresAt: now.Add(ExportRetention)}
	auditID, err := u.newID()
	if err != nil {
		return ExportJob{}, err
	}
	event := sharedaudit.Event{ID: auditID, OrganizationID: job.OrganizationID, ProjectID: job.ProjectID,
		ActorID: principal.UserID, Action: "log_export.create", ResourceType: "log_export",
		ResourceID: job.ID, RequestID: requestID, CreatedAt: now}
	if err := u.repository.CreateExport(ctx, job, event); err != nil {
		return ExportJob{}, err
	}
	return job, nil
}

func (u *ExportUseCase) List(ctx context.Context, principal security.Principal, allowedProjects []string, limit int) ([]ExportJob, error) {
	if err := principal.Require(security.PermissionLogExport); err != nil {
		return nil, err
	}
	if limit < 1 || limit > MaximumExportList {
		return nil, ErrInvalidExport
	}
	if len(allowedProjects) > MaximumProjectScope {
		allowedProjects = allowedProjects[:MaximumProjectScope]
	}
	return u.repository.ListExports(ctx, principal.OrganizationID, allowedProjects, limit)
}

func (u *ExportUseCase) Get(ctx context.Context, principal security.Principal, allowedProjects []string, id string) (ExportJob, error) {
	if err := principal.Require(security.PermissionLogExport); err != nil {
		return ExportJob{}, err
	}
	job, err := u.repository.GetExport(ctx, principal.OrganizationID, strings.TrimSpace(id))
	if err != nil {
		return ExportJob{}, err
	}
	if !slices.Contains(allowedProjects, job.ProjectID) {
		return ExportJob{}, security.ErrForbidden
	}
	return job, nil
}

func (u *ExportUseCase) Download(ctx context.Context, principal security.Principal, allowedProjects []string, id, requestID string) (ExportJob, []byte, error) {
	job, err := u.Get(ctx, principal, allowedProjects, id)
	if err != nil {
		return ExportJob{}, nil, err
	}
	if job.Status != ExportReady || !u.now().UTC().Before(job.ExpiresAt) {
		return ExportJob{}, nil, ErrInvalidExport
	}
	content, err := u.repository.ReadExportContent(ctx, job.OrganizationID, job.ID)
	if err != nil {
		return ExportJob{}, nil, err
	}
	digest := sha256.Sum256(content)
	if len(content) == 0 || len(content) > MaximumExportBytes || job.CompressedSize != int64(len(content)) ||
		job.SHA256 == "" || !strings.EqualFold(job.SHA256, hex.EncodeToString(digest[:])) {
		return ExportJob{}, nil, ErrInvalidExport
	}
	auditID, err := u.newID()
	if err != nil {
		return ExportJob{}, nil, err
	}
	event := sharedaudit.Event{ID: auditID, OrganizationID: job.OrganizationID, ProjectID: job.ProjectID,
		ActorID: principal.UserID, Action: "log_export.download", ResourceType: "log_export",
		ResourceID: job.ID, RequestID: requestID, CreatedAt: u.now().UTC()}
	if err := u.repository.RecordExportDownload(ctx, job, event); err != nil {
		return ExportJob{}, nil, err
	}
	return job, content, nil
}
