package biz

import (
	"context"
	"errors"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type exportRepositoryStub struct {
	job     ExportJob
	events  []sharedaudit.Event
	content []byte
}

func (s *exportRepositoryStub) CreateExport(_ context.Context, job ExportJob, event sharedaudit.Event) error {
	s.job = job
	s.events = append(s.events, event)
	return nil
}

func (s *exportRepositoryStub) GetExport(_ context.Context, _, _ string) (ExportJob, error) {
	if s.job.ID == "" {
		return ExportJob{}, ErrExportNotFound
	}
	return s.job, nil
}

func (s *exportRepositoryStub) ListExports(context.Context, string, []string, int) ([]ExportJob, error) {
	return []ExportJob{s.job}, nil
}

func (s *exportRepositoryStub) RecordExportDownload(_ context.Context, _ ExportJob, event sharedaudit.Event) error {
	s.events = append(s.events, event)
	return nil
}

func (s *exportRepositoryStub) ReadExportContent(context.Context, string, string) ([]byte, error) {
	return append([]byte(nil), s.content...), nil
}

func TestLogExportRequiresMaintainerProjectScopeAndAuditsDownload(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	repository := &exportRepositoryStub{content: []byte("gzip")}
	sequence := 0
	useCase, err := NewExportUseCase(repository, func() (string, error) {
		sequence++
		return "id-" + string(rune('0'+sequence)), nil
	}, func() time.Time { return now }, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	query := Query{From: now.Add(-time.Hour), To: now, ProjectID: "project-1"}
	viewer := security.Principal{UserID: "viewer", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer}
	if _, err := useCase.Create(t.Context(), viewer, []string{"project-1"}, query, "request-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer create error = %v", err)
	}
	maintainer := security.Principal{UserID: "maintainer", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleMaintainer}
	if _, err := useCase.Create(t.Context(), maintainer, []string{"project-2"}, query, "request-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("cross-project create error = %v", err)
	}
	job, err := useCase.Create(t.Context(), maintainer, []string{"project-1"}, query, "request-1")
	if err != nil || job.Status != ExportQueued || len(repository.events) != 1 || repository.events[0].Action != "log_export.create" {
		t.Fatalf("job=%+v events=%+v err=%v", job, repository.events, err)
	}
	repository.job.Status = ExportReady
	repository.job.CompressedSize = int64(len(repository.content))
	repository.job.SHA256 = "c8d77bf4d8b1a10dd67a283d0c82bd96c9d5609860f84d7fc77692a36ab9b4c2"
	completed := now
	repository.job.CompletedAt = &completed
	job, content, err := useCase.Download(t.Context(), maintainer, []string{"project-1"}, repository.job.ID, "request-2")
	if err != nil || job.ID == "" || string(content) != "gzip" || len(repository.events) != 2 || repository.events[1].Action != "log_export.download" {
		t.Fatalf("download job=%+v content=%q events=%+v err=%v", job, content, repository.events, err)
	}
}
