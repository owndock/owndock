package biz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type readerStub struct{ projects []string }

func (r *readerStub) Query(_ context.Context, _ string, projects []string, _ Query) (Result, error) {
	r.projects = append([]string(nil), projects...)
	return Result{Status: StatusUnavailable, AvailabilityReason: "log_provider_unavailable"}, nil
}

func TestQueryEnforcesProjectScopeAndBounds(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{}
	useCase := NewUseCase(reader, 30*24*time.Hour, func() time.Time { return now })
	principal := security.Principal{UserID: "viewer", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer}
	query := Query{From: now.Add(-time.Hour), To: now, Limit: 100, ProjectID: "project-2"}
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1", "project-2"}, query); err != nil {
		t.Fatal(err)
	}
	if len(reader.projects) != 1 || reader.projects[0] != "project-2" {
		t.Fatalf("projects = %#v", reader.projects)
	}
	query.ProjectID = "other"
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("unauthorized error = %v", err)
	}
	query.ProjectID = "project-1"
	query.Limit = MaximumLimit + 1
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("unbounded query error = %v", err)
	}
}
