package biz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type readerStub struct {
	projects []string
}

func (r *readerStub) Query(_ context.Context, _ string, projects []string, _ Query) (Result, error) {
	r.projects = append([]string(nil), projects...)
	return Result{Status: StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
}

type resultReaderStub struct {
	result Result
}

func (r resultReaderStub) Query(context.Context, string, []string, Query) (Result, error) {
	return r.result, nil
}

func TestQueryEnforcesProjectScopeAndBounds(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{}
	useCase := NewUseCase(reader, DefaultRetention, func() time.Time { return now })
	principal := security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1",
		Role: security.RoleViewer,
	}
	query := Query{
		From: now.Add(-time.Hour), To: now, Step: time.Minute, ProjectID: "project-2",
	}
	result, err := useCase.Query(t.Context(), principal, []string{"project-1", "project-2"}, query)
	if err != nil || result.Status != StatusUnavailable {
		t.Fatalf("query result = %#v, %v", result, err)
	}
	if len(reader.projects) != 1 || reader.projects[0] != "project-2" {
		t.Fatalf("reader projects = %#v", reader.projects)
	}
	query.ProjectID = "project-other"
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("unauthorized project error = %v", err)
	}
	query.ProjectID = "project-1"
	query.Step = time.Second
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("unbounded query error = %v", err)
	}
}

func TestQueryEnforcesConfiguredRetention(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	useCase := NewUseCase(&readerStub{}, time.Hour, func() time.Time { return now })
	_, err := useCase.Query(t.Context(), security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer,
	}, []string{"project-1"}, Query{From: now.Add(-2 * time.Hour), To: now, Step: time.Minute})
	if !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("retention query error = %v", err)
	}
}

func TestQueryCapsOrganizationProjectScope(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{}
	projects := make([]string, MaximumProjectScope+1)
	for index := range projects {
		projects[index] = "project"
	}
	result, err := NewUseCase(reader, DefaultRetention, func() time.Time { return now }).Query(
		t.Context(),
		security.Principal{UserID: "owner", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleOwner},
		projects,
		Query{From: now.Add(-time.Hour), To: now, Step: time.Minute},
	)
	if err != nil || !result.Truncated || len(reader.projects) != MaximumProjectScope {
		t.Fatalf("result = %#v, projects = %d, error = %v", result, len(reader.projects), err)
	}
}

func TestQueryAllowsOrganizationHostScopeButRejectsProjectChildFilters(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{}
	useCase := NewUseCase(reader, DefaultRetention, func() time.Time { return now })
	principal := security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1",
		Role: security.RoleMaintainer,
	}
	query := Query{
		From: now.Add(-time.Hour), To: now, Step: time.Minute, ManagedHostID: "host-1",
	}
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); err != nil {
		t.Fatalf("host-scoped query error = %v", err)
	}
	query.ApplicationID = "app-1"
	if _, err := useCase.Query(t.Context(), principal, []string{"project-1"}, query); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("host query with project child filter error = %v", err)
	}
}

func TestQueryRejectsProviderSeriesOutsideManagedHostScope(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	useCase := NewUseCase(resultReaderStub{result: Result{
		Status: StatusAvailable,
		Series: []Series{{
			Metric: "cpu_usage", Unit: "percent", ProjectID: "project-1",
			ManagedHostID: "host-other", Points: []Point{{Timestamp: now, Value: 12}},
		}},
	}}, DefaultRetention, func() time.Time { return now })
	_, err := useCase.Query(
		t.Context(),
		security.Principal{UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleMaintainer},
		[]string{"project-1"},
		Query{From: now.Add(-time.Hour), To: now, Step: time.Minute, ManagedHostID: "host-1"},
	)
	if !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("host scope mismatch error = %v", err)
	}
}
