package biz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type readerStub struct {
	search SearchResult
	detail Detail
}

func (r readerStub) Search(context.Context, string, Query) (SearchResult, error) {
	return r.search, nil
}
func (r readerStub) Get(context.Context, string, DetailQuery) (Detail, error) { return r.detail, nil }

func TestUseCaseEnforcesProjectScope(t *testing.T) {
	now := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
	principal := security.Principal{UserID: "user", OrganizationID: "org", SessionID: "session", Role: security.RoleViewer}
	useCase := NewUseCase(readerStub{}, 24*time.Hour, func() time.Time { return now })
	_, err := useCase.Search(t.Context(), principal, []string{"project-a"}, Query{
		From: now.Add(-time.Hour), To: now, Limit: 20, ProjectID: "project-b",
	})
	if !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("Search error = %v, want forbidden", err)
	}
}

func TestUseCaseRejectsProviderScopeMismatch(t *testing.T) {
	now := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
	principal := security.Principal{UserID: "user", OrganizationID: "org", SessionID: "session", Role: security.RoleViewer}
	useCase := NewUseCase(readerStub{search: SearchResult{Status: StatusAvailable, Traces: []Summary{{
		TraceID: "0123456789abcdef0123456789abcdef", ProjectID: "project-b", StartTime: now.Add(-time.Minute), Duration: time.Second,
	}}}}, 24*time.Hour, func() time.Time { return now })
	_, err := useCase.Search(t.Context(), principal, []string{"project-a"}, Query{
		From: now.Add(-time.Hour), To: now, Limit: 20, ProjectID: "project-a",
	})
	if !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Search error = %v, want invalid result", err)
	}
}
