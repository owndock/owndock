package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/traces/biz"
	"github.com/owndock/owndock/internal/shared/security"
)

type readerStub struct {
	search biz.SearchResult
	detail biz.Detail
}

func (r readerStub) Search(context.Context, string, biz.Query) (biz.SearchResult, error) {
	return r.search, nil
}
func (r readerStub) Get(context.Context, string, biz.DetailQuery) (biz.Detail, error) {
	return r.detail, nil
}

func TestHTTPSearchRequiresAuthorizedProject(t *testing.T) {
	now := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
	reader := readerStub{search: biz.SearchResult{Status: biz.StatusNoData}}
	handler := NewHTTP(biz.NewUseCase(reader, 24*time.Hour, func() time.Time { return now }), func(context.Context, security.Principal) ([]string, error) {
		return []string{"project-a"}, nil
	}, 24*time.Hour, time.Second)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/traces?from=2026-10-02T07:00:00Z&to=2026-10-02T08:00:00Z&project_id=project-b", nil)
	request = request.WithContext(security.WithPrincipal(request.Context(), principal()))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestHTTPReturnsExplicitUnavailableSearch(t *testing.T) {
	now := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
	handler := NewHTTP(biz.NewUseCase(readerStub{search: biz.SearchResult{Status: biz.StatusUnavailable, AvailabilityReason: "trace_provider_not_configured"}}, 24*time.Hour, func() time.Time { return now }), func(context.Context, security.Principal) ([]string, error) {
		return []string{"project-a"}, nil
	}, 24*time.Hour, time.Second)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/traces?from=2026-10-02T07:00:00Z&to=2026-10-02T08:00:00Z&project_id=project-a", nil)
	request = request.WithContext(security.WithPrincipal(request.Context(), principal()))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var body searchResponse
	if json.Unmarshal(recorder.Body.Bytes(), &body) != nil || body.Status != biz.StatusUnavailable || body.RetentionSeconds != 86400 {
		t.Fatalf("body = %+v", body)
	}
}

func principal() security.Principal {
	return security.Principal{UserID: "user", OrganizationID: "org", SessionID: "session", Role: security.RoleViewer}
}
