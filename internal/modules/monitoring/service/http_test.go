package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/owndock/owndock/internal/modules/monitoring/data"
	"github.com/owndock/owndock/internal/shared/security"
)

func TestMetricsQueryReturnsExplicitUnavailableState(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	handler := NewHTTP(
		biz.NewUseCase(data.UnavailableReader{}, 7*24*time.Hour, func() time.Time { return now }),
		func(_ context.Context, _ security.Principal) ([]string, error) {
			return []string{"project-1"}, nil
		},
	)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/monitoring/query?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&step=1m",
		nil,
	)
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer,
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"unavailable"`) ||
		!strings.Contains(recorder.Body.String(), `"series":[]`) ||
		!strings.Contains(recorder.Body.String(), `"retention_seconds":604800`) {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestParseMetricsQueryIncludesManagedHostScope(t *testing.T) {
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/monitoring/query?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&step=1m&managed_host_id=host-1",
		nil,
	)
	query, err := parseQuery(request)
	if err != nil || query.ManagedHostID != "host-1" {
		t.Fatalf("query = %#v, error = %v", query, err)
	}
}
