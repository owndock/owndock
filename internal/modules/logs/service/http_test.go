package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
	"github.com/owndock/owndock/internal/shared/security"
)

type readerStub struct {
	result biz.Result
	query  biz.Query
}

type streamRecorder struct{ *httptest.ResponseRecorder }

func (streamRecorder) SetWriteDeadline(time.Time) error { return nil }

func TestNewHTTPRejectsShortCursorSigningKey(t *testing.T) {
	if _, err := NewHTTP(nil, nil, time.Hour, time.Second, []byte("short")); err == nil {
		t.Fatal("NewHTTP() accepted a short cursor signing key")
	}
}

func TestAdvancedAnalysisIsOwnerOnlyAndDoesNotCarryCredentials(t *testing.T) {
	handler := newHTTP(nil, nil, time.Hour, time.Second, []byte(strings.Repeat("k", 32))).
		WithAdvancedAnalysis("https://grafana.owndock.net/explore")

	viewer := exchange(handler, advancedAnalysisPath)
	if viewer.Code != http.StatusForbidden {
		t.Fatalf("viewer response = %d %s", viewer.Code, viewer.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, advancedAnalysisPath, nil)
	request.Header.Set("Authorization", "Bearer must-not-be-forwarded")
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "owner-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleOwner,
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "{\"enabled\":true,\"provider\":\"grafana\",\"url\":\"https://grafana.owndock.net/explore\"}\n" ||
		strings.Contains(recorder.Body.String(), "must-not-be-forwarded") {
		t.Fatalf("owner response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestAdvancedAnalysisReportsDisabledToOwner(t *testing.T) {
	handler := newHTTP(nil, nil, time.Hour, time.Second, []byte(strings.Repeat("k", 32)))
	request := httptest.NewRequest(http.MethodGet, advancedAnalysisPath, nil)
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "owner-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleOwner,
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "{\"enabled\":false}\n" {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func (r *readerStub) Query(_ context.Context, _ string, _ []string, query biz.Query) (biz.Result, error) {
	r.query = query
	return r.result, nil
}

func TestLogCursorIsSignedAndBoundToTheQuery(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{result: biz.Result{
		Status: biz.StatusAvailable, Truncated: true,
		Events: []biz.Event{{ID: "event-1", Timestamp: now.Add(-time.Minute), ProjectID: "project-1", Message: "ready"}},
	}}
	handler := newHTTP(
		biz.NewUseCase(reader, 30*24*time.Hour, func() time.Time { return now }),
		allowProjects("project-1"), 30*24*time.Hour, 5*time.Second, []byte(strings.Repeat("k", 32)),
	)
	base := "/api/v1/logs?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&limit=100"

	first := exchange(handler, base)
	if first.Code != http.StatusOK {
		t.Fatalf("first response = %d %s", first.Code, first.Body.String())
	}
	var page response
	if err := json.Unmarshal(first.Body.Bytes(), &page); err != nil || page.NextCursor == "" {
		t.Fatalf("decode first page: %v, body=%s", err, first.Body.String())
	}

	tampered := exchange(handler, base+"&cursor="+page.NextCursor+"AAAA")
	if tampered.Code != http.StatusBadRequest {
		t.Fatalf("tampered cursor response = %d %s", tampered.Code, tampered.Body.String())
	}

	changedQuery := exchange(handler, base+"&level=ERROR&cursor="+page.NextCursor)
	if changedQuery.Code != http.StatusBadRequest {
		t.Fatalf("cross-query cursor response = %d %s", changedQuery.Code, changedQuery.Body.String())
	}

	next := exchange(handler, base+"&cursor="+page.NextCursor)
	if next.Code != http.StatusOK || !reader.query.Before.Equal(now.Add(-time.Minute)) || reader.query.BeforeEventID != "event-1" {
		t.Fatalf("next response = %d, cursor query = %+v", next.Code, reader.query)
	}
}

func TestLogsUnavailableIsAnExplicitSuccessfulResponse(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	reader := &readerStub{result: biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "log_provider_unavailable"}}
	handler := newHTTP(
		biz.NewUseCase(reader, 30*24*time.Hour, func() time.Time { return now }),
		allowProjects("project-1"), 30*24*time.Hour, 5*time.Second, []byte(strings.Repeat("k", 32)),
	)
	recorder := exchange(handler, "/api/v1/logs?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"unavailable"`) ||
		!strings.Contains(recorder.Body.String(), `"retention_seconds":2592000`) ||
		!strings.Contains(recorder.Body.String(), `"events":[]`) {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestLiveCursorIsSignedAndBoundToFilters(t *testing.T) {
	handler := newHTTP(nil, nil, 30*24*time.Hour, 5*time.Second, []byte(strings.Repeat("k", 32)))
	query := biz.Query{ProjectID: "project-1", ApplicationID: "application-1"}
	after := time.Now().UTC().Add(-time.Minute).Truncate(time.Nanosecond)
	value := handler.encodeLiveCursor(query, after, "event-1")
	decodedAfter, eventID, err := handler.decodeLiveCursor(value, query)
	if err != nil || !decodedAfter.Equal(after) || eventID != "event-1" {
		t.Fatalf("decoded cursor = %s %q %v", decodedAfter, eventID, err)
	}
	if _, _, err := handler.decodeLiveCursor(value+"AAAA", query); err == nil {
		t.Fatal("tampered live cursor was accepted")
	}
	query.Level = "ERROR"
	if _, _, err := handler.decodeLiveCursor(value, query); err == nil {
		t.Fatal("cross-filter live cursor was accepted")
	}
}

func TestLiveLogsReportProviderUnavailableAndClose(t *testing.T) {
	now := time.Now().UTC()
	reader := &readerStub{result: biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "log_provider_unavailable"}}
	handler := newHTTP(
		biz.NewUseCase(reader, 30*24*time.Hour, func() time.Time { return now }),
		allowProjects("project-1"), 30*24*time.Hour, 5*time.Second, []byte(strings.Repeat("k", 32)),
	)
	request := httptest.NewRequest(http.MethodGet, liveLogsPath+"?project_id=project-1", nil)
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer,
	}))
	recorder := streamRecorder{httptest.NewRecorder()}
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "text/event-stream" ||
		!strings.Contains(recorder.Body.String(), "event: status") ||
		!strings.Contains(recorder.Body.String(), `"status":"unavailable"`) {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func allowProjects(projects ...string) ProjectScopeResolver {
	return func(context.Context, security.Principal) ([]string, error) { return projects, nil }
}

func exchange(handler http.Handler, target string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{
		UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer,
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}
