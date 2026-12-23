package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/slo/biz"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type repositoryStub struct{ item biz.Objective }

func (r *repositoryStub) Create(_ context.Context, item biz.Objective, _ sharedaudit.Event) (biz.Objective, error) {
	r.item = item
	return item, nil
}
func (r *repositoryStub) Save(_ context.Context, item biz.Objective, _ uint64, _ sharedaudit.Event) (biz.Objective, error) {
	r.item = item
	return item, nil
}
func (r *repositoryStub) List(_ context.Context, organizationID, projectID string) ([]biz.Objective, error) {
	if r.item.OrganizationID == organizationID && r.item.ProjectID == projectID {
		return []biz.Objective{r.item}, nil
	}
	return []biz.Objective{}, nil
}
func (r *repositoryStub) Get(_ context.Context, organizationID, projectID, objectiveID string) (biz.Objective, error) {
	if r.item.OrganizationID == organizationID && r.item.ProjectID == projectID && r.item.ID == objectiveID {
		return r.item, nil
	}
	return biz.Objective{}, biz.ErrNotFound
}

type metricsStub struct{ result biz.MetricResult }

func (m metricsStub) Query(context.Context, string, []string, biz.MetricQuery) (biz.MetricResult, error) {
	return m.result, nil
}

func TestHTTPCreateAndEvaluateObjective(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{}
	ids := []string{"slo-1", "audit-1"}
	useCase := biz.NewUseCase(repository, metricsStub{result: biz.MetricResult{Status: biz.MetricStatusAvailable,
		Summary: &biz.MetricSummary{RequestCount: 1000, BadEventCount: 2, BadEventRate: 0.002}}},
		func() (string, error) { id := ids[0]; ids = ids[1:]; return id, nil }, func() time.Time { return now })
	handler := NewHTTP(useCase, func(context.Context, string, string, string) (security.Role, error) {
		return security.RoleMaintainer, nil
	})

	create := request(t, handler, http.MethodPost, "/api/v1/projects/project-1/slos",
		`{"name":"API availability","enabled":true,"objective_percent":99.9,"window":"7d","application_id":"app-1"}`,
		security.RoleViewer)
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", create.Code, create.Body.String())
	}
	var objective map[string]any
	if err := json.Unmarshal(create.Body.Bytes(), &objective); err != nil || objective["indicator"] != "availability" || objective["version"] != float64(1) {
		t.Fatalf("create response = %#v, %v", objective, err)
	}

	status := request(t, handler, http.MethodGet, "/api/v1/projects/project-1/slos/slo-1/status", "", security.RoleViewer)
	if status.Code != http.StatusOK {
		t.Fatalf("status response = %d, body = %s", status.Code, status.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(status.Body.Bytes(), &result); err != nil || result["status"] != "available" || result["budget_exhausted"] != true {
		t.Fatalf("status response = %#v, %v", result, err)
	}
}

func TestHTTPCreateAndEvaluateLatencyObjective(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{}
	ids := []string{"slo-latency", "audit-latency"}
	useCase := biz.NewUseCase(repository, metricsStub{result: biz.MetricResult{Status: biz.MetricStatusAvailable,
		Summary: &biz.MetricSummary{RequestCount: 1000, BadEventCount: 25, BadEventRate: 0.025}}},
		func() (string, error) { id := ids[0]; ids = ids[1:]; return id, nil }, func() time.Time { return now })
	handler := NewHTTP(useCase, func(context.Context, string, string, string) (security.Role, error) {
		return security.RoleMaintainer, nil
	})

	create := request(t, handler, http.MethodPost, "/api/v1/projects/project-1/slos",
		`{"name":"Checkout latency","enabled":true,"indicator":"latency","latency_threshold_ms":500,"objective_percent":99,"window":"1d","application_id":"app-1"}`,
		security.RoleViewer)
	if create.Code != http.StatusCreated || !containsJSON(create.Body.Bytes(), `"indicator":"latency"`) ||
		!containsJSON(create.Body.Bytes(), `"latency_threshold_ms":500`) {
		t.Fatalf("create response = %d, body = %s", create.Code, create.Body.String())
	}
	status := request(t, handler, http.MethodGet, "/api/v1/projects/project-1/slos/slo-latency/status", "", security.RoleViewer)
	if status.Code != http.StatusOK || !containsJSON(status.Body.Bytes(), `"observed_compliance_percent":97.5`) ||
		!containsJSON(status.Body.Bytes(), `"bad_event_count":25`) || containsJSON(status.Body.Bytes(), `"error_count"`) {
		t.Fatalf("status response = %d, body = %s", status.Code, status.Body.String())
	}
}

func TestHTTPRejectsViewerMutationAfterProjectRoleResolution(t *testing.T) {
	useCase := biz.NewUseCase(&repositoryStub{}, metricsStub{}, func() (string, error) { return "id", nil }, time.Now)
	handler := NewHTTP(useCase, func(context.Context, string, string, string) (security.Role, error) {
		return security.RoleViewer, nil
	})
	response := request(t, handler, http.MethodPost, "/api/v1/projects/project-1/slos",
		`{"name":"API availability","enabled":true,"objective_percent":99.9,"window":"7d","application_id":"app-1"}`,
		security.RoleDeveloper)
	if response.Code != http.StatusForbidden {
		t.Fatalf("viewer create status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestHTTPKeepsUnavailableMetricsExplicit(t *testing.T) {
	repository := &repositoryStub{item: biz.Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1",
		Name: "API availability", Enabled: true, ObjectivePercent: 99.9, Window: biz.WindowSevenDays, ApplicationID: "app-1"}}
	useCase := biz.NewUseCase(repository, metricsStub{result: biz.MetricResult{Status: biz.MetricStatusUnavailable,
		AvailabilityReason: "telemetry_provider_unavailable"}}, func() (string, error) { return "id", nil }, time.Now)
	handler := NewHTTP(useCase, func(context.Context, string, string, string) (security.Role, error) {
		return security.RoleViewer, nil
	})
	response := request(t, handler, http.MethodGet, "/api/v1/projects/project-1/slos/slo-1/status", "", security.RoleViewer)
	if response.Code != http.StatusOK || !containsJSON(response.Body.Bytes(), `"status":"unavailable"`) ||
		!containsJSON(response.Body.Bytes(), `"availability_reason":"telemetry_provider_unavailable"`) {
		t.Fatalf("unavailable response = %d, body = %s", response.Code, response.Body.String())
	}
}

func request(t *testing.T, handler http.Handler, method, target, body string, organizationRole security.Role) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	principal := security.Principal{UserID: "user-1", OrganizationID: "org-1", Role: organizationRole, SessionID: "session-1"}
	req = req.WithContext(security.WithPrincipal(req.Context(), principal))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func containsJSON(value []byte, part string) bool { return strings.Contains(string(value), part) }
