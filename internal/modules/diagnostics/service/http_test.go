package service

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/diagnostics/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type httpRepositoryStub struct{ jobs map[string]biz.Job }

func (r *httpRepositoryStub) Create(_ context.Context, item biz.Job, _ audit.Event) (biz.Job, error) {
	r.jobs[item.ID] = item
	return item, nil
}
func (r *httpRepositoryStub) Complete(_ context.Context, item biz.Job, _ audit.Event) (biz.Job, error) {
	r.jobs[item.ID] = item
	return item, nil
}
func (r *httpRepositoryStub) Get(_ context.Context, organizationID, projectID, id string) (biz.Job, error) {
	item, ok := r.jobs[id]
	if !ok || item.OrganizationID != organizationID || item.ProjectID != projectID {
		return biz.Job{}, biz.ErrNotFound
	}
	return item, nil
}
func (r *httpRepositoryStub) List(_ context.Context, organizationID, projectID, routeID string, limit int) ([]biz.Job, error) {
	items := []biz.Job{}
	for _, item := range r.jobs {
		if item.OrganizationID == organizationID && item.ProjectID == projectID && (routeID == "" || item.RouteID == routeID) {
			items = append(items, item)
		}
	}
	return items, nil
}

type httpResolverStub struct{}

func (httpResolverStub) ResolveDiagnosticTarget(context.Context, string, string, string) (biz.Target, error) {
	return biz.Target{OrganizationID: "org-1", ProjectID: "project-1", RouteID: "route-1", ApplicationID: "app-1", EnvironmentID: "env-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1", Hostname: "app.example.com", Port: 443, UseTLS: true}, nil
}

type httpExecutorStub struct{}

func (httpExecutorStub) ExecuteRouteDiagnostic(context.Context, string, time.Time, biz.Target) (agentprotocol.RouteDiagnosticResult, error) {
	return agentprotocol.RouteDiagnosticResult{ResolvedAddresses: []string{"192.0.2.1"}, Steps: []agentprotocol.DiagnosticStep{
		{Name: "dns", Status: agentprotocol.DiagnosticStepSucceeded}, {Name: "tcp", Status: agentprotocol.DiagnosticStepSucceeded},
		{Name: "tls", Status: agentprotocol.DiagnosticStepSucceeded, TLSVersion: "TLS 1.3", CertificateNotAfter: time.Unix(200, 0).UTC()},
		{Name: "http", Status: agentprotocol.DiagnosticStepSucceeded, HTTPStatus: 200},
	}}, nil
}

func TestDiagnosticHTTPUsesStrictBodyAndReturnsHistory(t *testing.T) {
	repository := &httpRepositoryStub{jobs: map[string]biz.Job{}}
	sequence := 0
	useCase, err := biz.NewUseCase(repository, httpResolverStub{}, httpExecutorStub{}, func() (string, error) {
		sequence++
		return "id-" + string(rune('0'+sequence)), nil
	}, func() time.Time { return time.Unix(100, 0).UTC() }, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHTTP(useCase)

	created := exchangeDiagnostic(handler, http.MethodPost, "/api/v1/projects/project-1/diagnostic-jobs", `{"route_id":"route-1"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"hostname":"app.example.com"`) || !strings.Contains(created.Body.String(), `"http_status":200`) {
		t.Fatalf("create response = %d %s", created.Code, created.Body.String())
	}
	listed := exchangeDiagnostic(handler, http.MethodGet, "/api/v1/projects/project-1/diagnostic-jobs?route_id=route-1&limit=50", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"items"`) {
		t.Fatalf("list response = %d %s", listed.Code, listed.Body.String())
	}
	invalid := exchangeDiagnostic(handler, http.MethodPost, "/api/v1/projects/project-1/diagnostic-jobs", `{"route_id":"route-1","url":"https://attacker.invalid"}`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("unknown-field response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func exchangeDiagnostic(handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleDeveloper}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}
