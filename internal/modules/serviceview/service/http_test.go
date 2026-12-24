package service

import (
	"net/http/httptest"
	"testing"
	"time"

	applicationroutebiz "github.com/owndock/owndock/internal/modules/applicationroute/biz"
	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	logsbiz "github.com/owndock/owndock/internal/modules/logs/biz"
	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	runtimeinventorybiz "github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
)

func TestParseQueryRequiresBoundedMetricsAndLogWindow(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	request := httptest.NewRequest("GET", "/api/v1/projects/project-1/services/app-1?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&step=1m&environment_id=env-1", nil)
	query, err := parseQuery(request, "project-1", "app-1", 30*24*time.Hour, 30*24*time.Hour, now)
	if err != nil || query.metrics.ProjectID != "project-1" || query.metrics.ApplicationID != "app-1" || query.logs.Limit != correlatedLogLimit || query.logs.EnvironmentID != "env-1" || query.metrics.EnvironmentID != "env-1" {
		t.Fatalf("query = %+v, err = %v", query, err)
	}
	request = httptest.NewRequest("GET", "/api/v1/projects/project-1/services/app-1?from=2026-10-02T11%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&step=1m&promql=up", nil)
	if _, err := parseQuery(request, "project-1", "app-1", 30*24*time.Hour, 30*24*time.Hour, now); err == nil {
		t.Fatal("unknown query parameter was accepted")
	}
	request = httptest.NewRequest("GET", "/api/v1/projects/project-1/services/app-1?from=2026-09-02T12%3A00%3A00Z&to=2026-10-02T12%3A00%3A00Z&step=6h", nil)
	query, err = parseQuery(request, "project-1", "app-1", 30*24*time.Hour, 30*24*time.Hour, now)
	if err != nil || !query.logs.From.Equal(now.Add(-logsbiz.MaximumRange)) {
		t.Fatalf("long-range correlated log window = %s, err = %v", query.logs.From, err)
	}
}

func TestParseQueryRejectsMetricWindowOutsideConfiguredRetention(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	request := httptest.NewRequest("GET", "/api/v1/projects/project-1/services/app-1?from=2026-10-03T10%3A00%3A00Z&to=2026-10-03T12%3A00%3A00Z&step=1m", nil)
	if _, err := parseQuery(request, "project-1", "app-1", time.Hour, 30*24*time.Hour, now); err == nil {
		t.Fatal("service query outside metric retention was accepted")
	}
}

func TestServiceOverviewKeepsOnlyApplicationRelatedResources(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	query := aggregateQuery{metrics: monitoringbiz.Query{From: now.Add(-time.Hour), To: now, Step: time.Minute}}
	result := responseFromDomain(
		controlplanebiz.Application{ID: "app-1", ProjectID: "project-1", Name: "API", Status: controlplanebiz.ProductResourceStatusActive, CreatedAt: now},
		nil,
		[]controlplanebiz.Environment{{ID: "env-1", Name: "prod"}, {ID: "env-other", Name: "other"}},
		[]controlplanebiz.RuntimeTarget{{ID: "target-1", Name: "primary"}, {ID: "target-other", Name: "other"}},
		[]deploymentbiz.Deployment{{ID: "deploy-1", ApplicationID: "app-1", EnvironmentID: "env-1", RuntimeTargetID: "target-1", CreatedAt: now, UpdatedAt: now}},
		[]applicationroutebiz.ApplicationRoute{{ID: "route-1", ApplicationID: "app-1", EnvironmentID: "env-1", RuntimeTargetID: "target-1"}},
		runtimeinventorybiz.StatePage{Items: []runtimeinventorybiz.State{{Resource: runtimeinventorybiz.Resource{Kind: runtimeinventorybiz.KindContainer, RuntimeID: "container-1", Name: "api", DeploymentID: "deploy-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1", Container: &runtimeinventorybiz.ContainerSummary{State: "running"}, ObservedAt: now}}, {Resource: runtimeinventorybiz.Resource{Kind: runtimeinventorybiz.KindContainer, RuntimeID: "container-other", DeploymentID: "deploy-other", Container: &runtimeinventorybiz.ContainerSummary{State: "running"}}}}},
		monitoringbiz.Result{Status: monitoringbiz.StatusNoData}, logsbiz.Result{Status: logsbiz.StatusNoData}, query, now,
	)
	if len(result.Environments) != 1 || result.Environments[0].ID != "env-1" || len(result.Targets) != 1 || result.Targets[0].ID != "target-1" || len(result.Instances) != 1 || result.Instances[0].RuntimeID != "container-1" {
		t.Fatalf("unexpected related resources: %+v", result)
	}
	if !result.From.Equal(query.metrics.From) || result.StepSeconds != 60 {
		t.Fatalf("query metadata = %s %d", result.From, result.StepSeconds)
	}
}
