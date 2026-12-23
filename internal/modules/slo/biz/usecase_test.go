package biz

import (
	"context"
	"errors"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type repositoryStub struct {
	item  Objective
	event sharedaudit.Event
}

func (r *repositoryStub) Create(_ context.Context, item Objective, event sharedaudit.Event) (Objective, error) {
	r.item, r.event = item, event
	return item, nil
}
func (r *repositoryStub) Save(_ context.Context, item Objective, _ uint64, event sharedaudit.Event) (Objective, error) {
	r.item, r.event = item, event
	return item, nil
}
func (r *repositoryStub) List(context.Context, string, string) ([]Objective, error) {
	return []Objective{r.item}, nil
}
func (r *repositoryStub) Get(_ context.Context, organizationID, projectID, objectiveID string) (Objective, error) {
	if r.item.OrganizationID != organizationID || r.item.ProjectID != projectID || r.item.ID != objectiveID {
		return Objective{}, ErrNotFound
	}
	return r.item, nil
}

type metricsStub struct {
	result MetricResult
	query  MetricQuery
}

func (m *metricsStub) Query(_ context.Context, _ string, _ []string, query MetricQuery) (MetricResult, error) {
	m.query = query
	return m.result, nil
}

func principal(role security.Role) security.Principal {
	return security.Principal{UserID: "user-1", OrganizationID: "org-1", Role: role, SessionID: "session-1"}
}

func TestEvaluateCalculatesAvailabilityAndErrorBudget(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{item: Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1",
		ObjectivePercent: 99.9, Window: WindowSevenDays, ApplicationID: "application-1"}}
	metrics := &metricsStub{result: MetricResult{Status: MetricStatusAvailable,
		Summary: &MetricSummary{RequestCount: 10_000, BadEventCount: 5, BadEventRate: 0.0005}}}
	useCase := NewUseCase(repository, metrics, func() (string, error) { return "id", nil }, func() time.Time { return now })

	status, err := useCase.Evaluate(t.Context(), principal(security.RoleViewer), "project-1", "slo-1")
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	if status.Status != MetricStatusAvailable || status.ObservedAvailabilityPercent == nil ||
		!closeEnough(*status.ObservedAvailabilityPercent, 99.95) || status.ErrorBudgetConsumedPercent == nil ||
		!closeEnough(*status.ErrorBudgetConsumedPercent, 50) || status.ErrorBudgetRemainingPercent == nil ||
		!closeEnough(*status.ErrorBudgetRemainingPercent, 50) || status.BurnRate == nil ||
		!closeEnough(*status.BurnRate, 0.5) || status.BudgetExhausted == nil || *status.BudgetExhausted {
		t.Fatalf("Evaluate() status = %+v", status)
	}
	if !metrics.query.From.Equal(now.Add(-7*24*time.Hour)) || metrics.query.Step != 30*time.Minute ||
		metrics.query.ProjectID != "project-1" || metrics.query.ApplicationID != "application-1" {
		t.Fatalf("metrics query = %+v", metrics.query)
	}
}

func TestEvaluateKeepsNoDataExplicit(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{item: Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1",
		ObjectivePercent: 99, Window: WindowOneDay, ApplicationID: "application-1"}}
	metrics := &metricsStub{result: MetricResult{Status: MetricStatusAvailable, Summary: &MetricSummary{}}}
	useCase := NewUseCase(repository, metrics, func() (string, error) { return "id", nil }, func() time.Time { return now })
	status, err := useCase.Evaluate(t.Context(), principal(security.RoleViewer), "project-1", "slo-1")
	if err != nil || status.Status != MetricStatusNoData || status.ObservedAvailabilityPercent != nil {
		t.Fatalf("Evaluate() = %+v, %v", status, err)
	}
}

func TestEvaluateCalculatesLatencyComplianceAndBudget(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{item: Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1",
		Indicator: IndicatorLatency, LatencyThresholdMS: 500, ObjectivePercent: 99, Window: WindowOneDay,
		ApplicationID: "application-1"}}
	metrics := &metricsStub{result: MetricResult{Status: MetricStatusAvailable,
		Summary: &MetricSummary{RequestCount: 10_000, BadEventCount: 50, BadEventRate: 0.005}}}
	useCase := NewUseCase(repository, metrics, func() (string, error) { return "id", nil }, func() time.Time { return now })

	status, err := useCase.Evaluate(t.Context(), principal(security.RoleViewer), "project-1", "slo-1")
	if err != nil || status.Indicator != IndicatorLatency || status.ObservedCompliancePercent == nil ||
		!closeEnough(*status.ObservedCompliancePercent, 99.5) || status.ObservedAvailabilityPercent != nil ||
		status.LatencyThresholdMS != 500 || status.BadEventCount != 50 || status.BurnRate == nil || !closeEnough(*status.BurnRate, 0.5) {
		t.Fatalf("Evaluate() = %+v, %v", status, err)
	}
	if metrics.query.Indicator != IndicatorLatency || metrics.query.LatencyThresholdMS != 500 {
		t.Fatalf("metrics query = %+v", metrics.query)
	}
}

func TestCreateRequiresMaintainerAndWritesAudit(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &repositoryStub{}
	metrics := &metricsStub{}
	ids := []string{"slo-1", "audit-1"}
	useCase := NewUseCase(repository, metrics, func() (string, error) { id := ids[0]; ids = ids[1:]; return id, nil }, func() time.Time { return now })
	input := Input{Name: " API availability ", Enabled: true, ObjectivePercent: 99.9, Window: WindowThirtyDays, ApplicationID: "app-1"}
	if _, err := useCase.Create(t.Context(), principal(security.RoleDeveloper), "project-1", input, "request-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("developer Create() error = %v, want forbidden", err)
	}
	item, err := useCase.Create(t.Context(), principal(security.RoleMaintainer), "project-1", input, "request-1")
	if err != nil || item.Name != "API availability" || item.Version != 1 || repository.event.Action != "slo.created" || repository.event.RequestID != "request-1" {
		t.Fatalf("Create() = %+v, %+v, %v", item, repository.event, err)
	}
}

func TestInputRejectsImpossibleTargets(t *testing.T) {
	for _, target := range []float64{89.999, 100} {
		input := Input{Name: "availability", ObjectivePercent: target, Window: WindowSevenDays, ApplicationID: "app-1"}
		if !errors.Is(input.Validate(), ErrInvalidSLO) {
			t.Fatalf("Validate(%v) should fail", target)
		}
	}
	for _, input := range []Input{
		{Name: "latency", Indicator: IndicatorLatency, ObjectivePercent: 99, Window: WindowSevenDays, ApplicationID: "app-1"},
		{Name: "latency", Indicator: IndicatorLatency, LatencyThresholdMS: 333, ObjectivePercent: 99, Window: WindowSevenDays, ApplicationID: "app-1"},
		{Name: "availability", Indicator: IndicatorAvailability, LatencyThresholdMS: 500, ObjectivePercent: 99, Window: WindowSevenDays, ApplicationID: "app-1"},
	} {
		if !errors.Is(input.Validate(), ErrInvalidSLO) {
			t.Fatalf("Validate(%+v) should fail", input)
		}
	}
}

func closeEnough(left, right float64) bool {
	difference := left - right
	if difference < 0 {
		difference = -difference
	}
	return difference < 0.000001
}
