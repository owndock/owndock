package worker

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	slobiz "github.com/owndock/owndock/internal/modules/slo/biz"
	"github.com/owndock/owndock/internal/shared/audit"
)

type evaluatorRepository struct {
	rules            []alertbiz.Rule
	incident         *alertbiz.Incident
	transitionedFrom *alertbiz.Incident
	audits           []audit.Event
	listCalls        int
}

func (r *evaluatorRepository) ListEnabledRules(context.Context, int) ([]alertbiz.Rule, error) {
	r.listCalls++
	return r.rules, nil
}
func (r *evaluatorRepository) GetActiveIncident(context.Context, string, string) (alertbiz.Incident, error) {
	if r.incident == nil || r.incident.Status == alertbiz.IncidentResolved {
		return alertbiz.Incident{}, alertbiz.ErrNotFound
	}
	return *r.incident, nil
}
func (r *evaluatorRepository) CreateIncident(_ context.Context, item alertbiz.Incident, event audit.Event) (alertbiz.Incident, error) {
	r.incident = &item
	r.audits = append(r.audits, event)
	return item, nil
}
func (r *evaluatorRepository) SaveIncident(_ context.Context, item alertbiz.Incident, expected uint64, event audit.Event) (alertbiz.Incident, error) {
	if r.incident == nil || r.incident.Version != expected {
		return alertbiz.Incident{}, alertbiz.ErrConflict
	}
	r.incident = &item
	r.audits = append(r.audits, event)
	return item, nil
}
func (r *evaluatorRepository) TransitionIncident(_ context.Context, current alertbiz.Incident, expected uint64,
	recoveredEvent audit.Event, replacement alertbiz.Incident, openedEvent audit.Event) (alertbiz.Incident, error) {
	if r.incident == nil || r.incident.Version != expected {
		return alertbiz.Incident{}, alertbiz.ErrConflict
	}
	r.transitionedFrom = &current
	r.incident = &replacement
	r.audits = append(r.audits, recoveredEvent, openedEvent)
	return replacement, nil
}
func (*evaluatorRepository) CreateRule(context.Context, alertbiz.Rule, audit.Event) (alertbiz.Rule, error) {
	return alertbiz.Rule{}, nil
}
func (*evaluatorRepository) SaveRule(context.Context, alertbiz.Rule, uint64, audit.Event) (alertbiz.Rule, error) {
	return alertbiz.Rule{}, nil
}
func (*evaluatorRepository) ListRules(context.Context, string, string) ([]alertbiz.Rule, error) {
	return nil, nil
}
func (*evaluatorRepository) GetRule(context.Context, string, string, string) (alertbiz.Rule, error) {
	return alertbiz.Rule{}, nil
}
func (*evaluatorRepository) ListIncidents(context.Context, string, alertbiz.IncidentFilter) ([]alertbiz.Incident, error) {
	return nil, nil
}
func (*evaluatorRepository) GetIncident(context.Context, string, string) (alertbiz.Incident, error) {
	return alertbiz.Incident{}, nil
}

type maintenanceRepositoryStub struct {
	windows []alertbiz.MaintenanceWindow
}

func (r *maintenanceRepositoryStub) CreateMaintenanceWindow(_ context.Context, item alertbiz.MaintenanceWindow, _ audit.Event) (alertbiz.MaintenanceWindow, error) {
	r.windows = append(r.windows, item)
	return item, nil
}
func (*maintenanceRepositoryStub) SaveMaintenanceWindow(_ context.Context, item alertbiz.MaintenanceWindow, _ uint64, _ audit.Event) (alertbiz.MaintenanceWindow, error) {
	return item, nil
}
func (r *maintenanceRepositoryStub) ListMaintenanceWindows(context.Context, string, string) ([]alertbiz.MaintenanceWindow, error) {
	return append([]alertbiz.MaintenanceWindow(nil), r.windows...), nil
}
func (r *maintenanceRepositoryStub) GetMaintenanceWindow(_ context.Context, organizationID, projectID, windowID string) (alertbiz.MaintenanceWindow, error) {
	for _, item := range r.windows {
		if item.OrganizationID == organizationID && item.ProjectID == projectID && item.ID == windowID {
			return item, nil
		}
	}
	return alertbiz.MaintenanceWindow{}, alertbiz.ErrNotFound
}
func (r *maintenanceRepositoryStub) ListActiveMaintenanceWindows(_ context.Context, now time.Time, limit int) ([]alertbiz.MaintenanceWindow, error) {
	items := make([]alertbiz.MaintenanceWindow, 0, limit)
	for _, item := range r.windows {
		if item.ActiveAt(now) {
			items = append(items, item)
		}
	}
	return items, nil
}

type metricReader struct {
	values []float64
	status monitoringbiz.Status
	calls  int
}

func (r *metricReader) Query(_ context.Context, _ string, _ []string, query monitoringbiz.Query) (monitoringbiz.Result, error) {
	r.calls++
	if r.status != "" && r.status != monitoringbiz.StatusAvailable {
		return monitoringbiz.Result{Status: r.status}, nil
	}
	points := make([]monitoringbiz.Point, len(r.values))
	for index, value := range r.values {
		points[index] = monitoringbiz.Point{Timestamp: query.From.Add(time.Duration(index) * query.Step), Value: value}
	}
	if len(points) > 0 {
		points[len(points)-1].Timestamp = query.To
	}
	return monitoringbiz.Result{Status: monitoringbiz.StatusAvailable, Series: []monitoringbiz.Series{{
		Metric: "cpu_usage", Unit: "percent", ProjectID: "project-1", ApplicationID: "app-1",
		InstanceID: "container-1", Points: points,
	}}}, nil
}

type evaluatorLeaseStub struct {
	acquired bool
	calls    int
}

func (l *evaluatorLeaseStub) TryAcquire(context.Context, string, time.Time, time.Duration) (bool, error) {
	l.calls++
	return l.acquired, nil
}

func TestEvaluatorUsesLeaderLeaseAndBatchesEquivalentQueries(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	rule := alertbiz.Rule{OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Metric: alertbiz.MetricCPUUsage, Comparator: alertbiz.ComparatorGreaterThan,
		Threshold: 80, ForDuration: 5 * time.Minute, Scope: alertbiz.Scope{ApplicationID: "app-1"}}
	first, second := rule, rule
	first.ID, second.ID = "rule-1", "rule-2"
	repository := &evaluatorRepository{rules: []alertbiz.Rule{first, second}}
	reader := &metricReader{values: []float64{20, 20}}
	lease := &evaluatorLeaseStub{acquired: true}
	evaluator, _ := NewEvaluator(repository, reader, func() (string, error) { return "id", nil }, func() time.Time { return now })
	evaluator.WithLease(lease, "server-1", 55*time.Second)
	if processed, err := evaluator.Evaluate(t.Context()); err != nil || processed != 2 || reader.calls != 1 || lease.calls != 1 {
		t.Fatalf("evaluate processed=%d queries=%d leases=%d err=%v", processed, reader.calls, lease.calls, err)
	}
	lease.acquired = false
	if processed, err := evaluator.Evaluate(t.Context()); err != nil || processed != 0 || repository.listCalls != 1 {
		t.Fatalf("non-leader processed=%d lists=%d err=%v", processed, repository.listCalls, err)
	}
}

func TestEvaluatorOpensWithEvidenceAndRecoversIncident(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "CPU high",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricCPUUsage,
		Comparator: alertbiz.ComparatorGreaterThan, Threshold: 80, ForDuration: 5 * time.Minute,
		Scope: alertbiz.Scope{ApplicationID: "app-1"},
	}}}
	reader := &metricReader{values: []float64{90, 91, 92, 93, 94, 95}}
	nextID := 0
	evaluator, err := NewEvaluator(repository, reader, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if count, err := evaluator.Evaluate(t.Context()); err != nil || count != 1 {
		t.Fatalf("evaluate count=%d error=%v", count, err)
	}
	if repository.incident == nil || repository.incident.Status != alertbiz.IncidentOpen ||
		repository.incident.Evidence.Observed != 95 || repository.incident.Scope.InstanceID != "container-1" ||
		len(repository.incident.Evidence.Points) != 6 || repository.audits[0].Action != "alert_incident.opened" {
		t.Fatalf("incident=%#v audits=%#v", repository.incident, repository.audits)
	}
	reader.values = []float64{20, 21, 22, 23, 24, 25}
	now = now.Add(time.Minute)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident.Status != alertbiz.IncidentResolved || repository.incident.ResolvedAt == nil ||
		len(repository.audits) != 2 || repository.audits[1].Action != "alert_incident.recovered" {
		t.Fatalf("recovered incident=%#v audits=%#v", repository.incident, repository.audits)
	}
}

func TestEvaluatorSuppressesMatchingMaintenanceWindowUntilItExpires(t *testing.T) {
	now := time.Date(2026, 10, 5, 8, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "CPU high",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricCPUUsage,
		Comparator: alertbiz.ComparatorGreaterThan, Threshold: 80, ForDuration: 5 * time.Minute,
	}}}
	maintenance := &maintenanceRepositoryStub{windows: []alertbiz.MaintenanceWindow{{
		ID: "window-1", OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Scope: alertbiz.Scope{ApplicationID: "app-1"}, StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour),
	}}}
	reader := &metricReader{values: []float64{90, 91, 92, 93, 94, 95}}
	nextID := 0
	evaluator, err := NewEvaluator(repository, reader, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	evaluator.WithMaintenanceWindows(maintenance)
	if count, err := evaluator.Evaluate(t.Context()); err != nil || count != 1 {
		t.Fatalf("evaluate during maintenance count=%d error=%v", count, err)
	}
	if repository.incident != nil || len(repository.audits) != 0 {
		t.Fatalf("maintenance opened incident=%#v audits=%#v", repository.incident, repository.audits)
	}

	now = now.Add(2 * time.Hour)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident == nil || repository.incident.Status != alertbiz.IncidentOpen || len(repository.audits) != 1 {
		t.Fatalf("post-maintenance incident=%#v audits=%#v", repository.incident, repository.audits)
	}
}

func TestEvaluatorPreservesActiveIncidentWhenProviderIsUnavailable(t *testing.T) {
	// Unknown telemetry must never be interpreted as recovery.
	now := time.Now().UTC()
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Metric: alertbiz.MetricCPUUsage, Comparator: alertbiz.ComparatorGreaterThan,
		Threshold: 80, ForDuration: time.Minute,
	}}, incident: &alertbiz.Incident{ID: "incident-1", OrganizationID: "org-1", ProjectID: "project-1", RuleID: "rule-1", Status: alertbiz.IncidentOpen, Version: 1}}
	reader := unavailableMetricReader{}
	evaluator, _ := NewEvaluator(repository, reader, func() (string, error) { return "id", nil }, func() time.Time { return now })
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident.Status != alertbiz.IncidentOpen {
		t.Fatalf("incident status = %s", repository.incident.Status)
	}
}

func TestEvaluatorCanAlertOnMissingTelemetryAndRecoversWhenDataReturns(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "CPU visibility",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricCPUUsage,
		Comparator: alertbiz.ComparatorGreaterThan, Threshold: 80, ForDuration: 5 * time.Minute,
		NoDataState: alertbiz.NoDataAlerting, Scope: alertbiz.Scope{ApplicationID: "app-1"},
	}}}
	reader := &metricReader{status: monitoringbiz.StatusUnavailable}
	nextID := 0
	evaluator, _ := NewEvaluator(repository, reader, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident == nil || repository.incident.Status != alertbiz.IncidentOpen ||
		repository.incident.Evidence.DataStatus != alertbiz.EvidenceUnavailable ||
		repository.incident.Evidence.Observed != 0 || len(repository.incident.Evidence.Points) != 0 ||
		repository.incident.Timeline[0].Note != "unavailable" {
		t.Fatalf("missing telemetry incident = %#v", repository.incident)
	}

	reader.status = monitoringbiz.StatusAvailable
	reader.values = []float64{20, 21, 22, 23, 24, 25}
	now = now.Add(time.Minute)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident.Status != alertbiz.IncidentResolved || repository.incident.ResolvedAt == nil {
		t.Fatalf("recovered missing telemetry incident = %#v", repository.incident)
	}
}

func TestEvaluatorAtomicallyTransitionsMissingTelemetryToThresholdIncident(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Name: "CPU visibility",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricCPUUsage,
		Comparator: alertbiz.ComparatorGreaterThan, Threshold: 80, ForDuration: 5 * time.Minute,
		NoDataState: alertbiz.NoDataAlerting, Scope: alertbiz.Scope{ApplicationID: "app-1"},
	}}}
	reader := &metricReader{status: monitoringbiz.StatusUnavailable}
	nextID := 0
	evaluator, _ := NewEvaluator(repository, reader, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	missingIncidentID := repository.incident.ID

	reader.status = monitoringbiz.StatusAvailable
	reader.values = []float64{90, 91, 92, 93, 94, 95}
	now = now.Add(time.Minute)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.transitionedFrom == nil || repository.transitionedFrom.ID != missingIncidentID ||
		repository.transitionedFrom.Status != alertbiz.IncidentResolved || repository.transitionedFrom.ResolvedAt == nil {
		t.Fatalf("transitioned missing incident = %#v", repository.transitionedFrom)
	}
	if repository.incident == nil || repository.incident.ID == missingIncidentID ||
		repository.incident.Status != alertbiz.IncidentOpen || repository.incident.Evidence.DataStatus.Valid() ||
		repository.incident.Evidence.Observed != 95 || repository.incident.Scope.InstanceID != "container-1" {
		t.Fatalf("replacement threshold incident = %#v", repository.incident)
	}
	if len(repository.audits) != 3 || repository.audits[1].Action != "alert_incident.recovered" ||
		repository.audits[2].Action != "alert_incident.opened" {
		t.Fatalf("transition audits = %#v", repository.audits)
	}
}

func TestEvaluatorKeepsLegacyNoDataBehaviorByDefault(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-1", OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Metric: alertbiz.MetricCPUUsage, Comparator: alertbiz.ComparatorGreaterThan,
		Threshold: 80, ForDuration: time.Minute,
	}}}
	evaluator, _ := NewEvaluator(repository, unavailableMetricReader{}, func() (string, error) { return "id", nil }, func() time.Time { return now })
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident != nil {
		t.Fatalf("legacy keep_state rule opened incident = %#v", repository.incident)
	}
}

type unavailableMetricReader struct{}

func (unavailableMetricReader) Query(context.Context, string, []string, monitoringbiz.Query) (monitoringbiz.Result, error) {
	return monitoringbiz.Result{Status: monitoringbiz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
}

type sloRepositoryStub struct{ objective slobiz.Objective }

func (r sloRepositoryStub) Get(_ context.Context, organizationID, projectID, objectiveID string) (slobiz.Objective, error) {
	if r.objective.OrganizationID != organizationID || r.objective.ProjectID != projectID || r.objective.ID != objectiveID {
		return slobiz.Objective{}, slobiz.ErrNotFound
	}
	return r.objective, nil
}

type sloMetricReaderStub struct {
	errorRates map[time.Duration]float64
	calls      int
	queries    []slobiz.MetricQuery
}

func (r *sloMetricReaderStub) Query(_ context.Context, _ string, _ []string, query slobiz.MetricQuery) (slobiz.MetricResult, error) {
	r.calls++
	r.queries = append(r.queries, query)
	errorRate, ok := r.errorRates[query.To.Sub(query.From)]
	if !ok {
		return slobiz.MetricResult{Status: slobiz.MetricStatusNoData}, nil
	}
	return slobiz.MetricResult{Status: slobiz.MetricStatusAvailable,
		Summary: &slobiz.MetricSummary{RequestCount: 1000, BadEventCount: uint64(errorRate * 1000), BadEventRate: errorRate}}, nil
}

func TestEvaluatorRequiresBothSLOBurnRateWindowsAndRetainsEvidence(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-slo", OrganizationID: "org-1", ProjectID: "project-1", Name: "Checkout budget burn",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricSLOBurnRate,
		Comparator: alertbiz.ComparatorGreaterThanOrEqual, Threshold: 6, ForDuration: time.Minute,
		Scope: alertbiz.Scope{ApplicationID: "app-1"}, SLOBurnRate: &alertbiz.SLOBurnRateCondition{
			SLOID: "slo-1", ShortWindow: 30 * time.Minute, LongWindow: 6 * time.Hour,
		},
	}}}
	objective := slobiz.Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Indicator: slobiz.IndicatorLatency, LatencyThresholdMS: 500, ObjectivePercent: 99,
		Window: slobiz.WindowSevenDays, ApplicationID: "app-1", EnvironmentID: "env-1"}
	metrics := &sloMetricReaderStub{errorRates: map[time.Duration]float64{30 * time.Minute: 0.07, 6 * time.Hour: 0.06}}
	nextID := 0
	evaluator, err := NewEvaluator(repository, &metricReader{}, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	evaluator.WithSLOs(sloRepositoryStub{objective: objective}, metrics)
	if processed, err := evaluator.Evaluate(t.Context()); err != nil || processed != 1 {
		t.Fatalf("evaluate processed=%d err=%v", processed, err)
	}
	if repository.incident == nil || repository.incident.Status != alertbiz.IncidentOpen ||
		repository.incident.Evidence.SLOBurnRate == nil || repository.incident.Evidence.Observed != 6 ||
		math.Abs(repository.incident.Evidence.SLOBurnRate.ShortBurnRate-7) > 0.000001 || math.Abs(repository.incident.Evidence.SLOBurnRate.LongBurnRate-6) > 0.000001 ||
		repository.incident.Scope.EnvironmentID != "env-1" || metrics.calls != 2 || len(metrics.queries) != 2 ||
		metrics.queries[0].Indicator != slobiz.IndicatorLatency || metrics.queries[0].LatencyThresholdMS != 500 ||
		metrics.queries[1].Indicator != slobiz.IndicatorLatency || metrics.queries[1].LatencyThresholdMS != 500 {
		t.Fatalf("incident=%#v metric calls=%d", repository.incident, metrics.calls)
	}

	// A short-window recovery resolves the incident even while the long window remains above threshold.
	metrics.errorRates[30*time.Minute] = 0.05
	now = now.Add(time.Minute)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident.Status != alertbiz.IncidentResolved {
		t.Fatalf("incident status = %s", repository.incident.Status)
	}
}

func TestEvaluatorCanAlertWhenSLOWindowsHaveNoData(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	repository := &evaluatorRepository{rules: []alertbiz.Rule{{
		ID: "rule-slo", OrganizationID: "org-1", ProjectID: "project-1", Name: "Checkout visibility",
		Enabled: true, Severity: alertbiz.SeverityCritical, Metric: alertbiz.MetricSLOBurnRate,
		Comparator: alertbiz.ComparatorGreaterThanOrEqual, Threshold: 6, ForDuration: time.Minute,
		NoDataState: alertbiz.NoDataAlerting, SLOBurnRate: &alertbiz.SLOBurnRateCondition{
			SLOID: "slo-1", ShortWindow: 30 * time.Minute, LongWindow: 6 * time.Hour,
		},
	}}}
	objective := slobiz.Objective{ID: "slo-1", OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Indicator: slobiz.IndicatorAvailability, ObjectivePercent: 99, Window: slobiz.WindowSevenDays,
		ApplicationID: "app-1", EnvironmentID: "env-1"}
	metrics := &sloMetricReaderStub{errorRates: map[time.Duration]float64{}}
	nextID := 0
	evaluator, _ := NewEvaluator(repository, &metricReader{}, func() (string, error) {
		nextID++
		return fmt.Sprintf("id-%d", nextID), nil
	}, func() time.Time { return now })
	evaluator.WithSLOs(sloRepositoryStub{objective: objective}, metrics)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.incident == nil || repository.incident.Evidence.DataStatus != alertbiz.EvidenceNoData ||
		repository.incident.Scope.ApplicationID != "app-1" || repository.incident.Scope.EnvironmentID != "env-1" ||
		!repository.incident.Evidence.WindowFrom.Equal(now.Add(-6*time.Hour)) {
		t.Fatalf("SLO no-data incident = %#v", repository.incident)
	}

	missingIncidentID := repository.incident.ID
	metrics.errorRates[30*time.Minute] = 0.07
	metrics.errorRates[6*time.Hour] = 0.06
	now = now.Add(time.Minute)
	if _, err := evaluator.Evaluate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if repository.transitionedFrom == nil || repository.transitionedFrom.ID != missingIncidentID ||
		repository.transitionedFrom.Status != alertbiz.IncidentResolved {
		t.Fatalf("transitioned SLO no-data incident = %#v", repository.transitionedFrom)
	}
	if repository.incident == nil || repository.incident.ID == missingIncidentID ||
		repository.incident.Evidence.DataStatus.Valid() || repository.incident.Evidence.SLOBurnRate == nil ||
		repository.incident.Evidence.Observed != 6 {
		t.Fatalf("replacement SLO burn incident = %#v", repository.incident)
	}
}
