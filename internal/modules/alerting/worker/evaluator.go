package worker

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	slobiz "github.com/owndock/owndock/internal/modules/slo/biz"
	"github.com/owndock/owndock/internal/shared/audit"
)

const systemActor = "system:alert-evaluator"

type IDGenerator func() (string, error)

type Evaluator struct {
	repository  alertbiz.Repository
	maintenance alertbiz.MaintenanceRepository
	metrics     monitoringbiz.Reader
	slos        SLORepository
	sloMetrics  slobiz.MetricsReader
	newID       IDGenerator
	now         func() time.Time
	lease       Lease
	leaseOwner  string
	leaseTTL    time.Duration
}

type Lease interface {
	TryAcquire(context.Context, string, time.Time, time.Duration) (bool, error)
}

type SLORepository interface {
	Get(context.Context, string, string, string) (slobiz.Objective, error)
}

func NewEvaluator(repository alertbiz.Repository, metrics monitoringbiz.Reader, newID IDGenerator, now func() time.Time) (*Evaluator, error) {
	if repository == nil || metrics == nil || newID == nil {
		return nil, errors.New("alert evaluator is unavailable")
	}
	if now == nil {
		now = time.Now
	}
	return &Evaluator{repository: repository, metrics: metrics, newID: newID, now: now}, nil
}

func (e *Evaluator) WithLease(lease Lease, owner string, ttl time.Duration) *Evaluator {
	if lease != nil && owner != "" && ttl > 0 {
		e.lease, e.leaseOwner, e.leaseTTL = lease, owner, ttl
	}
	return e
}

func (e *Evaluator) WithSLOs(repository SLORepository, metrics slobiz.MetricsReader) *Evaluator {
	if repository != nil && metrics != nil {
		e.slos, e.sloMetrics = repository, metrics
	}
	return e
}

func (e *Evaluator) WithMaintenanceWindows(repository alertbiz.MaintenanceRepository) *Evaluator {
	if e != nil {
		e.maintenance = repository
	}
	return e
}

func (e *Evaluator) Evaluate(ctx context.Context) (int, error) {
	now := e.now().UTC().Truncate(time.Second)
	if e.lease != nil {
		acquired, err := e.lease.TryAcquire(ctx, e.leaseOwner, now, e.leaseTTL)
		if err != nil || !acquired {
			return 0, err
		}
	}
	rules, err := e.repository.ListEnabledRules(ctx, alertbiz.MaximumEvaluationRules)
	if err != nil {
		return 0, err
	}
	var maintenanceWindows []alertbiz.MaintenanceWindow
	if e.maintenance != nil {
		maintenanceWindows, err = e.maintenance.ListActiveMaintenanceWindows(ctx, now, alertbiz.MaximumEvaluationMaintenanceWindows)
		if err != nil {
			return 0, err
		}
	}
	processed := 0
	cache := make(map[metricCacheKey]metricCacheValue)
	sloCache := make(map[sloMetricCacheKey]sloMetricCacheValue)
	sloObjectives := make(map[sloObjectiveCacheKey]sloObjectiveCacheValue)
	for _, rule := range rules {
		if err := e.evaluateRule(ctx, rule, now, maintenanceWindows, cache, sloCache, sloObjectives); err != nil && !errors.Is(err, alertbiz.ErrConflict) {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

type metricCacheKey struct {
	organizationID string
	query          monitoringbiz.Query
}

type metricCacheValue struct {
	result monitoringbiz.Result
	err    error
}

type sloMetricCacheKey struct {
	organizationID string
	query          slobiz.MetricQuery
}

type sloMetricCacheValue struct {
	result slobiz.MetricResult
	err    error
}

type sloObjectiveCacheKey struct {
	organizationID string
	projectID      string
	objectiveID    string
}

type sloObjectiveCacheValue struct {
	objective slobiz.Objective
	err       error
}

func (e *Evaluator) evaluateRule(ctx context.Context, rule alertbiz.Rule, now time.Time, maintenanceWindows []alertbiz.MaintenanceWindow, cache map[metricCacheKey]metricCacheValue, sloCache map[sloMetricCacheKey]sloMetricCacheValue, sloObjectives map[sloObjectiveCacheKey]sloObjectiveCacheValue) error {
	if rule.Metric == alertbiz.MetricSLOBurnRate {
		return e.evaluateSLOBurnRateRule(ctx, rule, now, maintenanceWindows, sloCache, sloObjectives)
	}
	step := rule.ForDuration / 20
	if step < time.Minute {
		step = time.Minute
	}
	if step > 15*time.Minute {
		step = 15 * time.Minute
	}
	query := monitoringbiz.Query{
		From: now.Add(-rule.ForDuration), To: now, Step: step, ProjectID: rule.ProjectID,
		ApplicationID: rule.Scope.ApplicationID, EnvironmentID: rule.Scope.EnvironmentID,
		ReleaseID: rule.Scope.ReleaseID, RuntimeTargetID: rule.Scope.RuntimeTargetID,
		InstanceID: rule.Scope.InstanceID,
	}
	key := metricCacheKey{organizationID: rule.OrganizationID, query: query}
	cached, exists := cache[key]
	if !exists {
		cached.result, cached.err = e.metrics.Query(ctx, rule.OrganizationID, []string{rule.ProjectID}, query)
		cache[key] = cached
	}
	result, err := cached.result, cached.err
	if err != nil {
		return fmt.Errorf("query alert metric: %w", err)
	}
	if result.Status != monitoringbiz.StatusAvailable {
		return e.handleDataStatus(ctx, rule, evidenceStatusFromMonitoring(result.Status), rule.Scope, query.From, query.To, now, maintenanceWindows)
	}
	candidate, known, breached := selectCandidate(result.Series, rule, query)
	if !known {
		return e.handleDataStatus(ctx, rule, alertbiz.EvidenceNoData, rule.Scope, query.From, query.To, now, maintenanceWindows)
	}
	active, err := e.repository.GetActiveIncident(ctx, rule.OrganizationID, rule.ID)
	if errors.Is(err, alertbiz.ErrNotFound) {
		if !breached {
			return nil
		}
		if suppressedByMaintenance(maintenanceWindows, rule, effectiveScope(rule, candidate), now) {
			return nil
		}
		return e.openIncident(ctx, rule, candidate, query, now)
	}
	if err != nil {
		return err
	}
	if active.Evidence.DataStatus.Valid() {
		if breached {
			return e.transitionToMetricIncident(ctx, active, rule, candidate, query, now)
		}
		return e.resolveIncident(ctx, active, now)
	}
	if !breached {
		return e.resolveIncident(ctx, active, now)
	}
	if active.Status == alertbiz.IncidentSilenced && active.SilencedUntil != nil && !active.SilencedUntil.After(now) {
		if suppressedByMaintenance(maintenanceWindows, rule, active.Scope, now) {
			return nil
		}
		return e.reopenIncident(ctx, active, now)
	}
	return nil
}

func (e *Evaluator) evaluateSLOBurnRateRule(ctx context.Context, rule alertbiz.Rule, now time.Time, maintenanceWindows []alertbiz.MaintenanceWindow, cache map[sloMetricCacheKey]sloMetricCacheValue, objectives map[sloObjectiveCacheKey]sloObjectiveCacheValue) error {
	if e.slos == nil || e.sloMetrics == nil || rule.SLOBurnRate == nil || !rule.SLOBurnRate.Valid() {
		return nil
	}
	objectiveKey := sloObjectiveCacheKey{organizationID: rule.OrganizationID, projectID: rule.ProjectID, objectiveID: rule.SLOBurnRate.SLOID}
	cachedObjective, exists := objectives[objectiveKey]
	if !exists {
		cachedObjective.objective, cachedObjective.err = e.slos.Get(ctx, rule.OrganizationID, rule.ProjectID, rule.SLOBurnRate.SLOID)
		objectives[objectiveKey] = cachedObjective
	}
	objective, err := cachedObjective.objective, cachedObjective.err
	if errors.Is(err, slobiz.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get SLO for alert rule: %w", err)
	}
	if !objective.Enabled {
		return nil
	}
	shortResult, err := e.querySLOBurnWindow(ctx, rule, objective, rule.SLOBurnRate.ShortWindow, now, cache)
	if err != nil {
		return err
	}
	longResult, err := e.querySLOBurnWindow(ctx, rule, objective, rule.SLOBurnRate.LongWindow, now, cache)
	if err != nil {
		return err
	}
	if shortResult.Status != slobiz.MetricStatusAvailable || longResult.Status != slobiz.MetricStatusAvailable ||
		shortResult.Summary == nil || longResult.Summary == nil || shortResult.Summary.RequestCount == 0 || longResult.Summary.RequestCount == 0 {
		status := alertbiz.EvidenceNoData
		if shortResult.Status == slobiz.MetricStatusUnavailable || longResult.Status == slobiz.MetricStatusUnavailable {
			status = alertbiz.EvidenceUnavailable
		}
		return e.handleDataStatus(ctx, rule, status,
			alertbiz.Scope{ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID},
			now.Add(-rule.SLOBurnRate.LongWindow), now, now, maintenanceWindows)
	}
	allowedErrorRate := (100 - objective.ObjectivePercent) / 100
	if allowedErrorRate <= 0 {
		return nil
	}
	shortBurnRate := shortResult.Summary.BadEventRate / allowedErrorRate
	longBurnRate := longResult.Summary.BadEventRate / allowedErrorRate
	breached := shortBurnRate >= rule.Threshold && longBurnRate >= rule.Threshold
	active, err := e.repository.GetActiveIncident(ctx, rule.OrganizationID, rule.ID)
	if errors.Is(err, alertbiz.ErrNotFound) {
		if !breached {
			return nil
		}
		if suppressedByMaintenance(maintenanceWindows, rule, alertbiz.Scope{ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID}, now) {
			return nil
		}
		return e.openSLOBurnRateIncident(ctx, rule, objective, shortBurnRate, longBurnRate, now)
	}
	if err != nil {
		return err
	}
	if active.Evidence.DataStatus.Valid() {
		if breached {
			return e.transitionToSLOBurnRateIncident(ctx, active, rule, objective, shortBurnRate, longBurnRate, now)
		}
		return e.resolveIncident(ctx, active, now)
	}
	if !breached {
		return e.resolveIncident(ctx, active, now)
	}
	if active.Status == alertbiz.IncidentSilenced && active.SilencedUntil != nil && !active.SilencedUntil.After(now) {
		if suppressedByMaintenance(maintenanceWindows, rule, active.Scope, now) {
			return nil
		}
		return e.reopenIncident(ctx, active, now)
	}
	return nil
}

func (e *Evaluator) querySLOBurnWindow(ctx context.Context, rule alertbiz.Rule, objective slobiz.Objective, window time.Duration, now time.Time, cache map[sloMetricCacheKey]sloMetricCacheValue) (slobiz.MetricResult, error) {
	step := window / 20
	if step < time.Minute {
		step = time.Minute
	}
	if step > 15*time.Minute {
		step = 15 * time.Minute
	}
	query := slobiz.MetricQuery{From: now.Add(-window), To: now, Step: step, ProjectID: rule.ProjectID,
		ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID,
		Indicator: objective.Indicator, LatencyThresholdMS: objective.LatencyThresholdMS}
	key := sloMetricCacheKey{organizationID: rule.OrganizationID, query: query}
	cached, exists := cache[key]
	if !exists {
		cached.result, cached.err = e.sloMetrics.Query(ctx, rule.OrganizationID, []string{rule.ProjectID}, query)
		cache[key] = cached
	}
	if cached.err != nil {
		return slobiz.MetricResult{}, fmt.Errorf("query SLO burn-rate metric: %w", cached.err)
	}
	return cached.result, nil
}

func evidenceStatusFromMonitoring(status monitoringbiz.Status) alertbiz.EvidenceDataStatus {
	if status == monitoringbiz.StatusUnavailable {
		return alertbiz.EvidenceUnavailable
	}
	return alertbiz.EvidenceNoData
}

func (e *Evaluator) handleDataStatus(ctx context.Context, rule alertbiz.Rule, status alertbiz.EvidenceDataStatus,
	scope alertbiz.Scope, from, to, now time.Time, maintenanceWindows []alertbiz.MaintenanceWindow) error {
	if alertbiz.NormalizeNoDataState(rule.NoDataState) != alertbiz.NoDataAlerting || !status.Valid() {
		return nil
	}
	active, err := e.repository.GetActiveIncident(ctx, rule.OrganizationID, rule.ID)
	if errors.Is(err, alertbiz.ErrNotFound) {
		if suppressedByMaintenance(maintenanceWindows, rule, scope, now) {
			return nil
		}
		return e.openDataStatusIncident(ctx, rule, status, scope, from, to, now)
	}
	if err != nil {
		return err
	}
	if active.Evidence.DataStatus.Valid() && active.Status == alertbiz.IncidentSilenced &&
		active.SilencedUntil != nil && !active.SilencedUntil.After(now) {
		if suppressedByMaintenance(maintenanceWindows, rule, active.Scope, now) {
			return nil
		}
		return e.reopenIncident(ctx, active, now)
	}
	return nil
}

func (e *Evaluator) openDataStatusIncident(ctx context.Context, rule alertbiz.Rule, status alertbiz.EvidenceDataStatus,
	scope alertbiz.Scope, from, to, now time.Time) error {
	incidentID, err := e.newID()
	if err != nil {
		return err
	}
	timelineID, err := e.newID()
	if err != nil {
		return err
	}
	auditID, err := e.newID()
	if err != nil {
		return err
	}
	incident := alertbiz.Incident{ID: incidentID, OrganizationID: rule.OrganizationID, ProjectID: rule.ProjectID,
		RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity, Status: alertbiz.IncidentOpen,
		Scope: scope, Evidence: alertbiz.Evidence{CapturedAt: now, WindowFrom: from, WindowTo: to,
			Metric: rule.Metric, Threshold: rule.Threshold, DataStatus: status, Points: []alertbiz.EvidencePoint{}},
		Version: 1, OpenedAt: now, UpdatedAt: now, Timeline: []alertbiz.TimelineEntry{{
			ID: timelineID, Action: "opened", ActorID: systemActor, Note: string(status), CreatedAt: now,
		}},
	}
	_, err = e.repository.CreateIncident(ctx, incident, audit.Event{ID: auditID, OrganizationID: rule.OrganizationID,
		ProjectID: rule.ProjectID, ActorID: systemActor, Action: "alert_incident.opened",
		ResourceType: "alert_incident", ResourceID: incidentID, CreatedAt: now})
	return err
}

func (e *Evaluator) openSLOBurnRateIncident(ctx context.Context, rule alertbiz.Rule, objective slobiz.Objective, shortBurnRate, longBurnRate float64, now time.Time) error {
	incident, event, err := e.newSLOBurnRateIncident(rule, objective, shortBurnRate, longBurnRate, now)
	if err != nil {
		return err
	}
	_, err = e.repository.CreateIncident(ctx, incident, event)
	return err
}

func (e *Evaluator) newSLOBurnRateIncident(rule alertbiz.Rule, objective slobiz.Objective, shortBurnRate, longBurnRate float64, now time.Time) (alertbiz.Incident, audit.Event, error) {
	incidentID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	timelineID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	auditID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	observed := math.Min(shortBurnRate, longBurnRate)
	incident := alertbiz.Incident{ID: incidentID, OrganizationID: rule.OrganizationID, ProjectID: rule.ProjectID,
		RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity, Status: alertbiz.IncidentOpen,
		Scope: alertbiz.Scope{ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID},
		Evidence: alertbiz.Evidence{CapturedAt: now, WindowFrom: now.Add(-rule.SLOBurnRate.LongWindow), WindowTo: now,
			Metric: rule.Metric, Observed: observed, Threshold: rule.Threshold, Points: []alertbiz.EvidencePoint{},
			SLOBurnRate: &alertbiz.SLOBurnRateEvidence{SLOID: objective.ID, ShortWindow: rule.SLOBurnRate.ShortWindow,
				LongWindow: rule.SLOBurnRate.LongWindow, ShortBurnRate: shortBurnRate, LongBurnRate: longBurnRate}},
		Version: 1, OpenedAt: now, UpdatedAt: now, Timeline: []alertbiz.TimelineEntry{{
			ID: timelineID, Action: "opened", ActorID: systemActor, CreatedAt: now,
		}},
	}
	event := audit.Event{ID: auditID, OrganizationID: rule.OrganizationID,
		ProjectID: rule.ProjectID, ActorID: systemActor, Action: "alert_incident.opened",
		ResourceType: "alert_incident", ResourceID: incidentID, CreatedAt: now}
	return incident, event, nil
}

type candidate struct {
	series monitoringbiz.Series
	value  float64
}

func selectCandidate(series []monitoringbiz.Series, rule alertbiz.Rule, query monitoringbiz.Query) (candidate, bool, bool) {
	var selected candidate
	known := false
	breached := false
	for _, item := range series {
		if item.Metric != string(rule.Metric) || len(item.Points) < 2 {
			continue
		}
		latest := item.Points[len(item.Points)-1]
		if latest.Timestamp.Before(query.To.Add(-2*query.Step)) || item.Points[0].Timestamp.After(query.From.Add(2*query.Step)) {
			continue
		}
		known = true
		sustained := true
		for _, point := range item.Points {
			if !compare(point.Value, rule.Comparator, rule.Threshold) {
				sustained = false
				break
			}
		}
		if !sustained {
			continue
		}
		if !breached || furtherFromThreshold(latest.Value, selected.value, rule.Comparator) {
			selected = candidate{series: item, value: latest.Value}
			breached = true
		}
	}
	return selected, known, breached
}

func effectiveScope(rule alertbiz.Rule, candidate candidate) alertbiz.Scope {
	scope := rule.Scope
	if scope.ApplicationID == "" {
		scope.ApplicationID = candidate.series.ApplicationID
	}
	if scope.EnvironmentID == "" {
		scope.EnvironmentID = candidate.series.EnvironmentID
	}
	if scope.ReleaseID == "" {
		scope.ReleaseID = candidate.series.ReleaseID
	}
	if scope.RuntimeTargetID == "" {
		scope.RuntimeTargetID = candidate.series.RuntimeTargetID
	}
	if scope.InstanceID == "" {
		scope.InstanceID = candidate.series.InstanceID
	}
	return scope
}

func suppressedByMaintenance(windows []alertbiz.MaintenanceWindow, rule alertbiz.Rule, scope alertbiz.Scope, now time.Time) bool {
	for _, window := range windows {
		if window.Matches(rule.OrganizationID, rule.ProjectID, scope, now) {
			return true
		}
	}
	return false
}

func compare(value float64, comparator alertbiz.Comparator, threshold float64) bool {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return false
	}
	switch comparator {
	case alertbiz.ComparatorGreaterThan:
		return value > threshold
	case alertbiz.ComparatorGreaterThanOrEqual:
		return value >= threshold
	case alertbiz.ComparatorLessThan:
		return value < threshold
	case alertbiz.ComparatorLessThanOrEqual:
		return value <= threshold
	default:
		return false
	}
}

func furtherFromThreshold(value, current float64, comparator alertbiz.Comparator) bool {
	if comparator == alertbiz.ComparatorLessThan || comparator == alertbiz.ComparatorLessThanOrEqual {
		return value < current
	}
	return value > current
}

func (e *Evaluator) openIncident(ctx context.Context, rule alertbiz.Rule, candidate candidate, query monitoringbiz.Query, now time.Time) error {
	incident, event, err := e.newMetricIncident(rule, candidate, query, now)
	if err != nil {
		return err
	}
	_, err = e.repository.CreateIncident(ctx, incident, event)
	return err
}

func (e *Evaluator) newMetricIncident(rule alertbiz.Rule, candidate candidate, query monitoringbiz.Query, now time.Time) (alertbiz.Incident, audit.Event, error) {
	incidentID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	timelineID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	auditID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, audit.Event{}, err
	}
	points := candidate.series.Points
	if len(points) > alertbiz.MaximumEvidencePoints {
		points = points[len(points)-alertbiz.MaximumEvidencePoints:]
	}
	evidencePoints := make([]alertbiz.EvidencePoint, len(points))
	for index, point := range points {
		evidencePoints[index] = alertbiz.EvidencePoint{Timestamp: point.Timestamp, Value: point.Value}
	}
	scope := effectiveScope(rule, candidate)
	incident := alertbiz.Incident{ID: incidentID, OrganizationID: rule.OrganizationID, ProjectID: rule.ProjectID,
		RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity, Status: alertbiz.IncidentOpen,
		Scope: scope, Evidence: alertbiz.Evidence{CapturedAt: now, WindowFrom: query.From, WindowTo: query.To,
			Metric: rule.Metric, Observed: candidate.value, Threshold: rule.Threshold, Points: evidencePoints},
		Version: 1, OpenedAt: now, UpdatedAt: now, Timeline: []alertbiz.TimelineEntry{{
			ID: timelineID, Action: "opened", ActorID: systemActor, CreatedAt: now,
		}},
	}
	event := audit.Event{ID: auditID, OrganizationID: rule.OrganizationID,
		ProjectID: rule.ProjectID, ActorID: systemActor, Action: "alert_incident.opened",
		ResourceType: "alert_incident", ResourceID: incidentID, CreatedAt: now}
	return incident, event, nil
}

func (e *Evaluator) resolveIncident(ctx context.Context, incident alertbiz.Incident, now time.Time) error {
	resolved, expected, event, err := e.recoveredIncident(incident, now)
	if err != nil {
		return err
	}
	_, err = e.repository.SaveIncident(ctx, resolved, expected, event)
	return err
}

func (e *Evaluator) recoveredIncident(incident alertbiz.Incident, now time.Time) (alertbiz.Incident, uint64, audit.Event, error) {
	timelineID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, 0, audit.Event{}, err
	}
	auditID, err := e.newID()
	if err != nil {
		return alertbiz.Incident{}, 0, audit.Event{}, err
	}
	expected := incident.Version
	incident.Version++
	incident.Status = alertbiz.IncidentResolved
	incident.ResolvedAt = &now
	incident.SilencedUntil = nil
	incident.SilenceReason = ""
	incident.UpdatedAt = now
	incident.Timeline = appendBounded(incident.Timeline, alertbiz.TimelineEntry{ID: timelineID, Action: "recovered", ActorID: systemActor, CreatedAt: now})
	event := audit.Event{ID: auditID,
		OrganizationID: incident.OrganizationID, ProjectID: incident.ProjectID, ActorID: systemActor,
		Action: "alert_incident.recovered", ResourceType: "alert_incident", ResourceID: incident.ID, CreatedAt: now}
	return incident, expected, event, nil
}

func (e *Evaluator) transitionToMetricIncident(ctx context.Context, current alertbiz.Incident, rule alertbiz.Rule,
	candidate candidate, query monitoringbiz.Query, now time.Time) error {
	recovered, expected, recoveredEvent, err := e.recoveredIncident(current, now)
	if err != nil {
		return err
	}
	replacement, openedEvent, err := e.newMetricIncident(rule, candidate, query, now)
	if err != nil {
		return err
	}
	_, err = e.repository.TransitionIncident(ctx, recovered, expected, recoveredEvent, replacement, openedEvent)
	return err
}

func (e *Evaluator) transitionToSLOBurnRateIncident(ctx context.Context, current alertbiz.Incident, rule alertbiz.Rule,
	objective slobiz.Objective, shortBurnRate, longBurnRate float64, now time.Time) error {
	recovered, expected, recoveredEvent, err := e.recoveredIncident(current, now)
	if err != nil {
		return err
	}
	replacement, openedEvent, err := e.newSLOBurnRateIncident(rule, objective, shortBurnRate, longBurnRate, now)
	if err != nil {
		return err
	}
	_, err = e.repository.TransitionIncident(ctx, recovered, expected, recoveredEvent, replacement, openedEvent)
	return err
}

func (e *Evaluator) reopenIncident(ctx context.Context, incident alertbiz.Incident, now time.Time) error {
	timelineID, err := e.newID()
	if err != nil {
		return err
	}
	auditID, err := e.newID()
	if err != nil {
		return err
	}
	expected := incident.Version
	incident.Version++
	incident.Status = alertbiz.IncidentOpen
	incident.SilencedUntil = nil
	incident.SilenceReason = ""
	incident.UpdatedAt = now
	incident.Timeline = appendBounded(incident.Timeline, alertbiz.TimelineEntry{ID: timelineID, Action: "silence_expired", ActorID: systemActor, CreatedAt: now})
	_, err = e.repository.SaveIncident(ctx, incident, expected, audit.Event{ID: auditID,
		OrganizationID: incident.OrganizationID, ProjectID: incident.ProjectID, ActorID: systemActor,
		Action: "alert_incident.silence_expired", ResourceType: "alert_incident", ResourceID: incident.ID, CreatedAt: now})
	return err
}

func appendBounded(values []alertbiz.TimelineEntry, value alertbiz.TimelineEntry) []alertbiz.TimelineEntry {
	values = append(values, value)
	if len(values) > alertbiz.MaximumTimelineEntries {
		values = values[len(values)-alertbiz.MaximumTimelineEntries:]
	}
	return values
}

type Loop struct {
	evaluator        *Evaluator
	pollInterval     time.Duration
	operationTimeout time.Duration
	onError          func(error)
}

func NewLoop(evaluator *Evaluator, pollInterval, operationTimeout time.Duration, onError func(error)) (*Loop, error) {
	if evaluator == nil || pollInterval < 10*time.Second || pollInterval > 10*time.Minute ||
		operationTimeout < time.Second || operationTimeout > pollInterval || onError == nil {
		return nil, errors.New("alert evaluator loop is invalid")
	}
	return &Loop{evaluator: evaluator, pollInterval: pollInterval, operationTimeout: operationTimeout, onError: onError}, nil
}

func (l *Loop) Run(ctx context.Context) error {
	ticker := time.NewTicker(l.pollInterval)
	defer ticker.Stop()
	for {
		operationContext, cancel := context.WithTimeout(ctx, l.operationTimeout)
		_, err := l.evaluator.Evaluate(operationContext)
		cancel()
		if err != nil {
			l.onError(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
