package biz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type IDGenerator func() (string, error)

type UseCase struct {
	repository  Repository
	maintenance MaintenanceRepository
	newID       IDGenerator
	now         func() time.Time
	assignees   AssigneeResolver
	slos        SLOResolver
}

type AssigneeResolver interface {
	CanAssign(context.Context, string, string, string) (bool, error)
}

type SLOResolver interface {
	ResolveSLO(context.Context, string, string, string) (SLODefinition, error)
}

type SLODefinition struct {
	ApplicationID string
	EnvironmentID string
	Window        time.Duration
}

func NewUseCase(repository Repository, newID IDGenerator, now func() time.Time) *UseCase {
	if now == nil {
		now = time.Now
	}
	return &UseCase{repository: repository, newID: newID, now: now}
}

func (u *UseCase) WithAssigneeResolver(resolver AssigneeResolver) *UseCase {
	u.assignees = resolver
	return u
}

func (u *UseCase) WithSLOResolver(resolver SLOResolver) *UseCase {
	u.slos = resolver
	return u
}

func (u *UseCase) WithMaintenanceWindows(repository MaintenanceRepository) *UseCase {
	if u != nil {
		u.maintenance = repository
	}
	return u
}

func (u *UseCase) ready() bool {
	return u != nil && u.repository != nil && u.newID != nil && u.now != nil
}

func (u *UseCase) CreateRule(ctx context.Context, principal security.Principal, projectID string, input RuleInput, requestID string) (Rule, error) {
	if err := principal.Require(security.PermissionAlertRuleManage); err != nil {
		return Rule{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || input.Validate() != nil {
		return Rule{}, ErrInvalidRule
	}
	input, err := u.resolveSLOInput(ctx, principal.OrganizationID, projectID, input)
	if err != nil {
		return Rule{}, err
	}
	ruleID, err := u.newID()
	if err != nil {
		return Rule{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Rule{}, err
	}
	now := u.now().UTC()
	rule := Rule{
		ID: ruleID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		Name: strings.TrimSpace(input.Name), Description: strings.TrimSpace(input.Description),
		Enabled: input.Enabled, Severity: input.Severity, Metric: input.Metric,
		Comparator: input.Comparator, Threshold: input.Threshold, ForDuration: input.ForDuration,
		NoDataState: NormalizeNoDataState(input.NoDataState),
		Scope:       input.Scope, SLOBurnRate: cloneSLOBurnRateCondition(input.SLOBurnRate),
		RunbookURL: strings.TrimSpace(input.RunbookURL), Version: 1,
		CreatedBy: principal.UserID, UpdatedBy: principal.UserID, CreatedAt: now, UpdatedAt: now,
	}
	return u.repository.CreateRule(ctx, rule, audit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_rule.created", ResourceType: "alert_rule",
		ResourceID: ruleID, RequestID: requestID, CreatedAt: now,
	})
}

func (u *UseCase) UpdateRule(ctx context.Context, principal security.Principal, projectID, ruleID string, expectedVersion uint64, input RuleInput, requestID string) (Rule, error) {
	if err := principal.Require(security.PermissionAlertRuleManage); err != nil {
		return Rule{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || strings.TrimSpace(ruleID) == "" || expectedVersion == 0 || input.Validate() != nil {
		return Rule{}, ErrInvalidRule
	}
	input, err := u.resolveSLOInput(ctx, principal.OrganizationID, projectID, input)
	if err != nil {
		return Rule{}, err
	}
	current, err := u.repository.GetRule(ctx, principal.OrganizationID, projectID, ruleID)
	if err != nil {
		return Rule{}, err
	}
	if current.Version != expectedVersion {
		return Rule{}, ErrConflict
	}
	auditID, err := u.newID()
	if err != nil {
		return Rule{}, err
	}
	now := u.now().UTC()
	current.Name = strings.TrimSpace(input.Name)
	current.Description = strings.TrimSpace(input.Description)
	current.Enabled = input.Enabled
	current.Severity = input.Severity
	current.Metric = input.Metric
	current.Comparator = input.Comparator
	current.Threshold = input.Threshold
	current.ForDuration = input.ForDuration
	current.NoDataState = NormalizeNoDataState(input.NoDataState)
	current.Scope = input.Scope
	current.SLOBurnRate = cloneSLOBurnRateCondition(input.SLOBurnRate)
	current.RunbookURL = strings.TrimSpace(input.RunbookURL)
	current.Version++
	current.UpdatedBy = principal.UserID
	current.UpdatedAt = now
	return u.repository.SaveRule(ctx, current, expectedVersion, audit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_rule.updated", ResourceType: "alert_rule",
		ResourceID: ruleID, RequestID: requestID, CreatedAt: now,
	})
}

func (u *UseCase) resolveSLOInput(ctx context.Context, organizationID, projectID string, input RuleInput) (RuleInput, error) {
	if input.Metric != MetricSLOBurnRate {
		return input, nil
	}
	if u.slos == nil || input.SLOBurnRate == nil {
		return RuleInput{}, ErrInvalidRule
	}
	objective, err := u.slos.ResolveSLO(ctx, organizationID, projectID, input.SLOBurnRate.SLOID)
	if errors.Is(err, ErrNotFound) {
		return RuleInput{}, ErrInvalidRule
	}
	if err != nil {
		return RuleInput{}, err
	}
	if input.SLOBurnRate.LongWindow > objective.Window {
		return RuleInput{}, ErrInvalidRule
	}
	input.SLOBurnRate.SLOID = strings.TrimSpace(input.SLOBurnRate.SLOID)
	input.Scope = Scope{ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID}
	return input, nil
}

func cloneSLOBurnRateCondition(value *SLOBurnRateCondition) *SLOBurnRateCondition {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

func (u *UseCase) CreateMaintenanceWindow(ctx context.Context, principal security.Principal, projectID string, input MaintenanceWindowInput, requestID string) (MaintenanceWindow, error) {
	if err := principal.Require(security.PermissionAlertRuleManage); err != nil {
		return MaintenanceWindow{}, err
	}
	if !u.ready() || u.maintenance == nil {
		return MaintenanceWindow{}, ErrInvalidMaintenanceWindow
	}
	now := u.now().UTC()
	if strings.TrimSpace(projectID) == "" || input.Validate(now) != nil {
		return MaintenanceWindow{}, ErrInvalidMaintenanceWindow
	}
	windowID, err := u.newID()
	if err != nil {
		return MaintenanceWindow{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return MaintenanceWindow{}, err
	}
	window := MaintenanceWindow{
		ID: windowID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		Name: strings.TrimSpace(input.Name), Reason: strings.TrimSpace(input.Reason), Enabled: input.Enabled,
		Scope: input.Scope, StartsAt: input.StartsAt.UTC(), EndsAt: input.EndsAt.UTC(), Version: 1,
		CreatedBy: principal.UserID, UpdatedBy: principal.UserID, CreatedAt: now, UpdatedAt: now,
	}
	return u.maintenance.CreateMaintenanceWindow(ctx, window, audit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_maintenance_window.created", ResourceType: "alert_maintenance_window",
		ResourceID: windowID, RequestID: requestID, CreatedAt: now,
	})
}

func (u *UseCase) UpdateMaintenanceWindow(ctx context.Context, principal security.Principal, projectID, windowID string, expectedVersion uint64, input MaintenanceWindowInput, requestID string) (MaintenanceWindow, error) {
	if err := principal.Require(security.PermissionAlertRuleManage); err != nil {
		return MaintenanceWindow{}, err
	}
	if !u.ready() || u.maintenance == nil {
		return MaintenanceWindow{}, ErrInvalidMaintenanceWindow
	}
	now := u.now().UTC()
	if strings.TrimSpace(projectID) == "" || strings.TrimSpace(windowID) == "" ||
		expectedVersion == 0 || input.Validate(now) != nil {
		return MaintenanceWindow{}, ErrInvalidMaintenanceWindow
	}
	current, err := u.maintenance.GetMaintenanceWindow(ctx, principal.OrganizationID, projectID, windowID)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if current.Version != expectedVersion || !current.EndsAt.After(now) {
		return MaintenanceWindow{}, ErrConflict
	}
	auditID, err := u.newID()
	if err != nil {
		return MaintenanceWindow{}, err
	}
	current.Name = strings.TrimSpace(input.Name)
	current.Reason = strings.TrimSpace(input.Reason)
	current.Enabled = input.Enabled
	current.Scope = input.Scope
	current.StartsAt = input.StartsAt.UTC()
	current.EndsAt = input.EndsAt.UTC()
	current.Version++
	current.UpdatedBy = principal.UserID
	current.UpdatedAt = now
	return u.maintenance.SaveMaintenanceWindow(ctx, current, expectedVersion, audit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "alert_maintenance_window.updated", ResourceType: "alert_maintenance_window",
		ResourceID: windowID, RequestID: requestID, CreatedAt: now,
	})
}

func (u *UseCase) ListMaintenanceWindows(ctx context.Context, principal security.Principal, projectID string) ([]MaintenanceWindow, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return nil, err
	}
	if !u.ready() || u.maintenance == nil || strings.TrimSpace(projectID) == "" {
		return nil, ErrInvalidMaintenanceWindow
	}
	return u.maintenance.ListMaintenanceWindows(ctx, principal.OrganizationID, projectID)
}

func (u *UseCase) GetMaintenanceWindow(ctx context.Context, principal security.Principal, projectID, windowID string) (MaintenanceWindow, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return MaintenanceWindow{}, err
	}
	if !u.ready() || u.maintenance == nil || strings.TrimSpace(projectID) == "" || strings.TrimSpace(windowID) == "" {
		return MaintenanceWindow{}, ErrInvalidMaintenanceWindow
	}
	return u.maintenance.GetMaintenanceWindow(ctx, principal.OrganizationID, projectID, windowID)
}

func (u *UseCase) ListRules(ctx context.Context, principal security.Principal, projectID string) ([]Rule, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return nil, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" {
		return nil, ErrInvalidRule
	}
	return u.repository.ListRules(ctx, principal.OrganizationID, projectID)
}

func (u *UseCase) GetRule(ctx context.Context, principal security.Principal, projectID, ruleID string) (Rule, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return Rule{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || strings.TrimSpace(ruleID) == "" {
		return Rule{}, ErrInvalidRule
	}
	return u.repository.GetRule(ctx, principal.OrganizationID, projectID, ruleID)
}

func (u *UseCase) ListIncidents(ctx context.Context, principal security.Principal, allowedProjectIDs []string, filter IncidentFilter) ([]Incident, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return nil, err
	}
	if !u.ready() || filter.Limit < 1 || filter.Limit > MaximumIncidentPage ||
		(filter.Status != "" && !filter.Status.Valid()) || (filter.Severity != "" && !filter.Severity.Valid()) {
		return nil, ErrInvalidAction
	}
	filter.ProjectIDs = append([]string(nil), allowedProjectIDs...)
	if len(filter.ProjectIDs) == 0 {
		return []Incident{}, nil
	}
	return u.repository.ListIncidents(ctx, principal.OrganizationID, filter)
}

func (u *UseCase) GetIncident(ctx context.Context, principal security.Principal, allowedProjectIDs []string, incidentID string) (Incident, error) {
	if err := principal.Require(security.PermissionAlertRead); err != nil {
		return Incident{}, err
	}
	if !u.ready() || strings.TrimSpace(incidentID) == "" {
		return Incident{}, ErrInvalidAction
	}
	incident, err := u.repository.GetIncident(ctx, principal.OrganizationID, incidentID)
	if err != nil {
		return Incident{}, err
	}
	if !slices.Contains(allowedProjectIDs, incident.ProjectID) {
		return Incident{}, security.ErrForbidden
	}
	return incident, nil
}

type ActionInput struct {
	ExpectedVersion uint64
	AssigneeID      string
	Reason          string
	SilencedUntil   time.Time
}

func (u *UseCase) Acknowledge(ctx context.Context, principal security.Principal, incident Incident, input ActionInput, requestID string) (Incident, error) {
	return u.mutateIncident(ctx, principal, incident, input, requestID, "acknowledged", func(item *Incident, now time.Time) error {
		if item.Status == IncidentResolved || item.Status == IncidentSilenced {
			return ErrInvalidAction
		}
		item.Status = IncidentAcknowledged
		return nil
	})
}

func (u *UseCase) Assign(ctx context.Context, principal security.Principal, incident Incident, input ActionInput, requestID string) (Incident, error) {
	assigneeID := strings.TrimSpace(input.AssigneeID)
	if u == nil || u.assignees == nil || assigneeID == "" || len(assigneeID) > 200 {
		return Incident{}, ErrInvalidAction
	}
	allowed, err := u.assignees.CanAssign(ctx, principal.OrganizationID, incident.ProjectID, assigneeID)
	if err != nil {
		return Incident{}, err
	}
	if !allowed {
		return Incident{}, ErrInvalidAction
	}
	return u.mutateIncident(ctx, principal, incident, input, requestID, "assigned", func(item *Incident, _ time.Time) error {
		if item.Status == IncidentResolved {
			return ErrInvalidAction
		}
		item.AssigneeID = assigneeID
		return nil
	})
}

func (u *UseCase) Silence(ctx context.Context, principal security.Principal, incident Incident, input ActionInput, requestID string) (Incident, error) {
	return u.mutateIncident(ctx, principal, incident, input, requestID, "silenced", func(item *Incident, now time.Time) error {
		reason := strings.TrimSpace(input.Reason)
		until := input.SilencedUntil.UTC()
		if item.Status == IncidentResolved || reason == "" || len(reason) > 500 ||
			until.Before(now.Add(5*time.Minute)) || until.After(now.Add(30*24*time.Hour)) {
			return ErrInvalidAction
		}
		item.Status = IncidentSilenced
		item.SilenceReason = reason
		item.SilencedUntil = &until
		return nil
	})
}

func (u *UseCase) Resolve(ctx context.Context, principal security.Principal, incident Incident, input ActionInput, requestID string) (Incident, error) {
	return u.mutateIncident(ctx, principal, incident, input, requestID, "resolved", func(item *Incident, now time.Time) error {
		if item.Status == IncidentResolved {
			return ErrInvalidAction
		}
		item.Status = IncidentResolved
		item.ResolvedAt = &now
		item.SilencedUntil = nil
		item.SilenceReason = ""
		return nil
	})
}

func (u *UseCase) mutateIncident(ctx context.Context, principal security.Principal, incident Incident, input ActionInput, requestID, action string, mutate func(*Incident, time.Time) error) (Incident, error) {
	if err := principal.Require(security.PermissionAlertIncidentManage); err != nil {
		return Incident{}, err
	}
	if !u.ready() || mutate == nil || input.ExpectedVersion == 0 || incident.Version != input.ExpectedVersion || incident.OrganizationID != principal.OrganizationID {
		return Incident{}, ErrConflict
	}
	now := u.now().UTC()
	if err := mutate(&incident, now); err != nil {
		return Incident{}, err
	}
	timelineID, err := u.newID()
	if err != nil {
		return Incident{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Incident{}, err
	}
	incident.Version++
	incident.UpdatedAt = now
	incident.Timeline = append(incident.Timeline, TimelineEntry{
		ID: timelineID, Action: action, ActorID: principal.UserID,
		Note: strings.TrimSpace(input.Reason), CreatedAt: now,
	})
	if len(incident.Timeline) > MaximumTimelineEntries {
		incident.Timeline = incident.Timeline[len(incident.Timeline)-MaximumTimelineEntries:]
	}
	return u.repository.SaveIncident(ctx, incident, input.ExpectedVersion, audit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: incident.ProjectID,
		ActorID: principal.UserID, Action: "alert_incident." + action, ResourceType: "alert_incident",
		ResourceID: incident.ID, RequestID: requestID, CreatedAt: now,
	})
}
