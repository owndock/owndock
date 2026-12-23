package biz

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type IDGenerator func() (string, error)

type UseCase struct {
	repository Repository
	metrics    MetricsReader
	newID      IDGenerator
	now        func() time.Time
}

func NewUseCase(repository Repository, metrics MetricsReader, newID IDGenerator, now func() time.Time) *UseCase {
	if now == nil {
		now = time.Now
	}
	return &UseCase{repository: repository, metrics: metrics, newID: newID, now: now}
}

func (u *UseCase) ready() bool {
	return u != nil && u.repository != nil && u.metrics != nil && u.newID != nil && u.now != nil
}

func (u *UseCase) Create(ctx context.Context, principal security.Principal, projectID string, input Input, requestID string) (Objective, error) {
	if err := principal.Require(security.PermissionSLOManage); err != nil {
		return Objective{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || input.Validate() != nil {
		return Objective{}, ErrInvalidSLO
	}
	id, err := u.newID()
	if err != nil {
		return Objective{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Objective{}, err
	}
	now := u.now().UTC()
	item := Objective{ID: id, OrganizationID: principal.OrganizationID, ProjectID: strings.TrimSpace(projectID),
		Name: strings.TrimSpace(input.Name), Description: strings.TrimSpace(input.Description), Enabled: input.Enabled,
		Indicator: input.Indicator.normalized(), LatencyThresholdMS: input.LatencyThresholdMS,
		ObjectivePercent: input.ObjectivePercent, Window: input.Window, ApplicationID: strings.TrimSpace(input.ApplicationID),
		EnvironmentID: strings.TrimSpace(input.EnvironmentID), Version: 1, CreatedBy: principal.UserID, UpdatedBy: principal.UserID,
		CreatedAt: now, UpdatedAt: now}
	return u.repository.Create(ctx, item, audit.Event{ID: auditID, OrganizationID: principal.OrganizationID,
		ProjectID: item.ProjectID, ActorID: principal.UserID, Action: "slo.created", ResourceType: "slo",
		ResourceID: id, RequestID: requestID, CreatedAt: now})
}

func (u *UseCase) Update(ctx context.Context, principal security.Principal, projectID, objectiveID string, expectedVersion uint64, input Input, requestID string) (Objective, error) {
	if err := principal.Require(security.PermissionSLOManage); err != nil {
		return Objective{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || strings.TrimSpace(objectiveID) == "" || expectedVersion == 0 || input.Validate() != nil {
		return Objective{}, ErrInvalidSLO
	}
	item, err := u.repository.Get(ctx, principal.OrganizationID, projectID, objectiveID)
	if err != nil {
		return Objective{}, err
	}
	if item.Version != expectedVersion {
		return Objective{}, ErrConflict
	}
	auditID, err := u.newID()
	if err != nil {
		return Objective{}, err
	}
	now := u.now().UTC()
	item.Name, item.Description, item.Enabled = strings.TrimSpace(input.Name), strings.TrimSpace(input.Description), input.Enabled
	item.Indicator, item.LatencyThresholdMS = input.Indicator.normalized(), input.LatencyThresholdMS
	item.ObjectivePercent, item.Window = input.ObjectivePercent, input.Window
	item.ApplicationID, item.EnvironmentID = strings.TrimSpace(input.ApplicationID), strings.TrimSpace(input.EnvironmentID)
	item.Version++
	item.UpdatedBy, item.UpdatedAt = principal.UserID, now
	return u.repository.Save(ctx, item, expectedVersion, audit.Event{ID: auditID, OrganizationID: principal.OrganizationID,
		ProjectID: projectID, ActorID: principal.UserID, Action: "slo.updated", ResourceType: "slo",
		ResourceID: objectiveID, RequestID: requestID, CreatedAt: now})
}

func (u *UseCase) List(ctx context.Context, principal security.Principal, projectID string) ([]Objective, error) {
	if err := principal.Require(security.PermissionSLORead); err != nil {
		return nil, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" {
		return nil, ErrInvalidSLO
	}
	return u.repository.List(ctx, principal.OrganizationID, projectID)
}

func (u *UseCase) Get(ctx context.Context, principal security.Principal, projectID, objectiveID string) (Objective, error) {
	if err := principal.Require(security.PermissionSLORead); err != nil {
		return Objective{}, err
	}
	if !u.ready() || strings.TrimSpace(projectID) == "" || strings.TrimSpace(objectiveID) == "" {
		return Objective{}, ErrInvalidSLO
	}
	return u.repository.Get(ctx, principal.OrganizationID, projectID, objectiveID)
}

func (u *UseCase) Evaluate(ctx context.Context, principal security.Principal, projectID, objectiveID string) (Status, error) {
	item, err := u.Get(ctx, principal, projectID, objectiveID)
	if err != nil {
		return Status{}, err
	}
	to := u.now().UTC()
	from := to.Add(-item.Window.Duration())
	result, err := u.metrics.Query(ctx, principal.OrganizationID, []string{projectID}, MetricQuery{
		From: from, To: to, Step: item.Window.Step(), ProjectID: projectID,
		ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID,
		Indicator: item.Indicator.normalized(), LatencyThresholdMS: item.LatencyThresholdMS,
	})
	if err != nil {
		return Status{}, err
	}
	status := Status{Status: result.Status, Indicator: item.Indicator.normalized(), AvailabilityReason: result.AvailabilityReason,
		GeneratedAt: to, From: from, To: to, LatencyThresholdMS: item.LatencyThresholdMS,
		AllowedBadEventPercent: 100 - item.ObjectivePercent}
	if result.Status != MetricStatusAvailable || result.Summary == nil || result.Summary.RequestCount == 0 {
		if result.Status == MetricStatusAvailable {
			status.Status = MetricStatusNoData
		}
		return status, nil
	}
	status.RequestCount, status.BadEventCount = result.Summary.RequestCount, result.Summary.BadEventCount
	compliance := (1 - result.Summary.BadEventRate) * 100
	allowedErrorRate := (100 - item.ObjectivePercent) / 100
	consumed := result.Summary.BadEventRate / allowedErrorRate * 100
	remaining := math.Max(0, 100-consumed)
	burn := result.Summary.BadEventRate / allowedErrorRate
	exhausted := consumed >= 100
	status.ObservedCompliancePercent = &compliance
	if status.Indicator == IndicatorAvailability {
		status.ObservedAvailabilityPercent = &compliance
	}
	status.ErrorBudgetConsumedPercent = &consumed
	status.ErrorBudgetRemainingPercent = &remaining
	status.BurnRate = &burn
	status.BudgetExhausted = &exhausted
	return status, nil
}
