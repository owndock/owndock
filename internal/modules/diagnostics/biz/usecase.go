package biz

import (
	"context"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type UseCase struct {
	repository Repository
	resolver   TargetResolver
	executor   Executor
	newID      func() (string, error)
	now        func() time.Time
	timeout    time.Duration
}

func NewUseCase(repository Repository, resolver TargetResolver, executor Executor, newID func() (string, error), now func() time.Time, timeout time.Duration) (*UseCase, error) {
	if repository == nil || resolver == nil || executor == nil || newID == nil || now == nil || timeout < time.Second || timeout > 30*time.Second {
		return nil, ErrUnavailable
	}
	return &UseCase{repository: repository, resolver: resolver, executor: executor, newID: newID, now: now, timeout: timeout}, nil
}

func (u *UseCase) Run(ctx context.Context, principal security.Principal, projectID, routeID, requestID string) (Job, error) {
	if err := principal.Require(security.PermissionDiagnosticRun); err != nil {
		return Job{}, err
	}
	projectID, routeID = strings.TrimSpace(projectID), strings.TrimSpace(routeID)
	if projectID == "" || routeID == "" || len(projectID) > 128 || len(routeID) > 128 {
		return Job{}, ErrInvalid
	}
	target, err := u.resolver.ResolveDiagnosticTarget(ctx, principal.OrganizationID, projectID, routeID)
	if err != nil || !target.Valid() || target.OrganizationID != principal.OrganizationID || target.ProjectID != projectID || target.RouteID != routeID {
		if err != nil {
			return Job{}, err
		}
		return Job{}, ErrInvalid
	}
	jobID, err := u.newID()
	if err != nil {
		return Job{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Job{}, err
	}
	started := u.now().UTC()
	job := Job{ID: jobID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		RouteID: routeID, ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID,
		RuntimeTargetID: target.RuntimeTargetID, ManagedHostID: target.ManagedHostID,
		Hostname: target.Hostname, Port: target.Port, UseTLS: target.UseTLS,
		Status: StatusRunning, ResolvedAddresses: []string{}, Steps: []agentprotocol.DiagnosticStep{},
		CreatedBy: principal.UserID, CreatedAt: started, ExpiresAt: started.Add(JobRetention)}
	job, err = u.repository.Create(ctx, job, audit.Event{ID: auditID, OrganizationID: principal.OrganizationID,
		ProjectID: projectID, ActorID: principal.UserID, Action: "diagnostic_job.started",
		ResourceType: "diagnostic_job", ResourceID: jobID, RequestID: requestID, CreatedAt: started})
	if err != nil {
		return Job{}, err
	}

	executionContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), u.timeout)
	result, executionErr := u.executor.ExecuteRouteDiagnostic(executionContext, job.ID, started.Add(u.timeout), target)
	cancel()
	completed := u.now().UTC()
	job.CompletedAt = &completed
	job.Status = StatusSucceeded
	job.ResolvedAddresses = append([]string(nil), result.ResolvedAddresses...)
	job.Steps = append([]agentprotocol.DiagnosticStep(nil), result.Steps...)
	for _, step := range job.Steps {
		if step.Status == agentprotocol.DiagnosticStepFailed {
			job.Status = StatusFailed
			job.FailureCode = step.ErrorCode
			break
		}
	}
	if executionErr != nil {
		job.Status = StatusFailed
		job.FailureCode = "agent_unavailable"
		job.ResolvedAddresses = []string{}
		job.Steps = []agentprotocol.DiagnosticStep{}
	}
	auditID, err = u.newID()
	if err != nil {
		return Job{}, err
	}
	action := "diagnostic_job.completed"
	if job.Status == StatusFailed {
		action = "diagnostic_job.failed"
	}
	return u.repository.Complete(context.WithoutCancel(ctx), job, audit.Event{ID: auditID,
		OrganizationID: principal.OrganizationID, ProjectID: projectID, ActorID: principal.UserID,
		Action: action, ResourceType: "diagnostic_job", ResourceID: jobID,
		RequestID: requestID, CreatedAt: completed})
}

func (u *UseCase) Get(ctx context.Context, principal security.Principal, projectID, jobID string) (Job, error) {
	if err := principal.Require(security.PermissionDiagnosticRead); err != nil {
		return Job{}, err
	}
	if strings.TrimSpace(projectID) == "" || strings.TrimSpace(jobID) == "" || len(projectID) > 128 || len(jobID) > 128 {
		return Job{}, ErrInvalid
	}
	return u.repository.Get(ctx, principal.OrganizationID, projectID, jobID)
}

func (u *UseCase) List(ctx context.Context, principal security.Principal, projectID, routeID string, limit int) ([]Job, error) {
	if err := principal.Require(security.PermissionDiagnosticRead); err != nil {
		return nil, err
	}
	if strings.TrimSpace(projectID) == "" || len(projectID) > 128 || len(strings.TrimSpace(routeID)) > 128 || limit < 1 || limit > MaximumListLimit {
		return nil, ErrInvalid
	}
	return u.repository.List(ctx, principal.OrganizationID, projectID, strings.TrimSpace(routeID), limit)
}
