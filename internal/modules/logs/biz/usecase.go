package biz

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type UseCase struct {
	reader    Reader
	now       func() time.Time
	retention time.Duration
}

func NewUseCase(reader Reader, retention time.Duration, now func() time.Time) *UseCase {
	if now == nil {
		now = time.Now
	}
	return &UseCase{reader: reader, retention: retention, now: now}
}

func (u *UseCase) Query(ctx context.Context, principal security.Principal, allowedProjects []string, query Query) (Result, error) {
	if err := RequireRead(principal); err != nil {
		return Result{}, err
	}
	if u == nil || u.reader == nil || u.retention <= 0 || query.Validate(u.now().UTC(), u.retention) != nil {
		return Result{}, ErrInvalidQuery
	}
	projects := append([]string(nil), allowedProjects...)
	if query.ProjectID != "" {
		if !slices.Contains(projects, query.ProjectID) {
			return Result{}, security.ErrForbidden
		}
		projects = []string{query.ProjectID}
	}
	truncated := len(projects) > MaximumProjectScope
	if truncated {
		projects = projects[:MaximumProjectScope]
	}
	result, err := u.reader.Query(ctx, principal.OrganizationID, projects, query)
	if err != nil {
		return Result{}, err
	}
	result.Truncated = result.Truncated || truncated
	if !validResult(result, projects, query) {
		return Result{}, ErrInvalidResult
	}
	return result, nil
}

func validResult(result Result, projects []string, query Query) bool {
	switch result.Status {
	case StatusUnavailable:
		return result.AvailabilityReason != "" && len(result.Events) == 0
	case StatusNoData:
		return len(result.Events) == 0
	case StatusAvailable:
		if len(result.Events) == 0 || len(result.Events) > query.Limit {
			return false
		}
	default:
		return false
	}
	for _, event := range result.Events {
		if event.ID == "" || event.Timestamp.Before(query.From) || event.Timestamp.After(query.To) ||
			len(event.Message) > MaximumMessageBytes || !slices.Contains(projects, event.ProjectID) ||
			(query.ApplicationID != "" && event.ApplicationID != query.ApplicationID) ||
			(query.EnvironmentID != "" && event.EnvironmentID != query.EnvironmentID) ||
			(query.ManagedHostID != "" && event.ManagedHostID != query.ManagedHostID) ||
			(query.RuntimeTargetID != "" && event.RuntimeTargetID != query.RuntimeTargetID) ||
			(query.InstanceID != "" && event.InstanceID != query.InstanceID) ||
			(query.DeploymentID != "" && event.DeploymentID != query.DeploymentID) ||
			(query.TraceID != "" && event.TraceID != query.TraceID) ||
			(query.Level != "" && event.Level != query.Level) ||
			(query.Text != "" && !strings.Contains(event.Message, query.Text)) {
			return false
		}
	}
	return true
}
