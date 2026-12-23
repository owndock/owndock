package biz

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type UseCase struct {
	reader    Reader
	retention time.Duration
	now       func() time.Time
}

func NewUseCase(reader Reader, retention time.Duration, now func() time.Time) *UseCase {
	if now == nil {
		now = time.Now
	}
	return &UseCase{reader: reader, retention: retention, now: now}
}

func (u *UseCase) Retention() time.Duration {
	if u == nil {
		return 0
	}
	return u.retention
}

func (u *UseCase) Query(
	ctx context.Context,
	principal security.Principal,
	allowedProjectIDs []string,
	query Query,
) (Result, error) {
	if err := RequireRead(principal); err != nil {
		return Result{}, err
	}
	if u == nil || u.reader == nil || query.Validate(u.now().UTC(), u.retention) != nil {
		return Result{}, ErrInvalidQuery
	}
	projectIDs := append([]string(nil), allowedProjectIDs...)
	if query.ProjectID != "" {
		if !slices.Contains(projectIDs, query.ProjectID) {
			return Result{}, security.ErrForbidden
		}
		projectIDs = []string{query.ProjectID}
	}
	truncated := len(projectIDs) > MaximumProjectScope
	if truncated {
		projectIDs = projectIDs[:MaximumProjectScope]
	}
	result, err := u.reader.Query(ctx, principal.OrganizationID, projectIDs, query)
	if err != nil {
		return Result{}, err
	}
	result.Truncated = result.Truncated || truncated
	if !validResult(result, projectIDs, query) {
		return Result{}, ErrInvalidResult
	}
	return result, nil
}

func validResult(result Result, projectIDs []string, query Query) bool {
	if !result.Valid() || len(result.Series) > MaximumSeries || len(result.Services) > MaximumSeries {
		return false
	}
	if result.Summary != nil && (!validRatio(result.Summary.ErrorRate) ||
		!validNonNegative(result.Summary.P50LatencyMS) ||
		!validNonNegative(result.Summary.P95LatencyMS) ||
		!validNonNegative(result.Summary.P99LatencyMS)) {
		return false
	}
	for _, service := range result.Services {
		if !slices.Contains(projectIDs, service.ProjectID) || service.ApplicationID == "" ||
			(query.ApplicationID != "" && service.ApplicationID != query.ApplicationID) ||
			!validRatio(service.ErrorRate) || !validNonNegative(service.P95LatencyMS) {
			return false
		}
	}
	for _, series := range result.Series {
		if len(series.Points) > MaximumPoints ||
			(series.ProjectID != "" && !slices.Contains(projectIDs, series.ProjectID)) ||
			!matchesFilter(query.ProjectID, series.ProjectID) ||
			!matchesFilter(query.ApplicationID, series.ApplicationID) ||
			!matchesFilter(query.EnvironmentID, series.EnvironmentID) ||
			!matchesFilter(query.ReleaseID, series.ReleaseID) ||
			!matchesFilter(query.RuntimeTargetID, series.RuntimeTargetID) ||
			!matchesFilter(query.ManagedHostID, series.ManagedHostID) ||
			!matchesFilter(query.InstanceID, series.InstanceID) {
			return false
		}
		var previous time.Time
		for _, point := range series.Points {
			if point.Timestamp.Before(query.From) || point.Timestamp.After(query.To) ||
				(!previous.IsZero() && point.Timestamp.Before(previous)) ||
				math.IsNaN(point.Value) || math.IsInf(point.Value, 0) {
				return false
			}
			previous = point.Timestamp
		}
	}
	return true
}

func matchesFilter(filter, actual string) bool {
	return filter == "" || filter == actual
}

func validRatio(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 1
}

func validNonNegative(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}
