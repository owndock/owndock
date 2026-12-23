package biz

import (
	"context"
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

func (u *UseCase) Search(ctx context.Context, principal security.Principal, allowedProjects []string, query Query) (SearchResult, error) {
	if err := RequireRead(principal); err != nil {
		return SearchResult{}, err
	}
	if u == nil || u.reader == nil || query.Validate(u.now().UTC(), u.retention) != nil {
		return SearchResult{}, ErrInvalidQuery
	}
	if !slices.Contains(allowedProjects, query.ProjectID) {
		return SearchResult{}, security.ErrForbidden
	}
	result, err := u.reader.Search(ctx, principal.OrganizationID, query)
	if err != nil {
		return SearchResult{}, err
	}
	if !validSearchResult(result, query) {
		return SearchResult{}, ErrInvalidResult
	}
	return result, nil
}

func (u *UseCase) Get(ctx context.Context, principal security.Principal, allowedProjects []string, query DetailQuery) (Detail, error) {
	if err := RequireRead(principal); err != nil {
		return Detail{}, err
	}
	if u == nil || u.reader == nil || query.Validate(u.now().UTC(), u.retention) != nil {
		return Detail{}, ErrInvalidQuery
	}
	if !slices.Contains(allowedProjects, query.ProjectID) {
		return Detail{}, security.ErrForbidden
	}
	detail, err := u.reader.Get(ctx, principal.OrganizationID, query)
	if err != nil {
		return Detail{}, err
	}
	if !validDetail(detail, query) {
		return Detail{}, ErrInvalidResult
	}
	return detail, nil
}

func validSearchResult(result SearchResult, query Query) bool {
	switch result.Status {
	case StatusUnavailable:
		return result.AvailabilityReason != "" && len(result.Traces) == 0
	case StatusNoData:
		return len(result.Traces) == 0
	case StatusAvailable:
		if len(result.Traces) == 0 || len(result.Traces) > query.Limit {
			return false
		}
	default:
		return false
	}
	for _, trace := range result.Traces {
		if !traceIDPattern.MatchString(trace.TraceID) || trace.ProjectID != query.ProjectID ||
			trace.StartTime.Before(query.From) || trace.StartTime.After(query.To) ||
			trace.Duration < 0 || trace.Duration > MaximumDuration || trace.SpanCount < 0 {
			return false
		}
	}
	return true
}

func validDetail(detail Detail, query DetailQuery) bool {
	if detail.Summary.TraceID != query.TraceID || detail.Summary.ProjectID != query.ProjectID ||
		len(detail.Spans) == 0 || len(detail.Spans) > MaximumSpans {
		return false
	}
	for _, span := range detail.Spans {
		if span.SpanID == "" || span.Name == "" || span.ServiceName == "" ||
			span.StartTime.Before(query.From) || span.StartTime.After(query.To) ||
			span.Duration < 0 || len(span.Attributes) > 32 {
			return false
		}
		for key, value := range span.Attributes {
			if key == "" || len(value) > MaximumAttributeLen {
				return false
			}
		}
	}
	return true
}
