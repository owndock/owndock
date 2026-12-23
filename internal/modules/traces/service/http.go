package service

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/traces/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

type ProjectScopeResolver func(context.Context, security.Principal) ([]string, error)

type HTTP struct {
	useCase   *biz.UseCase
	projects  ProjectScopeResolver
	retention time.Duration
	timeout   time.Duration
}

func NewHTTP(useCase *biz.UseCase, projects ProjectScopeResolver, retention, timeout time.Duration) *HTTP {
	return &HTTP{useCase: useCase, projects: projects, retention: retention, timeout: timeout}
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if s == nil || s.useCase == nil || s.projects == nil || s.retention <= 0 || s.timeout <= 0 {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "traces_unavailable")
		return
	}
	projects, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "traces" {
		query, parseErr := parseSearchQuery(r)
		if parseErr != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_query")
			return
		}
		result, searchErr := s.useCase.Search(ctx, principal, projects, query)
		if searchErr != nil {
			writeError(w, r, searchErr)
			return
		}
		httpx.JSON(w, http.StatusOK, searchResponseFromResult(result, query, s.retention))
		return
	}
	if len(segments) == 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "traces" {
		query, parseErr := parseDetailQuery(r, segments[3])
		if parseErr != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_query")
			return
		}
		detail, getErr := s.useCase.Get(ctx, principal, projects, query)
		if getErr != nil {
			writeError(w, r, getErr)
			return
		}
		httpx.JSON(w, http.StatusOK, detailResponse{Status: biz.StatusAvailable, RetentionSeconds: int64(s.retention.Seconds()), Trace: detailFromBiz(detail)})
		return
	}
	httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
}

func parseSearchQuery(r *http.Request) (biz.Query, error) {
	from, to, err := parseWindow(r)
	if err != nil {
		return biz.Query{}, err
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil {
			return biz.Query{}, err
		}
	}
	minDuration, err := parseMilliseconds(r.URL.Query().Get("min_duration_ms"))
	if err != nil {
		return biz.Query{}, err
	}
	maxDuration, err := parseMilliseconds(r.URL.Query().Get("max_duration_ms"))
	if err != nil {
		return biz.Query{}, err
	}
	return biz.Query{
		From: from, To: to, Limit: limit, ProjectID: strings.TrimSpace(r.URL.Query().Get("project_id")),
		ApplicationID: strings.TrimSpace(r.URL.Query().Get("application_id")),
		EnvironmentID: strings.TrimSpace(r.URL.Query().Get("environment_id")),
		DeploymentID:  strings.TrimSpace(r.URL.Query().Get("deployment_id")),
		MinDuration:   minDuration, MaxDuration: maxDuration,
	}, nil
}

func parseDetailQuery(r *http.Request, traceID string) (biz.DetailQuery, error) {
	from, to, err := parseWindow(r)
	return biz.DetailQuery{From: from, To: to, ProjectID: strings.TrimSpace(r.URL.Query().Get("project_id")), TraceID: strings.ToLower(strings.TrimSpace(traceID))}, err
}

func parseWindow(r *http.Request) (time.Time, time.Time, error) {
	from, err := time.Parse(time.RFC3339, strings.TrimSpace(r.URL.Query().Get("from")))
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	to, err := time.Parse(time.RFC3339, strings.TrimSpace(r.URL.Query().Get("to")))
	return from.UTC(), to.UTC(), err
}

func parseMilliseconds(value string) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return 0, nil
	}
	milliseconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || milliseconds < 0 {
		return 0, biz.ErrInvalidQuery
	}
	return time.Duration(milliseconds) * time.Millisecond, nil
}

type summaryResponse struct {
	TraceID         string    `json:"trace_id"`
	ProjectID       string    `json:"project_id"`
	RootServiceName string    `json:"root_service_name"`
	RootSpanName    string    `json:"root_span_name"`
	StartTime       time.Time `json:"start_time"`
	DurationMS      float64   `json:"duration_ms"`
	SpanCount       int       `json:"span_count"`
}

type searchResponse struct {
	Status             biz.Status        `json:"status"`
	AvailabilityReason string            `json:"availability_reason,omitempty"`
	From               time.Time         `json:"from"`
	To                 time.Time         `json:"to"`
	RetentionSeconds   int64             `json:"retention_seconds"`
	Truncated          bool              `json:"truncated"`
	Traces             []summaryResponse `json:"traces"`
}

func searchResponseFromResult(result biz.SearchResult, query biz.Query, retention time.Duration) searchResponse {
	traces := make([]summaryResponse, len(result.Traces))
	for index, trace := range result.Traces {
		traces[index] = summaryFromBiz(trace)
	}
	return searchResponse{Status: result.Status, AvailabilityReason: result.AvailabilityReason,
		From: query.From, To: query.To, RetentionSeconds: int64(retention.Seconds()), Truncated: result.Truncated, Traces: traces}
}

func summaryFromBiz(trace biz.Summary) summaryResponse {
	return summaryResponse{TraceID: trace.TraceID, ProjectID: trace.ProjectID, RootServiceName: trace.RootServiceName,
		RootSpanName: trace.RootSpanName, StartTime: trace.StartTime, DurationMS: float64(trace.Duration) / float64(time.Millisecond), SpanCount: trace.SpanCount}
}

type spanResponse struct {
	SpanID          string            `json:"span_id"`
	ParentSpanID    string            `json:"parent_span_id,omitempty"`
	Name            string            `json:"name"`
	ServiceName     string            `json:"service_name"`
	Kind            string            `json:"kind"`
	Status          string            `json:"status"`
	StartTime       time.Time         `json:"start_time"`
	DurationMS      float64           `json:"duration_ms"`
	ApplicationID   string            `json:"application_id,omitempty"`
	EnvironmentID   string            `json:"environment_id,omitempty"`
	ManagedHostID   string            `json:"managed_host_id,omitempty"`
	RuntimeTargetID string            `json:"runtime_target_id,omitempty"`
	InstanceID      string            `json:"instance_id,omitempty"`
	ReleaseID       string            `json:"release_id,omitempty"`
	DeploymentID    string            `json:"deployment_id,omitempty"`
	Attributes      map[string]string `json:"attributes"`
}

type traceResponse struct {
	Summary   summaryResponse `json:"summary"`
	Spans     []spanResponse  `json:"spans"`
	Truncated bool            `json:"truncated"`
}

type detailResponse struct {
	Status           biz.Status    `json:"status"`
	RetentionSeconds int64         `json:"retention_seconds"`
	Trace            traceResponse `json:"trace"`
}

func detailFromBiz(detail biz.Detail) traceResponse {
	spans := make([]spanResponse, len(detail.Spans))
	for index, span := range detail.Spans {
		spans[index] = spanResponse{SpanID: span.SpanID, ParentSpanID: span.ParentSpanID, Name: span.Name,
			ServiceName: span.ServiceName, Kind: span.Kind, Status: span.Status, StartTime: span.StartTime,
			DurationMS: float64(span.Duration) / float64(time.Millisecond), ApplicationID: span.ApplicationID,
			EnvironmentID: span.EnvironmentID, ManagedHostID: span.ManagedHostID, RuntimeTargetID: span.RuntimeTargetID,
			InstanceID: span.InstanceID, ReleaseID: span.ReleaseID, DeploymentID: span.DeploymentID, Attributes: span.Attributes}
	}
	return traceResponse{Summary: summaryFromBiz(detail.Summary), Spans: spans, Truncated: detail.Truncated}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, security.ErrUnauthenticated):
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrInvalidQuery):
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_query")
	case errors.Is(err, biz.ErrNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "trace_not_found")
	case errors.Is(err, biz.ErrUnavailable):
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "traces_unavailable")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
}
