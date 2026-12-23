package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

type ProjectScopeResolver func(context.Context, security.Principal) ([]string, error)

type HTTP struct {
	useCase  *biz.UseCase
	projects ProjectScopeResolver
}

func NewHTTP(useCase *biz.UseCase, projects ProjectScopeResolver) *HTTP {
	return &HTTP{useCase: useCase, projects: projects}
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/monitoring/query" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if s == nil || s.useCase == nil || s.useCase.Retention() <= 0 || s.projects == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "monitoring_unavailable")
		return
	}
	query, err := parseQuery(r)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_monitoring_query")
		return
	}
	projectIDs, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	result, err := s.useCase.Query(r.Context(), principal, projectIDs, query)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, responseFromResult(query, result, s.useCase.Retention(), time.Now().UTC()))
}

func parseQuery(r *http.Request) (biz.Query, error) {
	values := r.URL.Query()
	from, err := time.Parse(time.RFC3339, values.Get("from"))
	if err != nil {
		return biz.Query{}, err
	}
	to, err := time.Parse(time.RFC3339, values.Get("to"))
	if err != nil {
		return biz.Query{}, err
	}
	step, err := time.ParseDuration(values.Get("step"))
	if err != nil {
		return biz.Query{}, err
	}
	return biz.Query{
		From: from.UTC(), To: to.UTC(), Step: step,
		ProjectID:       strings.TrimSpace(values.Get("project_id")),
		ApplicationID:   strings.TrimSpace(values.Get("application_id")),
		EnvironmentID:   strings.TrimSpace(values.Get("environment_id")),
		ReleaseID:       strings.TrimSpace(values.Get("release_id")),
		RuntimeTargetID: strings.TrimSpace(values.Get("runtime_target_id")),
		ManagedHostID:   strings.TrimSpace(values.Get("managed_host_id")),
		InstanceID:      strings.TrimSpace(values.Get("instance_id")),
	}, nil
}

type pointResponse struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}

type seriesResponse struct {
	Metric          string          `json:"metric"`
	Unit            string          `json:"unit"`
	ProjectID       string          `json:"project_id,omitempty"`
	ApplicationID   string          `json:"application_id,omitempty"`
	EnvironmentID   string          `json:"environment_id,omitempty"`
	ReleaseID       string          `json:"release_id,omitempty"`
	RuntimeTargetID string          `json:"runtime_target_id,omitempty"`
	ManagedHostID   string          `json:"managed_host_id,omitempty"`
	InstanceID      string          `json:"instance_id,omitempty"`
	Points          []pointResponse `json:"points"`
}

type serviceSummaryResponse struct {
	ProjectID       string  `json:"project_id"`
	ApplicationID   string  `json:"application_id"`
	ApplicationName string  `json:"application_name"`
	RequestCount    uint64  `json:"request_count"`
	ErrorCount      uint64  `json:"error_count"`
	ErrorRate       float64 `json:"error_rate"`
	P95LatencyMS    float64 `json:"p95_latency_ms"`
	IngressBytes    uint64  `json:"ingress_bytes"`
	EgressBytes     uint64  `json:"egress_bytes"`
}

type summaryResponse struct {
	RequestCount uint64  `json:"request_count"`
	ErrorCount   uint64  `json:"error_count"`
	ErrorRate    float64 `json:"error_rate"`
	P50LatencyMS float64 `json:"p50_latency_ms"`
	P95LatencyMS float64 `json:"p95_latency_ms"`
	P99LatencyMS float64 `json:"p99_latency_ms"`
	IngressBytes uint64  `json:"ingress_bytes"`
	EgressBytes  uint64  `json:"egress_bytes"`
}

type response struct {
	Status             biz.Status               `json:"status"`
	AvailabilityReason string                   `json:"availability_reason,omitempty"`
	GeneratedAt        time.Time                `json:"generated_at"`
	From               time.Time                `json:"from"`
	To                 time.Time                `json:"to"`
	StepSeconds        int64                    `json:"step_seconds"`
	RetentionSeconds   int64                    `json:"retention_seconds"`
	MaximumPoints      int                      `json:"maximum_points"`
	MaximumSeries      int                      `json:"maximum_series"`
	Truncated          bool                     `json:"truncated"`
	Summary            *summaryResponse         `json:"summary,omitempty"`
	Services           []serviceSummaryResponse `json:"services"`
	Series             []seriesResponse         `json:"series"`
}

func responseFromResult(query biz.Query, result biz.Result, retention time.Duration, generatedAt time.Time) response {
	output := response{
		Status: result.Status, AvailabilityReason: result.AvailabilityReason,
		GeneratedAt: generatedAt, From: query.From, To: query.To,
		StepSeconds: int64(query.Step.Seconds()), RetentionSeconds: int64(retention.Seconds()),
		MaximumPoints: biz.MaximumPoints, MaximumSeries: biz.MaximumSeries,
		Truncated: result.Truncated,
		Services:  make([]serviceSummaryResponse, 0, len(result.Services)),
		Series:    make([]seriesResponse, 0, len(result.Series)),
	}
	if result.Summary != nil {
		output.Summary = &summaryResponse{
			RequestCount: result.Summary.RequestCount, ErrorCount: result.Summary.ErrorCount,
			ErrorRate: result.Summary.ErrorRate, P50LatencyMS: result.Summary.P50LatencyMS,
			P95LatencyMS: result.Summary.P95LatencyMS, P99LatencyMS: result.Summary.P99LatencyMS,
			IngressBytes: result.Summary.IngressBytes, EgressBytes: result.Summary.EgressBytes,
		}
	}
	for _, item := range result.Services {
		output.Services = append(output.Services, serviceSummaryResponse{
			ProjectID: item.ProjectID, ApplicationID: item.ApplicationID,
			ApplicationName: item.ApplicationName, RequestCount: item.RequestCount,
			ErrorCount: item.ErrorCount, ErrorRate: item.ErrorRate,
			P95LatencyMS: item.P95LatencyMS, IngressBytes: item.IngressBytes,
			EgressBytes: item.EgressBytes,
		})
	}
	for _, item := range result.Series {
		series := seriesResponse{
			Metric: item.Metric, Unit: item.Unit, ProjectID: item.ProjectID,
			ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID,
			ReleaseID: item.ReleaseID, RuntimeTargetID: item.RuntimeTargetID,
			ManagedHostID: item.ManagedHostID, InstanceID: item.InstanceID,
			Points: make([]pointResponse, 0, len(item.Points)),
		}
		for _, point := range item.Points {
			series.Points = append(series.Points, pointResponse{Timestamp: point.Timestamp, Value: point.Value})
		}
		output.Series = append(output.Series, series)
	}
	return output
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, security.ErrUnauthenticated):
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrInvalidQuery):
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_monitoring_query")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
}
