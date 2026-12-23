package service

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/diagnostics/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/security"
)

const maximumRequestBytes = 4 * 1024

type HTTP struct{ useCase *biz.UseCase }

func NewHTTP(useCase *biz.UseCase) *HTTP { return &HTTP{useCase: useCase} }

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, r, security.ErrUnauthenticated)
		return
	}
	if s == nil || s.useCase == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "diagnostics_unavailable")
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) < 5 || len(segments) > 6 || segments[0] != "api" || segments[1] != "v1" ||
		segments[2] != "projects" || segments[3] == "" || segments[4] != "diagnostic-jobs" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	projectID := segments[3]
	if len(segments) == 5 {
		s.collection(w, r, principal, projectID)
		return
	}
	if r.Method != http.MethodGet || segments[5] == "" || len(r.URL.Query()) != 0 {
		if r.Method != http.MethodGet {
			httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		} else {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_query")
		}
		return
	}
	job, err := s.useCase.Get(r.Context(), principal, projectID, segments[5])
	if writeError(w, r, err) {
		return
	}
	httpx.JSON(w, http.StatusOK, responseFromJob(job))
}

func (s *HTTP) collection(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	switch r.Method {
	case http.MethodGet:
		values := r.URL.Query()
		for key := range values {
			if (key != "route_id" && key != "limit") || len(values[key]) != 1 {
				httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_query")
				return
			}
		}
		limit := 50
		var err error
		if raw := values.Get("limit"); raw != "" {
			limit, err = strconv.Atoi(raw)
			if err != nil {
				httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_query")
				return
			}
		}
		items, err := s.useCase.List(r.Context(), principal, projectID, values.Get("route_id"), limit)
		if writeError(w, r, err) {
			return
		}
		output := make([]jobResponse, len(items))
		for index, item := range items {
			output[index] = responseFromJob(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
	case http.MethodPost:
		if len(r.URL.Query()) != 0 {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_query")
			return
		}
		var request struct {
			RouteID string `json:"route_id"`
		}
		if !decodeRequest(w, r, &request) {
			return
		}
		job, err := s.useCase.Run(r.Context(), principal, projectID, request.RouteID, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, responseFromJob(job))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func decodeRequest(w http.ResponseWriter, r *http.Request, output any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		httpx.ErrorRequest(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maximumRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_request")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_diagnostic_request")
		return false
	}
	return true
}

type diagnosticStepResponse struct {
	Name                 string    `json:"name"`
	Status               string    `json:"status"`
	DurationMilliseconds int64     `json:"duration_milliseconds"`
	ErrorCode            string    `json:"error_code,omitempty"`
	HTTPStatus           int       `json:"http_status,omitempty"`
	TLSVersion           string    `json:"tls_version,omitempty"`
	CertificateNotAfter  time.Time `json:"certificate_not_after,omitzero"`
}

type jobResponse struct {
	ID              string                   `json:"id"`
	ProjectID       string                   `json:"project_id"`
	RouteID         string                   `json:"route_id"`
	ApplicationID   string                   `json:"application_id"`
	EnvironmentID   string                   `json:"environment_id"`
	RuntimeTargetID string                   `json:"runtime_target_id"`
	ManagedHostID   string                   `json:"managed_host_id"`
	Hostname        string                   `json:"hostname"`
	Port            uint16                   `json:"port"`
	UseTLS          bool                     `json:"use_tls"`
	Status          biz.Status               `json:"status"`
	FailureCode     string                   `json:"failure_code,omitempty"`
	Addresses       []string                 `json:"resolved_addresses"`
	Steps           []diagnosticStepResponse `json:"steps"`
	CreatedBy       string                   `json:"created_by"`
	CreatedAt       time.Time                `json:"created_at"`
	CompletedAt     *time.Time               `json:"completed_at,omitempty"`
}

func responseFromJob(item biz.Job) jobResponse {
	steps := make([]diagnosticStepResponse, len(item.Steps))
	for index, step := range item.Steps {
		steps[index] = responseFromStep(step)
	}
	return jobResponse{ID: item.ID, ProjectID: item.ProjectID, RouteID: item.RouteID,
		ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID,
		RuntimeTargetID: item.RuntimeTargetID, ManagedHostID: item.ManagedHostID,
		Hostname: item.Hostname, Port: item.Port, UseTLS: item.UseTLS, Status: item.Status,
		FailureCode: item.FailureCode, Addresses: append([]string{}, item.ResolvedAddresses...), Steps: steps,
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt, CompletedAt: item.CompletedAt}
}

func responseFromStep(step agentprotocol.DiagnosticStep) diagnosticStepResponse {
	return diagnosticStepResponse{Name: step.Name, Status: string(step.Status),
		DurationMilliseconds: step.DurationMilliseconds, ErrorCode: step.ErrorCode,
		HTTPStatus: step.HTTPStatus, TLSVersion: step.TLSVersion,
		CertificateNotAfter: step.CertificateNotAfter}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, security.ErrUnauthenticated):
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrInvalid):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_diagnostic_request")
	case errors.Is(err, biz.ErrNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "diagnostic_job_not_found")
	case errors.Is(err, biz.ErrTargetNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "diagnostic_target_not_found")
	case errors.Is(err, biz.ErrUnavailable):
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "diagnostics_unavailable")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}
