package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/slo/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

type ProjectRoleResolver func(context.Context, string, string, string) (security.Role, error)

type HTTP struct {
	useCase *biz.UseCase
	roles   ProjectRoleResolver
}

func NewHTTP(useCase *biz.UseCase, roles ProjectRoleResolver) *HTTP {
	return &HTTP{useCase: useCase, roles: roles}
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, r, security.ErrUnauthenticated)
		return
	}
	if s == nil || s.useCase == nil || s.roles == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "slos_unavailable")
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) < 5 || len(segments) > 7 || segments[0] != "api" || segments[1] != "v1" ||
		segments[2] != "projects" || segments[3] == "" || segments[4] != "slos" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if len(r.URL.Query()) != 0 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_slo_query")
		return
	}
	resolved, err := s.projectPrincipal(r.Context(), principal, segments[3])
	if err != nil {
		writeError(w, r, err)
		return
	}
	switch len(segments) {
	case 5:
		s.collection(w, r, resolved, segments[3])
	case 6:
		if segments[5] == "" {
			httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
			return
		}
		s.item(w, r, resolved, segments[3], segments[5])
	case 7:
		if segments[5] == "" || segments[6] != "status" || r.Method != http.MethodGet {
			httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
			return
		}
		status, err := s.useCase.Evaluate(r.Context(), resolved, segments[3], segments[5])
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, statusResponseFromDomain(status))
	}
}

type objectiveRequest struct {
	Name               string        `json:"name"`
	Description        string        `json:"description"`
	Enabled            bool          `json:"enabled"`
	Indicator          biz.Indicator `json:"indicator,omitempty"`
	LatencyThresholdMS uint64        `json:"latency_threshold_ms,omitempty"`
	ObjectivePercent   float64       `json:"objective_percent"`
	Window             biz.Window    `json:"window"`
	ApplicationID      string        `json:"application_id"`
	EnvironmentID      string        `json:"environment_id"`
	ExpectedVersion    uint64        `json:"expected_version,omitempty"`
}

func (r objectiveRequest) input() biz.Input {
	return biz.Input{Name: r.Name, Description: r.Description, Enabled: r.Enabled, ObjectivePercent: r.ObjectivePercent,
		Indicator: r.Indicator, LatencyThresholdMS: r.LatencyThresholdMS,
		Window: r.Window, ApplicationID: r.ApplicationID, EnvironmentID: r.EnvironmentID}
}

func (s *HTTP) collection(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "service_level_objectives")
		if !ok {
			return
		}
		items, err := s.useCase.List(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		output := make([]objectiveResponse, len(items))
		for index, item := range items {
			output[index] = objectiveResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, output, func(item objectiveResponse) string { return item.ID })
	case http.MethodPost:
		var request objectiveRequest
		if !decodeRequest(w, r, &request) {
			return
		}
		if request.ExpectedVersion != 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_slo")
			return
		}
		item, err := s.useCase.Create(r.Context(), principal, projectID, request.input(), httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, objectiveResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) item(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID, objectiveID string) {
	switch r.Method {
	case http.MethodGet:
		item, err := s.useCase.Get(r.Context(), principal, projectID, objectiveID)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, objectiveResponseFromDomain(item))
	case http.MethodPatch:
		var request objectiveRequest
		if !decodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.Update(r.Context(), principal, projectID, objectiveID, request.ExpectedVersion, request.input(), httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, objectiveResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

type objectiveResponse struct {
	ID                 string        `json:"id"`
	ProjectID          string        `json:"project_id"`
	Name               string        `json:"name"`
	Description        string        `json:"description"`
	Enabled            bool          `json:"enabled"`
	Indicator          biz.Indicator `json:"indicator"`
	LatencyThresholdMS uint64        `json:"latency_threshold_ms,omitempty"`
	ObjectivePercent   float64       `json:"objective_percent"`
	Window             biz.Window    `json:"window"`
	ApplicationID      string        `json:"application_id"`
	EnvironmentID      string        `json:"environment_id,omitempty"`
	Version            uint64        `json:"version"`
	CreatedBy          string        `json:"created_by"`
	UpdatedBy          string        `json:"updated_by"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
}

func objectiveResponseFromDomain(item biz.Objective) objectiveResponse {
	return objectiveResponse{ID: item.ID, ProjectID: item.ProjectID, Name: item.Name, Description: item.Description,
		Enabled: item.Enabled, Indicator: normalizedIndicator(item.Indicator), LatencyThresholdMS: item.LatencyThresholdMS,
		ObjectivePercent: item.ObjectivePercent, Window: item.Window,
		ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID, Version: item.Version,
		CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
}

type statusResponse struct {
	Status                      string        `json:"status"`
	Indicator                   biz.Indicator `json:"indicator"`
	AvailabilityReason          string        `json:"availability_reason,omitempty"`
	GeneratedAt                 time.Time     `json:"generated_at"`
	From                        time.Time     `json:"from"`
	To                          time.Time     `json:"to"`
	RequestCount                uint64        `json:"request_count"`
	BadEventCount               uint64        `json:"bad_event_count"`
	ErrorCount                  *uint64       `json:"error_count,omitempty"`
	LatencyThresholdMS          uint64        `json:"latency_threshold_ms,omitempty"`
	ObservedCompliancePercent   *float64      `json:"observed_compliance_percent,omitempty"`
	ObservedAvailabilityPercent *float64      `json:"observed_availability_percent,omitempty"`
	AllowedBadEventPercent      float64       `json:"allowed_bad_event_percent"`
	AllowedErrorPercent         *float64      `json:"allowed_error_percent,omitempty"`
	ErrorBudgetConsumedPercent  *float64      `json:"error_budget_consumed_percent,omitempty"`
	ErrorBudgetRemainingPercent *float64      `json:"error_budget_remaining_percent,omitempty"`
	BurnRate                    *float64      `json:"burn_rate,omitempty"`
	BudgetExhausted             *bool         `json:"budget_exhausted,omitempty"`
}

func statusResponseFromDomain(item biz.Status) statusResponse {
	response := statusResponse{Status: string(item.Status), Indicator: normalizedIndicator(item.Indicator),
		AvailabilityReason: item.AvailabilityReason, GeneratedAt: item.GeneratedAt,
		From: item.From, To: item.To, RequestCount: item.RequestCount, BadEventCount: item.BadEventCount,
		LatencyThresholdMS: item.LatencyThresholdMS, ObservedCompliancePercent: item.ObservedCompliancePercent,
		ObservedAvailabilityPercent: item.ObservedAvailabilityPercent, AllowedBadEventPercent: item.AllowedBadEventPercent,
		ErrorBudgetConsumedPercent: item.ErrorBudgetConsumedPercent, ErrorBudgetRemainingPercent: item.ErrorBudgetRemainingPercent,
		BurnRate: item.BurnRate, BudgetExhausted: item.BudgetExhausted}
	if response.Indicator == biz.IndicatorAvailability {
		response.ErrorCount = &response.BadEventCount
		response.AllowedErrorPercent = &response.AllowedBadEventPercent
	}
	return response
}

func normalizedIndicator(value biz.Indicator) biz.Indicator {
	if value == "" {
		return biz.IndicatorAvailability
	}
	return value
}

func (s *HTTP) projectPrincipal(ctx context.Context, principal security.Principal, projectID string) (security.Principal, error) {
	if principal.Role == security.RoleOwner {
		return principal, nil
	}
	role, err := s.roles(ctx, principal.OrganizationID, projectID, principal.UserID)
	if err != nil {
		return security.Principal{}, err
	}
	principal.Role = role
	return principal, nil
}

func decodeRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_json")
		return false
	}
	var extra any
	if decoder.Decode(&extra) == nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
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
	case errors.Is(err, biz.ErrNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "slo_not_found")
	case errors.Is(err, biz.ErrConflict):
		httpx.ErrorRequest(w, r, http.StatusConflict, "slo_conflict")
	case errors.Is(err, biz.ErrInvalidSLO):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_slo")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}
