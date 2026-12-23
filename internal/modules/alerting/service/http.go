package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

type ProjectScopeResolver func(context.Context, security.Principal) ([]string, error)
type ProjectRoleResolver func(context.Context, string, string, string) (security.Role, error)

type HTTP struct {
	useCase       *biz.UseCase
	notifications *biz.NotificationUseCase
	projects      ProjectScopeResolver
	roles         ProjectRoleResolver
	cursorKey     []byte
	now           func() time.Time
}

func NewHTTP(useCase *biz.UseCase, projects ProjectScopeResolver, roles ProjectRoleResolver, cursorKey []byte) (*HTTP, error) {
	if len(cursorKey) < 32 {
		return nil, errors.New("alert cursor signing key is invalid")
	}
	return newHTTP(useCase, projects, roles, cursorKey), nil
}

func newHTTP(useCase *biz.UseCase, projects ProjectScopeResolver, roles ProjectRoleResolver, key []byte) *HTTP {
	return &HTTP{useCase: useCase, projects: projects, roles: roles, cursorKey: append([]byte(nil), key...), now: time.Now}
}

func (s *HTTP) withClock(now func() time.Time) *HTTP {
	if s != nil && now != nil {
		s.now = now
	}
	return s
}

func (s *HTTP) WithNotifications(useCase *biz.NotificationUseCase) *HTTP {
	if s != nil {
		s.notifications = useCase
	}
	return s
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, r, security.ErrUnauthenticated)
		return
	}
	if s == nil || s.useCase == nil || s.projects == nil || s.roles == nil || len(s.cursorKey) < 32 || s.now == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "alerts_unavailable")
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(segments) >= 5 && len(segments) <= 6 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "projects" && segments[3] != "" && segments[4] == "alert-rules":
		s.ruleRoutes(w, r, principal, segments)
	case len(segments) >= 5 && len(segments) <= 6 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "projects" && segments[3] != "" && segments[4] == "alert-channels":
		s.channelRoutes(w, r, principal, segments)
	case len(segments) >= 5 && len(segments) <= 6 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "projects" && segments[3] != "" && segments[4] == "alert-maintenance-windows":
		s.maintenanceWindowRoutes(w, r, principal, segments)
	case len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "alerts":
		s.listIncidents(w, r, principal)
	case len(segments) == 5 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "alerts" && segments[3] != "" && segments[4] == "deliveries":
		s.listDeliveries(w, r, principal, segments[3])
	case len(segments) == 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "alerts" && segments[3] != "":
		s.incidentRoute(w, r, principal, segments[3])
	default:
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
	}
}

type channelRequest struct {
	Name               string                      `json:"name"`
	Kind               biz.ChannelKind             `json:"kind"`
	Enabled            bool                        `json:"enabled"`
	Events             []biz.NotificationEventKind `json:"events"`
	EndpointRef        string                      `json:"endpoint_ref,omitempty"`
	SigningSecretRef   string                      `json:"signing_secret_ref,omitempty"`
	ClearSigningSecret bool                        `json:"clear_signing_secret,omitempty"`
	ExpectedVersion    uint64                      `json:"expected_version,omitempty"`
}

func (s *HTTP) channelRoutes(w http.ResponseWriter, r *http.Request, principal security.Principal, segments []string) {
	if s.notifications == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "alert_notifications_unavailable")
		return
	}
	projectID := segments[3]
	resolved, err := s.projectPrincipal(r.Context(), principal, projectID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if len(segments) == 5 {
		s.channelCollection(w, r, resolved, projectID)
		return
	}
	if segments[5] == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	s.channelItem(w, r, resolved, projectID, segments[5])
}

func (s *HTTP) channelCollection(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	if len(r.URL.Query()) != 0 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.notifications.ListChannels(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		output := make([]channelResponse, len(items))
		for index, item := range items {
			output[index] = channelResponseFromDomain(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
	case http.MethodPost:
		var request channelRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		if request.ExpectedVersion != 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_notification")
			return
		}
		item, err := s.notifications.CreateChannel(r.Context(), principal, projectID, channelInput(request), httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, channelResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) channelItem(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID, channelID string) {
	channelID, action := splitAction(channelID)
	if channelID == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if action == "verify" {
		if r.Method != http.MethodPost {
			httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		var request struct {
			ExpectedVersion uint64 `json:"expected_version"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.notifications.VerifyChannel(r.Context(), principal, projectID, channelID,
			request.ExpectedVersion, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, channelResponseFromDomain(item))
		return
	}
	if action != "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPatch {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	var request channelRequest
	if !httpx.DecodeRequest(w, r, &request) {
		return
	}
	item, err := s.notifications.UpdateChannel(r.Context(), principal, projectID, channelID, request.ExpectedVersion, channelInput(request), httpx.RequestIDFromContext(r.Context()))
	if writeError(w, r, err) {
		return
	}
	httpx.JSON(w, http.StatusOK, channelResponseFromDomain(item))
}

func splitAction(value string) (string, string) {
	if separator := strings.LastIndex(value, ":"); separator >= 0 {
		return value[:separator], value[separator+1:]
	}
	return value, ""
}

func channelInput(request channelRequest) biz.NotificationChannelInput {
	return biz.NotificationChannelInput{Name: request.Name, Kind: request.Kind, Enabled: request.Enabled,
		Events: request.Events, EndpointRef: request.EndpointRef, SigningSecretRef: request.SigningSecretRef,
		ClearSigningSecret: request.ClearSigningSecret}
}

func (s *HTTP) listDeliveries(w http.ResponseWriter, r *http.Request, principal security.Principal, incidentID string) {
	if s.notifications == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "alert_notifications_unavailable")
		return
	}
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if len(r.URL.Query()) != 0 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
		return
	}
	projectIDs, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	incident, err := s.useCase.GetIncident(r.Context(), principal, projectIDs, incidentID)
	if writeError(w, r, err) {
		return
	}
	items, err := s.notifications.ListDeliveries(r.Context(), principal, incident, biz.MaximumDeliveryPage)
	if writeError(w, r, err) {
		return
	}
	output := make([]deliveryResponse, len(items))
	for index, item := range items {
		output[index] = deliveryResponseFromDomain(item)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
}

type maintenanceWindowRequest struct {
	Name            string    `json:"name"`
	Reason          string    `json:"reason"`
	Enabled         bool      `json:"enabled"`
	ApplicationID   string    `json:"application_id,omitempty"`
	EnvironmentID   string    `json:"environment_id,omitempty"`
	RuntimeTargetID string    `json:"runtime_target_id,omitempty"`
	StartsAt        time.Time `json:"starts_at"`
	EndsAt          time.Time `json:"ends_at"`
	ExpectedVersion uint64    `json:"expected_version,omitempty"`
}

func (s *HTTP) maintenanceWindowRoutes(w http.ResponseWriter, r *http.Request, principal security.Principal, segments []string) {
	projectID := segments[3]
	resolved, err := s.projectPrincipal(r.Context(), principal, projectID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if len(segments) == 5 {
		s.maintenanceWindowCollection(w, r, resolved, projectID)
		return
	}
	if segments[5] == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	s.maintenanceWindowItem(w, r, resolved, projectID, segments[5])
}

func (s *HTTP) maintenanceWindowCollection(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	if len(r.URL.Query()) != 0 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.useCase.ListMaintenanceWindows(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		output := make([]maintenanceWindowResponse, len(items))
		for index, item := range items {
			output[index] = maintenanceWindowResponseFromDomain(item, s.now().UTC())
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
	case http.MethodPost:
		var request maintenanceWindowRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		if request.ExpectedVersion != 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_maintenance_window")
			return
		}
		item, err := s.useCase.CreateMaintenanceWindow(r.Context(), principal, projectID, maintenanceWindowInput(request), httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, maintenanceWindowResponseFromDomain(item, s.now().UTC()))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) maintenanceWindowItem(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID, windowID string) {
	switch r.Method {
	case http.MethodGet:
		item, err := s.useCase.GetMaintenanceWindow(r.Context(), principal, projectID, windowID)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, maintenanceWindowResponseFromDomain(item, s.now().UTC()))
	case http.MethodPatch:
		var request maintenanceWindowRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.UpdateMaintenanceWindow(r.Context(), principal, projectID, windowID,
			request.ExpectedVersion, maintenanceWindowInput(request), httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, maintenanceWindowResponseFromDomain(item, s.now().UTC()))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func maintenanceWindowInput(request maintenanceWindowRequest) biz.MaintenanceWindowInput {
	return biz.MaintenanceWindowInput{
		Name: request.Name, Reason: request.Reason, Enabled: request.Enabled,
		Scope:    biz.Scope{ApplicationID: request.ApplicationID, EnvironmentID: request.EnvironmentID, RuntimeTargetID: request.RuntimeTargetID},
		StartsAt: request.StartsAt, EndsAt: request.EndsAt,
	}
}

type ruleRequest struct {
	Name            string          `json:"name"`
	Description     string          `json:"description"`
	Enabled         bool            `json:"enabled"`
	Severity        biz.Severity    `json:"severity"`
	Metric          biz.Metric      `json:"metric"`
	Comparator      biz.Comparator  `json:"comparator"`
	Threshold       float64         `json:"threshold"`
	For             string          `json:"for"`
	NoDataState     biz.NoDataState `json:"no_data_state,omitempty"`
	ApplicationID   string          `json:"application_id"`
	EnvironmentID   string          `json:"environment_id"`
	ReleaseID       string          `json:"release_id"`
	RuntimeTargetID string          `json:"runtime_target_id"`
	InstanceID      string          `json:"instance_id"`
	SLOID           string          `json:"slo_id"`
	ShortWindow     string          `json:"short_window"`
	LongWindow      string          `json:"long_window"`
	RunbookURL      string          `json:"runbook_url"`
	ExpectedVersion uint64          `json:"expected_version,omitempty"`
}

func (s *HTTP) ruleRoutes(w http.ResponseWriter, r *http.Request, principal security.Principal, segments []string) {
	projectID := segments[3]
	resolved, err := s.projectPrincipal(r.Context(), principal, projectID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if len(segments) == 5 {
		s.ruleCollection(w, r, resolved, projectID)
		return
	}
	if segments[5] == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	s.ruleItem(w, r, resolved, projectID, segments[5])
}

func (s *HTTP) ruleCollection(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	switch r.Method {
	case http.MethodGet:
		if len(r.URL.Query()) != 0 {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
			return
		}
		items, err := s.useCase.ListRules(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		output := make([]ruleResponse, len(items))
		for index, item := range items {
			output[index] = ruleResponseFromDomain(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
	case http.MethodPost:
		var request ruleRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		if request.ExpectedVersion != 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_rule")
			return
		}
		input, err := ruleInputFromRequest(request)
		if err != nil {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_rule")
			return
		}
		item, err := s.useCase.CreateRule(r.Context(), principal, projectID, input, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, ruleResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) ruleItem(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID, ruleID string) {
	switch r.Method {
	case http.MethodGet:
		item, err := s.useCase.GetRule(r.Context(), principal, projectID, ruleID)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, ruleResponseFromDomain(item))
	case http.MethodPatch:
		var request ruleRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		input, err := ruleInputFromRequest(request)
		if err != nil {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_rule")
			return
		}
		item, err := s.useCase.UpdateRule(r.Context(), principal, projectID, ruleID, request.ExpectedVersion, input, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, ruleResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func ruleInputFromRequest(request ruleRequest) (biz.RuleInput, error) {
	duration, err := time.ParseDuration(request.For)
	if err != nil {
		return biz.RuleInput{}, err
	}
	input := biz.RuleInput{Name: request.Name, Description: request.Description, Enabled: request.Enabled,
		Severity: request.Severity, Metric: request.Metric, Comparator: request.Comparator,
		Threshold: request.Threshold, ForDuration: duration, RunbookURL: request.RunbookURL,
		NoDataState: biz.NormalizeNoDataState(request.NoDataState),
		Scope: biz.Scope{ApplicationID: request.ApplicationID, EnvironmentID: request.EnvironmentID,
			ReleaseID: request.ReleaseID, RuntimeTargetID: request.RuntimeTargetID, InstanceID: request.InstanceID}}
	if request.Metric == biz.MetricSLOBurnRate {
		shortWindow, shortErr := time.ParseDuration(request.ShortWindow)
		longWindow, longErr := time.ParseDuration(request.LongWindow)
		if shortErr != nil || longErr != nil {
			return biz.RuleInput{}, biz.ErrInvalidRule
		}
		input.SLOBurnRate = &biz.SLOBurnRateCondition{SLOID: request.SLOID, ShortWindow: shortWindow, LongWindow: longWindow}
	} else if request.SLOID != "" || request.ShortWindow != "" || request.LongWindow != "" {
		return biz.RuleInput{}, biz.ErrInvalidRule
	}
	return input, nil
}

func (s *HTTP) listIncidents(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	values := r.URL.Query()
	for key := range values {
		if !slices.Contains([]string{"project_id", "status", "severity", "limit", "cursor"}, key) {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
			return
		}
	}
	projectIDs, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if projectID := strings.TrimSpace(values.Get("project_id")); projectID != "" {
		if !slices.Contains(projectIDs, projectID) {
			writeError(w, r, security.ErrForbidden)
			return
		}
		projectIDs = []string{projectID}
	}
	limit := 50
	if raw := values.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_query")
			return
		}
	}
	filter := biz.IncidentFilter{ProjectIDs: projectIDs, Status: biz.IncidentStatus(values.Get("status")), Severity: biz.Severity(values.Get("severity")), Limit: limit}
	if cursor := strings.TrimSpace(values.Get("cursor")); cursor != "" {
		if err := s.applyCursor(cursor, projectIDs, &filter); err != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_alert_cursor")
			return
		}
	}
	items, err := s.useCase.ListIncidents(r.Context(), principal, projectIDs, filter)
	if writeError(w, r, err) {
		return
	}
	nextCursor := ""
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		nextCursor = s.encodeCursor(projectIDs, filter, last.UpdatedAt, last.ID)
	}
	output := make([]incidentResponse, len(items))
	for index, item := range items {
		output[index] = incidentResponseFromDomain(item)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": output, "next_cursor": nextCursor})
}

type actionRequest struct {
	ExpectedVersion uint64    `json:"expected_version"`
	AssigneeID      string    `json:"assignee_id,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	SilencedUntil   time.Time `json:"silenced_until,omitempty"`
}

func (s *HTTP) incidentRoute(w http.ResponseWriter, r *http.Request, principal security.Principal, segment string) {
	incidentID, action := segment, ""
	if separator := strings.LastIndex(segment, ":"); separator >= 0 {
		incidentID, action = segment[:separator], segment[separator+1:]
	}
	if incidentID == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	projectIDs, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	incident, err := s.useCase.GetIncident(r.Context(), principal, projectIDs, incidentID)
	if writeError(w, r, err) {
		return
	}
	if action == "" {
		if r.Method != http.MethodGet {
			httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		httpx.JSON(w, http.StatusOK, incidentResponseFromDomain(incident))
		return
	}
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	principal, err = s.projectPrincipal(r.Context(), principal, incident.ProjectID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	var request actionRequest
	if !httpx.DecodeRequest(w, r, &request) {
		return
	}
	input := biz.ActionInput{ExpectedVersion: request.ExpectedVersion, AssigneeID: request.AssigneeID, Reason: request.Reason, SilencedUntil: request.SilencedUntil}
	switch action {
	case "acknowledge":
		incident, err = s.useCase.Acknowledge(r.Context(), principal, incident, input, httpx.RequestIDFromContext(r.Context()))
	case "assign":
		incident, err = s.useCase.Assign(r.Context(), principal, incident, input, httpx.RequestIDFromContext(r.Context()))
	case "silence":
		incident, err = s.useCase.Silence(r.Context(), principal, incident, input, httpx.RequestIDFromContext(r.Context()))
	case "resolve":
		incident, err = s.useCase.Resolve(r.Context(), principal, incident, input, httpx.RequestIDFromContext(r.Context()))
	default:
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if writeError(w, r, err) {
		return
	}
	httpx.JSON(w, http.StatusOK, incidentResponseFromDomain(incident))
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

type cursorPayload struct {
	BeforeAt    time.Time `json:"before_at"`
	BeforeID    string    `json:"before_id"`
	Fingerprint string    `json:"fingerprint"`
}

func (s *HTTP) encodeCursor(projectIDs []string, filter biz.IncidentFilter, before time.Time, beforeID string) string {
	payload, _ := json.Marshal(cursorPayload{BeforeAt: before.UTC(), BeforeID: beforeID, Fingerprint: incidentFingerprint(projectIDs, filter)})
	mac := hmac.New(sha256.New, s.cursorKey)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *HTTP) applyCursor(value string, projectIDs []string, filter *biz.IncidentFilter) error {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return errors.New("invalid cursor")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 2048 {
		return errors.New("invalid cursor")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid cursor")
	}
	mac := hmac.New(sha256.New, s.cursorKey)
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return errors.New("invalid cursor")
	}
	var decoded cursorPayload
	if json.Unmarshal(payload, &decoded) != nil || decoded.BeforeAt.IsZero() || decoded.BeforeID == "" ||
		decoded.Fingerprint != incidentFingerprint(projectIDs, *filter) {
		return errors.New("invalid cursor")
	}
	filter.BeforeAt, filter.BeforeID = decoded.BeforeAt.UTC(), decoded.BeforeID
	return nil
}

func incidentFingerprint(projectIDs []string, filter biz.IncidentFilter) string {
	projects := append([]string(nil), projectIDs...)
	sort.Strings(projects)
	payload, _ := json.Marshal(struct {
		Projects []string           `json:"projects"`
		Status   biz.IncidentStatus `json:"status"`
		Severity biz.Severity       `json:"severity"`
		Limit    int                `json:"limit"`
	}{projects, filter.Status, filter.Severity, filter.Limit})
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

type ruleResponse struct {
	ID                string          `json:"id"`
	OrganizationID    string          `json:"organization_id"`
	ProjectID         string          `json:"project_id"`
	Name              string          `json:"name"`
	Description       string          `json:"description,omitempty"`
	Enabled           bool            `json:"enabled"`
	Severity          biz.Severity    `json:"severity"`
	Metric            biz.Metric      `json:"metric"`
	Comparator        biz.Comparator  `json:"comparator"`
	Threshold         float64         `json:"threshold"`
	For               string          `json:"for"`
	NoDataState       biz.NoDataState `json:"no_data_state"`
	ApplicationID     string          `json:"application_id,omitempty"`
	ApplicationName   string          `json:"application_name,omitempty"`
	EnvironmentID     string          `json:"environment_id,omitempty"`
	EnvironmentName   string          `json:"environment_name,omitempty"`
	ReleaseID         string          `json:"release_id,omitempty"`
	ReleaseImage      string          `json:"release_image_digest,omitempty"`
	RuntimeTargetID   string          `json:"runtime_target_id,omitempty"`
	RuntimeTargetName string          `json:"runtime_target_name,omitempty"`
	InstanceID        string          `json:"instance_id,omitempty"`
	SLOID             string          `json:"slo_id,omitempty"`
	ShortWindow       string          `json:"short_window,omitempty"`
	LongWindow        string          `json:"long_window,omitempty"`
	RunbookURL        string          `json:"runbook_url,omitempty"`
	Version           uint64          `json:"version"`
	CreatedBy         string          `json:"created_by"`
	UpdatedBy         string          `json:"updated_by"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

type maintenanceWindowResponse struct {
	ID              string    `json:"id"`
	OrganizationID  string    `json:"organization_id"`
	ProjectID       string    `json:"project_id"`
	Name            string    `json:"name"`
	Reason          string    `json:"reason"`
	Enabled         bool      `json:"enabled"`
	Status          string    `json:"status"`
	ApplicationID   string    `json:"application_id,omitempty"`
	EnvironmentID   string    `json:"environment_id,omitempty"`
	RuntimeTargetID string    `json:"runtime_target_id,omitempty"`
	StartsAt        time.Time `json:"starts_at"`
	EndsAt          time.Time `json:"ends_at"`
	Version         uint64    `json:"version"`
	CreatedBy       string    `json:"created_by"`
	UpdatedBy       string    `json:"updated_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func maintenanceWindowResponseFromDomain(item biz.MaintenanceWindow, now time.Time) maintenanceWindowResponse {
	status := "scheduled"
	switch {
	case !item.Enabled:
		status = "disabled"
	case !item.EndsAt.After(now):
		status = "expired"
	case !item.StartsAt.After(now):
		status = "active"
	}
	return maintenanceWindowResponse{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, Reason: item.Reason, Enabled: item.Enabled, Status: status,
		ApplicationID: item.Scope.ApplicationID, EnvironmentID: item.Scope.EnvironmentID,
		RuntimeTargetID: item.Scope.RuntimeTargetID, StartsAt: item.StartsAt, EndsAt: item.EndsAt,
		Version: item.Version, CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

type channelResponse struct {
	ID                      string                      `json:"id"`
	OrganizationID          string                      `json:"organization_id"`
	ProjectID               string                      `json:"project_id"`
	Name                    string                      `json:"name"`
	Kind                    biz.ChannelKind             `json:"kind"`
	Enabled                 bool                        `json:"enabled"`
	Events                  []biz.NotificationEventKind `json:"events"`
	EndpointConfigured      bool                        `json:"endpoint_configured"`
	SigningSecretConfigured bool                        `json:"signing_secret_configured"`
	Verified                bool                        `json:"verified"`
	VerifiedAt              *time.Time                  `json:"verified_at,omitempty"`
	VerifiedBy              string                      `json:"verified_by,omitempty"`
	Version                 uint64                      `json:"version"`
	CreatedBy               string                      `json:"created_by"`
	UpdatedBy               string                      `json:"updated_by"`
	CreatedAt               time.Time                   `json:"created_at"`
	UpdatedAt               time.Time                   `json:"updated_at"`
}

func channelResponseFromDomain(item biz.NotificationChannel) channelResponse {
	return channelResponse{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, Kind: item.Kind, Enabled: item.Enabled,
		Events:             append([]biz.NotificationEventKind(nil), item.Events...),
		EndpointConfigured: item.EndpointRef != "", SigningSecretConfigured: item.SigningSecretRef != "",
		Verified:   item.VerifiedAt != nil && item.VerificationBinding != "",
		VerifiedAt: item.VerifiedAt, VerifiedBy: item.VerifiedBy,
		Version: item.Version, CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

type deliveryResponse struct {
	ID             string                    `json:"id"`
	IncidentID     string                    `json:"incident_id"`
	Event          biz.NotificationEventKind `json:"event"`
	ChannelID      string                    `json:"channel_id"`
	ChannelName    string                    `json:"channel_name"`
	Status         biz.DeliveryStatus        `json:"status"`
	Attempts       int                       `json:"attempts"`
	HTTPStatus     int                       `json:"http_status,omitempty"`
	ErrorCode      string                    `json:"error_code,omitempty"`
	RetryScheduled bool                      `json:"retry_scheduled"`
	LastAttemptAt  *time.Time                `json:"last_attempt_at,omitempty"`
	DeliveredAt    *time.Time                `json:"delivered_at,omitempty"`
	CreatedAt      time.Time                 `json:"created_at"`
	UpdatedAt      time.Time                 `json:"updated_at"`
}

func deliveryResponseFromDomain(item biz.NotificationDelivery) deliveryResponse {
	return deliveryResponse{
		ID: item.ID, IncidentID: item.IncidentID, Event: item.Event,
		ChannelID: item.ChannelID, ChannelName: item.ChannelName, Status: item.Status,
		Attempts: item.Attempts, HTTPStatus: item.HTTPStatus, ErrorCode: item.ErrorCode,
		RetryScheduled: item.RetryScheduled,
		LastAttemptAt:  item.LastAttemptAt, DeliveredAt: item.DeliveredAt,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
	}
}

func ruleResponseFromDomain(item biz.Rule) ruleResponse {
	response := ruleResponse{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		Name: item.Name, Description: item.Description, Enabled: item.Enabled, Severity: item.Severity,
		Metric: item.Metric, Comparator: item.Comparator, Threshold: item.Threshold, For: item.ForDuration.String(),
		NoDataState:   biz.NormalizeNoDataState(item.NoDataState),
		ApplicationID: item.Scope.ApplicationID, EnvironmentID: item.Scope.EnvironmentID,
		ReleaseID: item.Scope.ReleaseID, RuntimeTargetID: item.Scope.RuntimeTargetID, InstanceID: item.Scope.InstanceID,
		ApplicationName: item.Presentation.ApplicationName, EnvironmentName: item.Presentation.EnvironmentName,
		ReleaseImage: item.Presentation.ReleaseImageDigest, RuntimeTargetName: item.Presentation.RuntimeTargetName,
		RunbookURL: item.RunbookURL, Version: item.Version, CreatedBy: item.CreatedBy, UpdatedBy: item.UpdatedBy,
		CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
	if item.SLOBurnRate != nil {
		response.SLOID = item.SLOBurnRate.SLOID
		response.ShortWindow = biz.FormatSLOBurnWindow(item.SLOBurnRate.ShortWindow)
		response.LongWindow = biz.FormatSLOBurnWindow(item.SLOBurnRate.LongWindow)
	}
	return response
}

type evidencePointResponse struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}
type evidenceResponse struct {
	CapturedAt  time.Time                    `json:"captured_at"`
	WindowFrom  time.Time                    `json:"window_from"`
	WindowTo    time.Time                    `json:"window_to"`
	Metric      biz.Metric                   `json:"metric"`
	Observed    *float64                     `json:"observed,omitempty"`
	Threshold   float64                      `json:"threshold"`
	DataStatus  biz.EvidenceDataStatus       `json:"data_status,omitempty"`
	Points      []evidencePointResponse      `json:"points"`
	SLOBurnRate *sloBurnRateEvidenceResponse `json:"slo_burn_rate,omitempty"`
}

type sloBurnRateEvidenceResponse struct {
	SLOID         string  `json:"slo_id"`
	ShortWindow   string  `json:"short_window"`
	LongWindow    string  `json:"long_window"`
	ShortBurnRate float64 `json:"short_burn_rate"`
	LongBurnRate  float64 `json:"long_burn_rate"`
}
type timelineResponse struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	ActorID   string    `json:"actor_id"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
type incidentResponse struct {
	ID                string             `json:"id"`
	OrganizationID    string             `json:"organization_id"`
	ProjectID         string             `json:"project_id"`
	RuleID            string             `json:"rule_id"`
	RuleName          string             `json:"rule_name"`
	Severity          biz.Severity       `json:"severity"`
	Status            biz.IncidentStatus `json:"status"`
	ApplicationID     string             `json:"application_id,omitempty"`
	ApplicationName   string             `json:"application_name,omitempty"`
	EnvironmentID     string             `json:"environment_id,omitempty"`
	EnvironmentName   string             `json:"environment_name,omitempty"`
	ReleaseID         string             `json:"release_id,omitempty"`
	ReleaseImage      string             `json:"release_image_digest,omitempty"`
	RuntimeTargetID   string             `json:"runtime_target_id,omitempty"`
	RuntimeTargetName string             `json:"runtime_target_name,omitempty"`
	InstanceID        string             `json:"instance_id,omitempty"`
	Evidence          evidenceResponse   `json:"evidence"`
	AssigneeID        string             `json:"assignee_id,omitempty"`
	SilencedUntil     *time.Time         `json:"silenced_until,omitempty"`
	SilenceReason     string             `json:"silence_reason,omitempty"`
	Version           uint64             `json:"version"`
	OpenedAt          time.Time          `json:"opened_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
	ResolvedAt        *time.Time         `json:"resolved_at,omitempty"`
	Timeline          []timelineResponse `json:"timeline"`
}

func incidentResponseFromDomain(item biz.Incident) incidentResponse {
	points := make([]evidencePointResponse, len(item.Evidence.Points))
	for index, point := range item.Evidence.Points {
		points[index] = evidencePointResponse{Timestamp: point.Timestamp, Value: point.Value}
	}
	timeline := make([]timelineResponse, len(item.Timeline))
	for index, entry := range item.Timeline {
		timeline[index] = timelineResponse{ID: entry.ID, Action: entry.Action, ActorID: entry.ActorID, Note: entry.Note, CreatedAt: entry.CreatedAt}
	}
	var sloEvidence *sloBurnRateEvidenceResponse
	var observed *float64
	if !item.Evidence.DataStatus.Valid() {
		value := item.Evidence.Observed
		observed = &value
	}
	if item.Evidence.SLOBurnRate != nil {
		sloEvidence = &sloBurnRateEvidenceResponse{SLOID: item.Evidence.SLOBurnRate.SLOID,
			ShortWindow: biz.FormatSLOBurnWindow(item.Evidence.SLOBurnRate.ShortWindow), LongWindow: biz.FormatSLOBurnWindow(item.Evidence.SLOBurnRate.LongWindow),
			ShortBurnRate: item.Evidence.SLOBurnRate.ShortBurnRate, LongBurnRate: item.Evidence.SLOBurnRate.LongBurnRate}
	}
	return incidentResponse{ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		RuleID: item.RuleID, RuleName: item.RuleName, Severity: item.Severity, Status: item.Status,
		ApplicationID: item.Scope.ApplicationID, EnvironmentID: item.Scope.EnvironmentID,
		ReleaseID: item.Scope.ReleaseID, RuntimeTargetID: item.Scope.RuntimeTargetID, InstanceID: item.Scope.InstanceID,
		ApplicationName: item.Presentation.ApplicationName, EnvironmentName: item.Presentation.EnvironmentName,
		ReleaseImage: item.Presentation.ReleaseImageDigest, RuntimeTargetName: item.Presentation.RuntimeTargetName,
		Evidence: evidenceResponse{CapturedAt: item.Evidence.CapturedAt, WindowFrom: item.Evidence.WindowFrom,
			WindowTo: item.Evidence.WindowTo, Metric: item.Evidence.Metric, Observed: observed,
			Threshold: item.Evidence.Threshold, DataStatus: item.Evidence.DataStatus, Points: points, SLOBurnRate: sloEvidence}, AssigneeID: item.AssigneeID,
		SilencedUntil: item.SilencedUntil, SilenceReason: item.SilenceReason, Version: item.Version,
		OpenedAt: item.OpenedAt, UpdatedAt: item.UpdatedAt, ResolvedAt: item.ResolvedAt, Timeline: timeline}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, security.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "alert_not_found")
	case errors.Is(err, biz.ErrInvalidMaintenanceWindow):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_maintenance_window")
	case errors.Is(err, biz.ErrInvalidRule), errors.Is(err, biz.ErrInvalidAction), errors.Is(err, biz.ErrInvalidNotification):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_alert_request")
	case errors.Is(err, biz.ErrNotificationVerificationFailed):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "alert_notification_verification_failed")
	case errors.Is(err, biz.ErrNotificationVerificationUnavailable):
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "alert_notification_verification_unavailable")
	case errors.Is(err, biz.ErrConflict):
		httpx.ErrorRequest(w, r, http.StatusConflict, "alert_conflict")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}

var _ http.Handler = (*HTTP)(nil)
