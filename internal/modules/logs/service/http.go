package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

const (
	liveLogsPath          = "/api/v1/logs/stream"
	advancedAnalysisPath  = "/api/v1/logs/advanced-analysis"
	livePollInterval      = 2 * time.Second
	liveHeartbeatInterval = 10 * time.Second
	liveWriteTimeout      = 5 * time.Second
	liveSessionDuration   = 20 * time.Second
	liveInitialLookback   = 10 * time.Second
)

type ProjectScopeResolver func(context.Context, security.Principal) ([]string, error)

type advancedAnalysisResponse struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider,omitempty"`
	URL      string `json:"url,omitempty"`
}

type HTTP struct {
	useCase             *biz.UseCase
	exports             *biz.ExportUseCase
	projects            ProjectScopeResolver
	cursorKey           []byte
	retention           time.Duration
	queryLimit          time.Duration
	advancedAnalysisURL string
}

func (s *HTTP) WithExports(exports *biz.ExportUseCase) *HTTP {
	s.exports = exports
	return s
}

func (s *HTTP) WithAdvancedAnalysis(externalURL string) *HTTP {
	if s != nil {
		s.advancedAnalysisURL = strings.TrimSpace(externalURL)
	}
	return s
}

func NewHTTP(useCase *biz.UseCase, projects ProjectScopeResolver, retention, queryLimit time.Duration, cursorKey []byte) (*HTTP, error) {
	if len(cursorKey) < 32 {
		return nil, errors.New("logs cursor signing key is invalid")
	}
	return newHTTP(useCase, projects, retention, queryLimit, cursorKey), nil
}

func newHTTP(useCase *biz.UseCase, projects ProjectScopeResolver, retention, queryLimit time.Duration, cursorKey []byte) *HTTP {
	return &HTTP{useCase: useCase, projects: projects, retention: retention, queryLimit: queryLimit, cursorKey: append([]byte(nil), cursorKey...)}
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/v1/log-exports") {
		s.serveExports(w, r)
		return
	}
	if r.URL.Path != "/api/v1/logs" && r.URL.Path != liveLogsPath && r.URL.Path != advancedAnalysisPath {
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
	if r.URL.Path == advancedAnalysisPath {
		if err := principal.Require(security.PermissionOrganizationManage); err != nil {
			writeError(w, r, err)
			return
		}
		response := advancedAnalysisResponse{Enabled: s != nil && s.advancedAnalysisURL != ""}
		if s != nil && s.advancedAnalysisURL != "" {
			response.Provider = "grafana"
			response.URL = s.advancedAnalysisURL
		}
		httpx.JSON(w, http.StatusOK, response)
		return
	}
	if s == nil || s.useCase == nil || s.projects == nil || len(s.cursorKey) < 32 || s.queryLimit <= 0 {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "logs_unavailable")
		return
	}
	if r.URL.Path == liveLogsPath {
		s.serveStream(w, r, principal)
		return
	}
	query, err := parseQuery(r)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_query")
		return
	}
	if cursor := strings.TrimSpace(r.URL.Query().Get("cursor")); cursor != "" {
		if err := s.applyCursor(cursor, &query); err != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_cursor")
			return
		}
	}
	projects, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.queryLimit)
	defer cancel()
	result, err := s.useCase.Query(ctx, principal, projects, query)
	if err != nil {
		writeError(w, r, err)
		return
	}
	output := responseFromResult(result, query, s.retention)
	if result.Truncated && len(result.Events) > 0 {
		last := result.Events[len(result.Events)-1]
		output.NextCursor = s.encodeCursor(query, last.Timestamp, last.ID)
	}
	httpx.JSON(w, http.StatusOK, output)
}

type createExportRequest struct {
	From            time.Time `json:"from"`
	To              time.Time `json:"to"`
	ProjectID       string    `json:"project_id"`
	ApplicationID   string    `json:"application_id,omitempty"`
	EnvironmentID   string    `json:"environment_id,omitempty"`
	ManagedHostID   string    `json:"managed_host_id,omitempty"`
	RuntimeTargetID string    `json:"runtime_target_id,omitempty"`
	InstanceID      string    `json:"instance_id,omitempty"`
	DeploymentID    string    `json:"deployment_id,omitempty"`
	TraceID         string    `json:"trace_id,omitempty"`
	Level           string    `json:"level,omitempty"`
	Text            string    `json:"q,omitempty"`
}

func (request createExportRequest) query() biz.Query {
	return biz.Query{From: request.From.UTC(), To: request.To.UTC(), ProjectID: strings.TrimSpace(request.ProjectID),
		ApplicationID: strings.TrimSpace(request.ApplicationID), EnvironmentID: strings.TrimSpace(request.EnvironmentID),
		ManagedHostID: strings.TrimSpace(request.ManagedHostID), RuntimeTargetID: strings.TrimSpace(request.RuntimeTargetID),
		InstanceID: strings.TrimSpace(request.InstanceID), DeploymentID: strings.TrimSpace(request.DeploymentID),
		TraceID: strings.TrimSpace(request.TraceID), Level: strings.TrimSpace(request.Level), Text: strings.TrimSpace(request.Text)}
}

func (s *HTTP) serveExports(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if s == nil || s.exports == nil || s.projects == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "log_exports_unavailable")
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) < 3 || len(segments) > 5 || segments[0] != "api" || segments[1] != "v1" || segments[2] != "log-exports" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	projects, err := s.projects(r.Context(), principal)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if len(segments) == 3 {
		s.serveExportCollection(w, r, principal, projects)
		return
	}
	jobID := strings.TrimSpace(segments[3])
	if jobID == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if len(segments) == 5 {
		if segments[4] != "content" || r.Method != http.MethodGet {
			httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
			return
		}
		job, content, err := s.exports.Download(r.Context(), principal, projects, jobID, httpx.RequestIDFromContext(r.Context()))
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="owndock-logs-%s.ndjson.gz"`, job.ID))
		w.Header().Set("X-Content-SHA256", job.SHA256)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
		return
	}
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	job, err := s.exports.Get(r.Context(), principal, projects, jobID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, exportResponseFromJob(job))
}

func (s *HTTP) serveExportCollection(w http.ResponseWriter, r *http.Request, principal security.Principal, projects []string) {
	switch r.Method {
	case http.MethodPost:
		decoder := json.NewDecoder(io.LimitReader(r.Body, 32*1024))
		decoder.DisallowUnknownFields()
		var request createExportRequest
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_export")
			return
		}
		job, err := s.exports.Create(r.Context(), principal, projects, request.query(), httpx.RequestIDFromContext(r.Context()))
		if err != nil {
			writeError(w, r, err)
			return
		}
		httpx.JSON(w, http.StatusAccepted, exportResponseFromJob(job))
	case http.MethodGet:
		limit := 20
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			var err error
			limit, err = strconv.Atoi(raw)
			if err != nil {
				httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_export")
				return
			}
		}
		items, err := s.exports.List(r.Context(), principal, projects, limit)
		if err != nil {
			writeError(w, r, err)
			return
		}
		output := make([]exportResponse, len(items))
		for index, item := range items {
			output[index] = exportResponseFromJob(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": output})
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

type exportResponse struct {
	ID               string              `json:"id"`
	ProjectID        string              `json:"project_id"`
	Query            createExportRequest `json:"query"`
	Status           biz.ExportStatus    `json:"status"`
	FailureCode      string              `json:"failure_code,omitempty"`
	RecordCount      int                 `json:"record_count"`
	UncompressedSize int64               `json:"uncompressed_size"`
	CompressedSize   int64               `json:"compressed_size"`
	SHA256           string              `json:"sha256,omitempty"`
	CreatedBy        string              `json:"created_by"`
	CreatedAt        time.Time           `json:"created_at"`
	StartedAt        *time.Time          `json:"started_at,omitempty"`
	CompletedAt      *time.Time          `json:"completed_at,omitempty"`
	ExpiresAt        time.Time           `json:"expires_at"`
}

func exportResponseFromJob(job biz.ExportJob) exportResponse {
	query := job.Query
	return exportResponse{ID: job.ID, ProjectID: job.ProjectID,
		Query: createExportRequest{From: query.From, To: query.To, ProjectID: query.ProjectID,
			ApplicationID: query.ApplicationID, EnvironmentID: query.EnvironmentID, ManagedHostID: query.ManagedHostID,
			RuntimeTargetID: query.RuntimeTargetID, InstanceID: query.InstanceID, DeploymentID: query.DeploymentID,
			TraceID: query.TraceID, Level: query.Level, Text: query.Text},
		Status: job.Status, FailureCode: job.FailureCode, RecordCount: job.RecordCount,
		UncompressedSize: job.UncompressedSize, CompressedSize: job.CompressedSize, SHA256: job.SHA256,
		CreatedBy: job.CreatedBy, CreatedAt: job.CreatedAt, StartedAt: job.StartedAt,
		CompletedAt: job.CompletedAt, ExpiresAt: job.ExpiresAt}
}

func (s *HTTP) serveStream(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	query := parseFilters(r)
	query.Limit = biz.MaximumLimit
	lastTimestamp := time.Now().UTC().Add(-liveInitialLookback)
	lastEventID := ""
	if value := strings.TrimSpace(r.URL.Query().Get("cursor")); value != "" {
		var err error
		lastTimestamp, lastEventID, err = s.decodeLiveCursor(value, query)
		if err != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_cursor")
			return
		}
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(liveWriteTimeout)); err != nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "logs_unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	flusher, ok := w.(http.Flusher)
	if !ok {
		return
	}
	write := func(event, id string, value any) error {
		if err := controller.SetWriteDeadline(time.Now().Add(liveWriteTimeout)); err != nil {
			return err
		}
		payload, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(w, "event: %s\n", event); err != nil {
			return err
		}
		if id != "" {
			if _, err = fmt.Fprintf(w, "id: %s\n", id); err != nil {
				return err
			}
		}
		if _, err = fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}
	poll := time.NewTicker(livePollInterval)
	heartbeat := time.NewTicker(liveHeartbeatInterval)
	expires := time.NewTimer(liveSessionDuration)
	defer poll.Stop()
	defer heartbeat.Stop()
	defer expires.Stop()
	queryNow := func() bool {
		projects, err := s.projects(r.Context(), principal)
		if err != nil {
			_ = write("error", "", map[string]string{"code": streamErrorCode(err)})
			return false
		}
		now := time.Now().UTC()
		query.From = lastTimestamp
		query.To = now
		ctx, cancel := context.WithTimeout(r.Context(), s.queryLimit)
		result, err := s.useCase.Query(ctx, principal, projects, query)
		cancel()
		if err != nil {
			_ = write("error", "", map[string]string{"code": streamErrorCode(err)})
			return false
		}
		if result.Status == biz.StatusUnavailable {
			_ = write("status", "", map[string]string{"status": string(result.Status), "availability_reason": result.AvailabilityReason})
			return false
		}
		events := append([]biz.Event(nil), result.Events...)
		sort.Slice(events, func(left, right int) bool {
			if events[left].Timestamp.Equal(events[right].Timestamp) {
				return events[left].ID < events[right].ID
			}
			return events[left].Timestamp.Before(events[right].Timestamp)
		})
		if result.Truncated && len(events) == biz.MaximumLimit &&
			(events[0].Timestamp.After(lastTimestamp) ||
				events[0].Timestamp.Equal(lastTimestamp) && events[0].ID > lastEventID) {
			_ = write("overflow", "", map[string]string{"code": "log_stream_overflow"})
			return false
		}
		for _, event := range events {
			if event.Timestamp.Before(lastTimestamp) ||
				(event.Timestamp.Equal(lastTimestamp) && event.ID <= lastEventID) {
				continue
			}
			cursor := s.encodeLiveCursor(query, event.Timestamp, event.ID)
			if write("log", cursor, eventResponseFromEvent(event)) != nil {
				return false
			}
			lastTimestamp, lastEventID = event.Timestamp, event.ID
		}
		return true
	}
	if !queryNow() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-poll.C:
			if !queryNow() {
				return
			}
		case <-heartbeat.C:
			if err := controller.SetWriteDeadline(time.Now().Add(liveWriteTimeout)); err != nil {
				return
			}
			if _, err := io.WriteString(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-expires.C:
			_ = write("reconnect", "", map[string]string{"code": "reauthenticate"})
			return
		}
	}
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
	limit := 100
	if raw := values.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil {
			return biz.Query{}, err
		}
	}
	query := parseFilters(r)
	query.From, query.To, query.Limit = from.UTC(), to.UTC(), limit
	return query, nil
}

func parseFilters(r *http.Request) biz.Query {
	values := r.URL.Query()
	return biz.Query{
		ProjectID: strings.TrimSpace(values.Get("project_id")), ApplicationID: strings.TrimSpace(values.Get("application_id")),
		EnvironmentID: strings.TrimSpace(values.Get("environment_id")), ManagedHostID: strings.TrimSpace(values.Get("managed_host_id")),
		RuntimeTargetID: strings.TrimSpace(values.Get("runtime_target_id")), InstanceID: strings.TrimSpace(values.Get("instance_id")),
		DeploymentID: strings.TrimSpace(values.Get("deployment_id")), TraceID: strings.TrimSpace(values.Get("trace_id")),
		Level: strings.TrimSpace(values.Get("level")), Text: strings.TrimSpace(values.Get("q")),
	}
}

type cursor struct {
	Before      time.Time `json:"before"`
	EventID     string    `json:"event_id"`
	Fingerprint string    `json:"fingerprint"`
}

type liveCursor struct {
	After       time.Time `json:"after"`
	EventID     string    `json:"event_id"`
	Fingerprint string    `json:"fingerprint"`
}

func (s *HTTP) encodeCursor(query biz.Query, before time.Time, eventID string) string {
	payload, _ := json.Marshal(cursor{Before: before, EventID: eventID, Fingerprint: queryFingerprint(query)})
	mac := hmac.New(sha256.New, s.cursorKey)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *HTTP) applyCursor(value string, query *biz.Query) error {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return errors.New("invalid cursor")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 1024 {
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
	var decoded cursor
	if json.Unmarshal(payload, &decoded) != nil || decoded.Fingerprint != queryFingerprint(*query) || decoded.Before.IsZero() || decoded.EventID == "" {
		return errors.New("invalid cursor")
	}
	query.Before, query.BeforeEventID = decoded.Before.UTC(), decoded.EventID
	return nil
}

func (s *HTTP) encodeLiveCursor(query biz.Query, after time.Time, eventID string) string {
	payload, _ := json.Marshal(liveCursor{After: after, EventID: eventID, Fingerprint: liveQueryFingerprint(query)})
	mac := hmac.New(sha256.New, s.cursorKey)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *HTTP) decodeLiveCursor(value string, query biz.Query) (time.Time, string, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return time.Time{}, "", errors.New("invalid live cursor")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 1024 {
		return time.Time{}, "", errors.New("invalid live cursor")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, "", errors.New("invalid live cursor")
	}
	mac := hmac.New(sha256.New, s.cursorKey)
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return time.Time{}, "", errors.New("invalid live cursor")
	}
	var decoded liveCursor
	if json.Unmarshal(payload, &decoded) != nil || decoded.After.IsZero() || decoded.EventID == "" ||
		decoded.Fingerprint != liveQueryFingerprint(query) || len(decoded.EventID) > 128 ||
		decoded.After.Before(time.Now().UTC().Add(-s.retention-time.Minute)) ||
		decoded.After.After(time.Now().UTC().Add(time.Minute)) {
		return time.Time{}, "", errors.New("invalid live cursor")
	}
	return decoded.After.UTC(), decoded.EventID, nil
}

func queryFingerprint(query biz.Query) string {
	query.Before, query.BeforeEventID = time.Time{}, ""
	payload, _ := json.Marshal(query)
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func liveQueryFingerprint(query biz.Query) string {
	query.From, query.To, query.Before = time.Time{}, time.Time{}, time.Time{}
	query.BeforeEventID = ""
	query.Limit = 0
	payload, _ := json.Marshal(query)
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

type eventResponse struct {
	ID              string            `json:"id"`
	Timestamp       time.Time         `json:"timestamp"`
	Level           string            `json:"level,omitempty"`
	Message         string            `json:"message"`
	Stream          string            `json:"stream,omitempty"`
	ProjectID       string            `json:"project_id"`
	ApplicationID   string            `json:"application_id,omitempty"`
	EnvironmentID   string            `json:"environment_id,omitempty"`
	ManagedHostID   string            `json:"managed_host_id,omitempty"`
	RuntimeTargetID string            `json:"runtime_target_id,omitempty"`
	InstanceID      string            `json:"instance_id,omitempty"`
	ReleaseID       string            `json:"release_id,omitempty"`
	DeploymentID    string            `json:"deployment_id,omitempty"`
	TraceID         string            `json:"trace_id,omitempty"`
	SpanID          string            `json:"span_id,omitempty"`
	Fields          map[string]string `json:"fields"`
}

type response struct {
	Status             biz.Status      `json:"status"`
	AvailabilityReason string          `json:"availability_reason,omitempty"`
	GeneratedAt        time.Time       `json:"generated_at"`
	From               time.Time       `json:"from"`
	To                 time.Time       `json:"to"`
	RetentionSeconds   int64           `json:"retention_seconds"`
	Truncated          bool            `json:"truncated"`
	NextCursor         string          `json:"next_cursor,omitempty"`
	Events             []eventResponse `json:"events"`
}

func responseFromResult(result biz.Result, query biz.Query, retention time.Duration) response {
	output := response{Status: result.Status, AvailabilityReason: result.AvailabilityReason, GeneratedAt: time.Now().UTC(), From: query.From, To: query.To, RetentionSeconds: int64(retention.Seconds()), Truncated: result.Truncated, Events: make([]eventResponse, 0, len(result.Events))}
	for _, event := range result.Events {
		output.Events = append(output.Events, eventResponseFromEvent(event))
	}
	return output
}

func eventResponseFromEvent(event biz.Event) eventResponse {
	return eventResponse{
		ID: event.ID, Timestamp: event.Timestamp, Level: event.Level, Message: event.Message, Stream: event.Stream,
		ProjectID: event.ProjectID, ApplicationID: event.ApplicationID, EnvironmentID: event.EnvironmentID,
		ManagedHostID: event.ManagedHostID, RuntimeTargetID: event.RuntimeTargetID, InstanceID: event.InstanceID,
		ReleaseID: event.ReleaseID, DeploymentID: event.DeploymentID, TraceID: event.TraceID, SpanID: event.SpanID,
		Fields: event.Fields,
	}
}

func streamErrorCode(err error) string {
	switch {
	case errors.Is(err, security.ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, security.ErrForbidden):
		return "forbidden"
	case errors.Is(err, biz.ErrInvalidQuery):
		return "invalid_log_query"
	default:
		return "log_stream_failed"
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, security.ErrUnauthenticated):
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrInvalidQuery):
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_query")
	case errors.Is(err, biz.ErrInvalidExport):
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_export")
	case errors.Is(err, biz.ErrExportNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "log_export_not_found")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
}
