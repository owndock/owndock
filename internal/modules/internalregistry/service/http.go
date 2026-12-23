package service

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
)

type TokenSigner interface {
	Sign(biz.TokenAuthorization) (string, error)
}

type HTTP struct {
	Scheduler         *biz.Scheduler
	TagClient         biz.TagClient
	useCase           *biz.UseCase
	signer            TokenSigner
	notificationToken string
}

func NewHTTP(useCase *biz.UseCase, signer TokenSigner) (*HTTP, error) {
	if useCase == nil {
		return nil, errors.New("internal registry use case is required")
	}
	return &HTTP{useCase: useCase, signer: signer}, nil
}

func (s *HTTP) WithNotificationToken(token string) *HTTP {
	s.notificationToken = strings.TrimSpace(token)
	return s
}

type cleanupRequest struct {
	Keep     int      `json:"keep"`
	Days     *int     `json:"days"`
	EventIDs []string `json:"event_ids,omitempty"`
}
type cleanupItem struct {
	EventID    string    `json:"event_id"`
	Repository string    `json:"repository"`
	Tag        string    `json:"tag"`
	Digest     string    `json:"digest"`
	PushedAt   time.Time `json:"pushed_at"`
	Status     string    `json:"status"`
}

type issueRequest struct {
	Repository string   `json:"repository"`
	Actions    []string `json:"actions"`
}

type infoResponse struct {
	Enabled              bool   `json:"enabled"`
	Server               string `json:"server,omitempty"`
	Namespace            string `json:"namespace,omitempty"`
	CredentialTTLSeconds int64  `json:"credential_ttl_seconds,omitempty"`
	TokenTTLSeconds      int64  `json:"token_ttl_seconds,omitempty"`
}

type credentialResponse struct {
	Server     string    `json:"server"`
	Namespace  string    `json:"namespace"`
	Repository string    `json:"repository"`
	Username   string    `json:"username"`
	Password   string    `json:"password"`
	Actions    []string  `json:"actions"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type imageCandidateResponse struct {
	TagRemoved    bool       `json:"tag_removed,omitempty"`
	EventID       string     `json:"event_id"`
	Repository    string     `json:"repository"`
	Digest        string     `json:"digest"`
	MediaType     string     `json:"media_type"`
	Tag           string     `json:"tag,omitempty"`
	Size          int64      `json:"size"`
	PushedBy      string     `json:"pushed_by,omitempty"`
	PushedAt      time.Time  `json:"pushed_at"`
	ReceivedAt    time.Time  `json:"received_at"`
	ArtifactID    string     `json:"artifact_id,omitempty"`
	ApplicationID string     `json:"application_id,omitempty"`
	ImportedAt    *time.Time `json:"imported_at,omitempty"`
}

type importImageRequest struct {
	ApplicationID  string `json:"application_id"`
	TargetPlatform string `json:"target_platform"`
}

type notificationEnvelope struct {
	Events []struct {
		ID        string    `json:"id"`
		Timestamp time.Time `json:"timestamp"`
		Action    string    `json:"action"`
		Target    struct {
			MediaType  string `json:"mediaType"`
			Digest     string `json:"digest"`
			Size       int64  `json:"size"`
			Length     int64  `json:"length"`
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
		} `json:"target"`
		Actor struct {
			Name string `json:"name"`
		} `json:"actor"`
	} `json:"events"`
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/registry/events" {
		s.events(w, r)
		return
	}
	if r.URL.Path == "/api/v1/registry/token" {
		s.token(w, r)
		return
	}
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) < 5 || len(segments) > 7 || segments[0] != "api" || segments[1] != "v1" ||
		segments[2] != "projects" || segments[3] == "" || segments[4] != "internal-registry" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	projectID := segments[3]
	if len(segments) == 6 && segments[5] == "cleanup-schedule" {
		var update *biz.Schedule
		switch r.Method {
		case http.MethodGet:
		case http.MethodPut:
			var body struct {
				Enabled *bool  `json:"enabled"`
				Keep    int    `json:"keep"`
				Days    *int   `json:"days"`
				Hour    *int   `json:"hour_utc"`
				Version *int64 `json:"version"`
			}
			if httpx.DecodeJSON(w, r, &body) != nil || body.Enabled == nil || body.Days == nil || body.Hour == nil || body.Version == nil {
				httpx.ErrorRequest(w, r, 400, "invalid_json")
				return
			}
			update = &biz.Schedule{Enabled: *body.Enabled, Keep: body.Keep, Days: *body.Days, Hour: *body.Hour, Version: *body.Version}
		default:
			httpx.ErrorRequest(w, r, 405, "method_not_allowed")
			return
		}
		v, err := s.Scheduler.Policy(r.Context(), principal, projectID, update, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		out := map[string]any{"enabled": v.Enabled, "keep": v.Keep, "days": v.Days, "hour_utc": v.Hour, "version": v.Version, "deleted": v.Deleted, "failed": v.Failed, "result": v.Result}
		if !v.Next.IsZero() && v.Result != "running" {
			out["next_run"] = v.Next
		}
		if !v.Last.IsZero() {
			out["last_run"] = v.Last
		}
		httpx.JSON(w, 200, out)
		return
	}
	if len(segments) == 6 && segments[5] == "cleanup" && r.Method == http.MethodPost {
		var body cleanupRequest
		if err := httpx.DecodeJSON(w, r, &body); err != nil {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_json")
			return
		}
		if body.Days == nil {
			writeError(w, r, biz.ErrInvalidRequest)
			return
		}
		items, err := s.useCase.Cleanup(r.Context(), principal, projectID, biz.CleanupRequest{Keep: body.Keep, Days: *body.Days, EventIDs: body.EventIDs}, httpx.RequestIDFromContext(r.Context()), s.TagClient)
		if writeError(w, r, err) {
			return
		}
		rows := make([]cleanupItem, len(items))
		for i, item := range items {
			rows[i] = cleanupItem(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": rows})
		return
	}
	if len(segments) == 5 && r.Method == http.MethodGet {
		info, err := s.useCase.Info(principal, projectID)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, infoResponse{
			Enabled: info.Enabled, Server: info.Server, Namespace: info.Namespace,
			CredentialTTLSeconds: info.CredentialTTLSeconds, TokenTTLSeconds: info.TokenTTLSeconds,
		})
		return
	}
	if len(segments) == 6 && segments[5] == "credentials" && r.Method == http.MethodPost {
		var request issueRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		credential, err := s.useCase.Issue(r.Context(), principal, projectID, request.Repository, request.Actions, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		httpx.JSON(w, http.StatusCreated, credentialResponse{
			Server: credential.Server, Namespace: credential.Namespace,
			Repository: credential.Repository, Username: credential.Username,
			Password: credential.Password, Actions: credential.Actions, ExpiresAt: credential.ExpiresAt,
		})
		return
	}
	if len(segments) == 6 && segments[5] == "images" && r.Method == http.MethodGet {
		items, err := s.useCase.ListImageCandidates(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]imageCandidateResponse, len(items))
		for index, item := range items {
			responses[index] = imageCandidateResponseFromDomain(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": responses})
		return
	}
	if len(segments) == 7 && segments[5] == "images" && strings.HasSuffix(segments[6], ":import") && r.Method == http.MethodPost {
		var request importImageRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		eventID := strings.TrimSuffix(segments[6], ":import")
		item, err := s.useCase.ImportImageCandidate(r.Context(), principal, projectID, eventID,
			request.ApplicationID, request.TargetPlatform, runtimespec.Spec{}, httpx.RequestIDFromContext(r.Context()))
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, imageCandidateResponseFromDomain(item))
		return
	}
	if len(segments) == 5 || len(segments) == 6 {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
}

func imageCandidateResponseFromDomain(item biz.ImageCandidate) imageCandidateResponse {
	response := imageCandidateResponse{TagRemoved: item.TagRemoved,
		EventID: item.EventID, Repository: item.Repository, Digest: item.Digest,
		MediaType: item.MediaType, Tag: item.Tag, Size: item.Size,
		PushedBy: item.PushedBy, PushedAt: item.PushedAt, ReceivedAt: item.ReceivedAt,
		ArtifactID: item.ArtifactID, ApplicationID: item.ApplicationID,
	}
	if !item.ImportedAt.IsZero() {
		value := item.ImportedAt
		response.ImportedAt = &value
	}
	return response
}

func (s *HTTP) events(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if s.notificationToken == "" || len(provided) != len(s.notificationToken) ||
		subtle.ConstantTimeCompare([]byte(provided), []byte(s.notificationToken)) != 1 {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "invalid_registry_event_token")
		return
	}
	if r.Header.Get("Content-Type") != "application/vnd.docker.distribution.events.v2+json" {
		httpx.ErrorRequest(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024*1024)
	decoder := json.NewDecoder(r.Body)
	var envelope notificationEnvelope
	if err := decoder.Decode(&envelope); err != nil || len(envelope.Events) > 100 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_event")
		return
	}
	accepted := 0
	for _, event := range envelope.Events {
		if event.Action != "push" || !strings.Contains(event.Target.MediaType, "manifest") &&
			!strings.Contains(event.Target.MediaType, "image.index") {
			continue
		}
		size := event.Target.Size
		if size == 0 {
			size = event.Target.Length
		}
		if err := s.useCase.RecordManifestPush(r.Context(), biz.ManifestPush{
			EventID: event.ID, Repository: event.Target.Repository, Digest: event.Target.Digest,
			MediaType: event.Target.MediaType, Tag: event.Target.Tag, Size: size,
			PushedBy: event.Actor.Name, PushedAt: event.Timestamp,
		}); err != nil {
			if errors.Is(err, biz.ErrInvalidRequest) {
				continue
			}
			if writeError(w, r, err) {
				return
			}
		}
		accepted++
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"accepted": accepted})
}

func (s *HTTP) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if s.signer == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "internal_registry_disabled")
		return
	}
	values := r.URL.Query()
	allowed := map[string]bool{"service": true, "scope": true, "client_id": true, "offline_token": true, "account": true}
	for key, items := range values {
		if !allowed[key] || key != "scope" && len(items) != 1 || len(items) > 8 {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_scope")
			return
		}
		maximumLength := 200
		if key == "scope" {
			maximumLength = 512
		}
		for _, item := range items {
			if len(item) > maximumLength {
				httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_scope")
				return
			}
		}
	}
	if len(values["service"]) != 1 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_scope")
		return
	}
	if offlineToken := values.Get("offline_token"); offlineToken != "" && offlineToken != "true" && offlineToken != "false" {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_scope")
		return
	}
	username, password, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="OwnDock Registry"`)
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "registry_authentication_required")
		return
	}
	requested, err := parseRequestedAccess(values["scope"])
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_registry_scope")
		return
	}
	authorization, err := s.useCase.Authorize(r.Context(), username, password, values.Get("service"), requested)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="OwnDock Registry"`)
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "invalid_registry_credentials")
		return
	}
	token, err := s.signer.Sign(authorization)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
		return
	}
	expiresIn := int64(authorization.ExpiresAt.Sub(authorization.IssuedAt).Seconds())
	if expiresIn < 60 {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "registry_credential_expired")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{
		"token": token, "access_token": token, "expires_in": expiresIn,
		"issued_at": authorization.IssuedAt.Format(time.RFC3339),
	})
}

func parseRequestedAccess(values []string) ([]biz.RequestedAccess, error) {
	result := make([]biz.RequestedAccess, 0, len(values))
	for _, value := range values {
		for _, scope := range strings.Fields(value) {
			parts := strings.SplitN(scope, ":", 3)
			if len(parts) != 3 || parts[0] != "repository" || parts[1] == "" || len(parts[1]) > 256 {
				return nil, biz.ErrInvalidRequest
			}
			actions := strings.Split(parts[2], ",")
			if len(actions) > 3 {
				return nil, biz.ErrInvalidRequest
			}
			for _, action := range actions {
				if action != "pull" && action != "push" && action != "delete" {
					return nil, biz.ErrInvalidRequest
				}
			}
			result = append(result, biz.RequestedAccess{Type: parts[0], Name: parts[1], Actions: actions})
		}
	}
	if len(result) > 8 {
		return nil, biz.ErrInvalidRequest
	}
	return result, nil
}

func writeError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, security.ErrUnauthenticated):
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, security.ErrForbidden):
		httpx.ErrorRequest(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, biz.ErrScheduleConflict):
		httpx.ErrorRequest(w, r, 409, "registry_schedule_conflict")
	case errors.Is(err, biz.ErrDisabled):
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "internal_registry_disabled")
	case errors.Is(err, biz.ErrInvalidRequest):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_internal_registry_request")
	case errors.Is(err, biz.ErrImageNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "internal_registry_image_not_found")
	case errors.Is(err, biz.ErrApplicationNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "application_not_found")
	case errors.Is(err, biz.ErrImageAlreadyImported):
		httpx.ErrorRequest(w, r, http.StatusConflict, "internal_registry_image_already_imported")
	case errors.Is(err, biz.ErrArtifactImportUnavailable):
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "internal_registry_artifact_import_unavailable")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}
