package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type serviceRepository struct {
	grant      biz.Grant
	candidates []biz.ImageCandidate
}

func (r *serviceRepository) Create(_ context.Context, grant biz.Grant) error {
	r.grant = grant
	return nil
}
func (r *serviceRepository) GetByUsername(_ context.Context, username string) (biz.Grant, error) {
	if username != r.grant.Username {
		return biz.Grant{}, biz.ErrInvalidCredentials
	}
	return r.grant, nil
}
func (r *serviceRepository) CreateImageCandidate(_ context.Context, candidate biz.ImageCandidate) error {
	for _, item := range r.candidates {
		if item.EventID == candidate.EventID {
			return biz.ErrDuplicateEvent
		}
	}
	r.candidates = append(r.candidates, candidate)
	return nil
}
func (r *serviceRepository) GetImageCandidate(_ context.Context, eventID string) (biz.ImageCandidate, error) {
	for _, item := range r.candidates {
		if item.EventID == eventID {
			return item, nil
		}
	}
	return biz.ImageCandidate{}, biz.ErrInvalidRequest
}
func (r *serviceRepository) ListImageCandidates(_ context.Context, projectID string, _ int64) ([]biz.ImageCandidate, error) {
	result := make([]biz.ImageCandidate, 0, len(r.candidates))
	for _, item := range r.candidates {
		if item.ProjectID == projectID {
			result = append(result, item)
		}
	}
	return result, nil
}
func (r *serviceRepository) ClaimImageCandidate(_ context.Context, eventID, applicationID, artifactID string, importedAt time.Time) error {
	for index := range r.candidates {
		if r.candidates[index].EventID == eventID && r.candidates[index].ArtifactID == "" {
			r.candidates[index].ApplicationID, r.candidates[index].ArtifactID = applicationID, artifactID
			r.candidates[index].ImportedAt = importedAt
			return nil
		}
	}
	return biz.ErrDuplicateEvent
}

type servicePasswords struct{}

func (servicePasswords) Hash(value string) (string, error) { return "hash:" + value, nil }
func (servicePasswords) Verify(value, encoded string) bool { return encoded == "hash:"+value }
func (servicePasswords) DummyHash() string                 { return "hash:dummy" }

type serviceAudit struct{}

func (serviceAudit) Record(context.Context, sharedaudit.Event) error { return nil }

type signerStub struct{ authorization biz.TokenAuthorization }

func (s *signerStub) Sign(authorization biz.TokenAuthorization) (string, error) {
	s.authorization = authorization
	return "signed-token", nil
}

type serviceArtifactImporter struct{}

func (serviceArtifactImporter) ImportInternalRegistryArtifact(context.Context, security.Principal,
	biz.ArtifactImportRequest) (string, error) {
	return "artifact-1", nil
}

func TestParseRequestedAccessUsesBoundedExactScopes(t *testing.T) {
	access, err := parseRequestedAccess([]string{"repository:projects/project-1/api:pull,push repository:projects/project-1/worker:pull"})
	if err != nil || len(access) != 2 || access[0].Name != "projects/project-1/api" || len(access[0].Actions) != 2 {
		t.Fatalf("parseRequestedAccess() = %+v, %v", access, err)
	}
	for _, value := range []string{"repository::pull", "namespace:project:pull", "repository:name:*", "repository:name:pull,push,delete,extra"} {
		if _, err := parseRequestedAccess([]string{value}); err == nil {
			t.Errorf("parseRequestedAccess(%q) did not reject value", value)
		}
	}
	if _, err := parseRequestedAccess(nil); err != nil {
		t.Fatalf("empty token scope error = %v", err)
	}
}

func TestHTTPIssuesCredentialAndExchangesDistributionToken(t *testing.T) {
	now := time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC)
	repository := &serviceRepository{grant: biz.Grant{
		OrganizationID: "organization-1", ProjectID: "project-1", Username: "owndock_grant-1",
		Repository: "projects/project-1/team/api", Actions: []string{"push"},
	}}
	ids := []string{"grant-1", "audit-1"}
	useCase, err := biz.NewUseCase(biz.Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "owndock-registry",
		Issuer: "owndock", CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, repository, servicePasswords{}, serviceAudit{}, func() (string, error) { value := ids[0]; ids = ids[1:]; return value, nil }, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewUseCase() error = %v", err)
	}
	signer := &signerStub{}
	handler, err := NewHTTP(useCase, signer)
	if err != nil {
		t.Fatalf("NewHTTP() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/projects/project-1/internal-registry/credentials", strings.NewReader(`{"repository":"team/api","actions":["pull","push"]}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(security.WithPrincipal(request.Context(), security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleDeveloper}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("issue status = %d, headers = %v, body = %s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	var credential credentialResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &credential); err != nil {
		t.Fatalf("decode credential: %v", err)
	}
	if credential.Repository != "projects/project-1/team/api" || credential.Password == "" {
		t.Fatalf("credential = %+v", credential)
	}

	tokenRequest := httptest.NewRequest(http.MethodGet, "/api/v1/registry/token?service=owndock-registry&scope=repository%3Aprojects%2Fproject-1%2Fteam%2Fapi%3Apull%2Cpush", nil)
	tokenRequest.SetBasicAuth(credential.Username, credential.Password)
	tokenRecorder := httptest.NewRecorder()
	handler.ServeHTTP(tokenRecorder, tokenRequest)
	if tokenRecorder.Code != http.StatusOK || tokenRecorder.Header().Get("Cache-Control") != "no-store" || len(signer.authorization.Access) != 1 {
		t.Fatalf("token status = %d, authorization = %+v, body = %s", tokenRecorder.Code, signer.authorization, tokenRecorder.Body.String())
	}
	var token map[string]any
	if err := json.Unmarshal(tokenRecorder.Body.Bytes(), &token); err != nil || token["token"] != "signed-token" || token["access_token"] != "signed-token" {
		t.Fatalf("token response = %+v, error = %v", token, err)
	}
}

func TestTokenEndpointRejectsUnboundedAndMalformedQueryValues(t *testing.T) {
	useCase, err := biz.NewUseCase(biz.Config{}, &serviceRepository{}, servicePasswords{}, serviceAudit{},
		func() (string, error) { return "id", nil }, time.Now)
	if err != nil {
		t.Fatalf("NewUseCase() error = %v", err)
	}
	handler, err := NewHTTP(useCase, &signerStub{})
	if err != nil {
		t.Fatalf("NewHTTP() error = %v", err)
	}
	for _, target := range []string{
		"/api/v1/registry/token?service=" + strings.Repeat("a", 201),
		"/api/v1/registry/token?service=registry&client_id=" + strings.Repeat("a", 201),
		"/api/v1/registry/token?service=registry&account=" + strings.Repeat("a", 201),
		"/api/v1/registry/token?service=registry&scope=" + strings.Repeat("a", 513),
		"/api/v1/registry/token?service=registry&offline_token=yes",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.SetBasicAuth("user", "password")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("%s status = %d, want %d", target, recorder.Code, http.StatusBadRequest)
		}
	}
}

func TestDistributionEventCallbackAuthenticatesAndListsManifestPush(t *testing.T) {
	now := time.Date(2026, 10, 3, 2, 0, 0, 0, time.UTC)
	repository := &serviceRepository{grant: biz.Grant{
		OrganizationID: "organization-1", ProjectID: "project-1", Username: "owndock_grant-1",
		Repository: "projects/project-1/team/api", Actions: []string{"push"},
	}}
	useCase, err := biz.NewUseCase(biz.Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "owndock-registry",
		Issuer: "owndock", CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, repository, servicePasswords{}, serviceAudit{}, func() (string, error) { return "id", nil }, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	useCase.WithArtifactImporter(serviceArtifactImporter{})
	handler, _ := NewHTTP(useCase, &signerStub{})
	handler.WithNotificationToken("event-secret")
	body := `{"events":[{"id":"event-1","timestamp":"2026-10-03T01:59:59Z","action":"push","target":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":512,"repository":"projects/project-1/team/api","tag":"release-1","url":"http://registry/v2/x"},"actor":{"name":"owndock_grant-1"},"request":{"id":"request-1"},"source":{"instanceID":"registry-1"}}]}`
	unauthorized := httptest.NewRequest(http.MethodPost, "/api/v1/registry/events", strings.NewReader(body))
	unauthorized.Header.Set("Content-Type", "application/vnd.docker.distribution.events.v2+json")
	unauthorizedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthorizedRecorder, unauthorized)
	if unauthorizedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized event status = %d", unauthorizedRecorder.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/registry/events", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/vnd.docker.distribution.events.v2+json")
	request.Header.Set("Authorization", "Bearer event-secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted || len(repository.candidates) != 1 {
		t.Fatalf("event status = %d, candidates = %+v, body = %s", recorder.Code, repository.candidates, recorder.Body.String())
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/projects/project-1/internal-registry/images", nil)
	list = list.WithContext(security.WithPrincipal(list.Context(), security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleViewer}))
	listRecorder := httptest.NewRecorder()
	handler.ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK || !strings.Contains(listRecorder.Body.String(), `"event_id":"event-1"`) {
		t.Fatalf("list status = %d, body = %s", listRecorder.Code, listRecorder.Body.String())
	}

	importRequest := httptest.NewRequest(http.MethodPost,
		"/api/v1/projects/project-1/internal-registry/images/event-1:import",
		strings.NewReader(`{"application_id":"application-1","target_platform":"linux/amd64"}`))
	importRequest.Header.Set("Content-Type", "application/json")
	importRequest = importRequest.WithContext(security.WithPrincipal(importRequest.Context(),
		security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleDeveloper}))
	importRecorder := httptest.NewRecorder()
	handler.ServeHTTP(importRecorder, importRequest)
	if importRecorder.Code != http.StatusCreated || !strings.Contains(importRecorder.Body.String(), `"artifact_id":"artifact-1"`) {
		t.Fatalf("import status = %d, body = %s", importRecorder.Code, importRecorder.Body.String())
	}
}
