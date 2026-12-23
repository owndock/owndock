package biz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
)

type repositoryStub struct {
	grant      Grant
	candidates []ImageCandidate
	err        error
}

func (r *repositoryStub) Create(_ context.Context, grant Grant) error { r.grant = grant; return r.err }
func (r *repositoryStub) GetByUsername(_ context.Context, username string) (Grant, error) {
	if r.err != nil {
		return Grant{}, r.err
	}
	if username != r.grant.Username {
		return Grant{}, ErrInvalidCredentials
	}
	return r.grant, nil
}
func (r *repositoryStub) CreateImageCandidate(_ context.Context, candidate ImageCandidate) error {
	for _, item := range r.candidates {
		if item.EventID == candidate.EventID {
			return ErrDuplicateEvent
		}
	}
	r.candidates = append(r.candidates, candidate)
	return nil
}
func (r *repositoryStub) GetImageCandidate(_ context.Context, eventID string) (ImageCandidate, error) {
	for _, item := range r.candidates {
		if item.EventID == eventID {
			return item, nil
		}
	}
	return ImageCandidate{}, ErrInvalidRequest
}
func (r *repositoryStub) ListImageCandidates(_ context.Context, projectID string, _ int64) ([]ImageCandidate, error) {
	result := make([]ImageCandidate, 0, len(r.candidates))
	for _, item := range r.candidates {
		if item.ProjectID == projectID {
			result = append(result, item)
		}
	}
	return result, nil
}
func (r *repositoryStub) ClaimImageCandidate(_ context.Context, eventID, applicationID, artifactID string, importedAt time.Time) error {
	for index := range r.candidates {
		if r.candidates[index].EventID == eventID && r.candidates[index].ArtifactID == "" {
			r.candidates[index].ApplicationID, r.candidates[index].ArtifactID = applicationID, artifactID
			r.candidates[index].ImportedAt = importedAt
			return nil
		}
	}
	return ErrDuplicateEvent
}

type passwordStub struct{}

func (passwordStub) Hash(value string) (string, error) { return passwordDigest(value), nil }
func (passwordStub) Verify(value, encoded string) bool { return passwordDigest(value) == encoded }
func (passwordStub) DummyHash() string                 { return passwordDigest("dummy") }
func passwordDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type auditStub struct{ event sharedaudit.Event }

func (a *auditStub) Record(_ context.Context, event sharedaudit.Event) error {
	a.event = event
	return nil
}

type artifactImporterStub struct {
	request ArtifactImportRequest
	calls   int
}

func (s *artifactImporterStub) ImportInternalRegistryArtifact(_ context.Context, _ security.Principal,
	request ArtifactImportRequest) (string, error) {
	s.calls++
	s.request = request
	return "artifact-1", nil
}

func TestIssueAndAuthorizeProjectScopedRepository(t *testing.T) {
	now := time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC)
	repository := &repositoryStub{grant: Grant{
		OrganizationID: "organization-1", ProjectID: "project-1", Username: "owndock_grant-1",
		Repository: "projects/project-1/team/api", Actions: []string{"push"},
	}}
	audit := &auditStub{}
	ids := []string{"grant-1", "audit-1"}
	useCase, err := NewUseCase(Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "owndock-registry",
		Issuer: "owndock", CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, repository, passwordStub{}, audit, func() (string, error) { value := ids[0]; ids = ids[1:]; return value, nil }, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewUseCase() error = %v", err)
	}
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleDeveloper}
	credential, err := useCase.Issue(t.Context(), principal, "project-1", "team/api", []string{"push", "pull", "push"}, "request-1")
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if credential.Server != "registry.example.com" || credential.Repository != "projects/project-1/team/api" || credential.Password == "" ||
		len(credential.Actions) != 2 || audit.event.Action != "internal_registry.credential.issue" {
		t.Fatalf("credential = %+v, audit = %+v", credential, audit.event)
	}
	authorization, err := useCase.Authorize(t.Context(), credential.Username, credential.Password, "owndock-registry", []RequestedAccess{
		{Type: "repository", Name: credential.Repository, Actions: []string{"pull", "delete", "push"}},
		{Type: "repository", Name: "projects/other/api", Actions: []string{"pull"}},
	})
	if err != nil {
		t.Fatalf("Authorize() error = %v", err)
	}
	if len(authorization.Access) != 1 || len(authorization.Access[0].Actions) != 2 || authorization.ExpiresAt != now.Add(5*time.Minute) {
		t.Fatalf("authorization = %+v", authorization)
	}
}

func TestRegistryRejectsUnsafeRepositoryAndInvalidCredential(t *testing.T) {
	useCase, err := NewUseCase(Config{Enabled: true, PublicURL: "https://registry.example.com", Service: "registry", Issuer: "owndock", CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute}, &repositoryStub{}, passwordStub{}, &auditStub{}, func() (string, error) { return "id", nil }, time.Now)
	if err != nil {
		t.Fatalf("NewUseCase() error = %v", err)
	}
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleDeveloper}
	for _, repository := range []string{"Team/API", "../api", "api:latest", "/api", "api//worker"} {
		if _, err := useCase.Issue(t.Context(), principal, "project-1", repository, []string{"push"}, ""); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("Issue(%q) error = %v", repository, err)
		}
	}
	if _, err := useCase.Issue(t.Context(), principal, "project-1", "api", []string{"push", "delete"}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Issue() accepted unsupported action: %v", err)
	}
	if _, err := useCase.Authorize(t.Context(), "missing", "wrong", "registry", nil); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authorize() error = %v", err)
	}
}

func TestViewerCannotIssueRegistryCredential(t *testing.T) {
	useCase, _ := NewUseCase(Config{}, &repositoryStub{}, passwordStub{}, &auditStub{}, func() (string, error) { return "id", nil }, time.Now)
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleViewer}
	if _, err := useCase.Issue(t.Context(), principal, "project-1", "api", []string{"push"}, ""); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("Issue() error = %v", err)
	}
}

func TestRecordAndListManifestPushIsProjectScopedAndIdempotent(t *testing.T) {
	now := time.Date(2026, 10, 3, 2, 0, 0, 0, time.UTC)
	repository := &repositoryStub{grant: Grant{
		OrganizationID: "organization-1", ProjectID: "project-1", Username: "owndock_grant-1",
		Repository: "projects/project-1/team/api", Actions: []string{"push"},
	}}
	useCase, err := NewUseCase(Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "registry", Issuer: "owndock",
		CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, repository, passwordStub{}, &auditStub{}, func() (string, error) { return "id", nil }, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewUseCase() error = %v", err)
	}
	input := ManifestPush{
		EventID: "event-1", Repository: "projects/project-1/team/api",
		Digest:    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		MediaType: "application/vnd.oci.image.manifest.v1+json", Tag: "release-1",
		Size: 512, PushedBy: "owndock_grant-1", PushedAt: now.Add(-time.Second),
	}
	if err := useCase.RecordManifestPush(t.Context(), input); err != nil {
		t.Fatalf("RecordManifestPush() error = %v", err)
	}
	if err := useCase.RecordManifestPush(t.Context(), input); err != nil {
		t.Fatalf("idempotent RecordManifestPush() error = %v", err)
	}
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleViewer}
	items, err := useCase.ListImageCandidates(t.Context(), principal, "project-1")
	if err != nil || len(items) != 1 || items[0].Repository != input.Repository || items[0].Digest != input.Digest {
		t.Fatalf("ListImageCandidates() = %+v, %v", items, err)
	}
	conflict := input
	conflict.Tag = "other"
	if err := useCase.RecordManifestPush(t.Context(), conflict); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("conflicting event error = %v", err)
	}
}

func TestImportImageCandidateBindsApplicationIdempotently(t *testing.T) {
	now := time.Date(2026, 10, 3, 3, 0, 0, 0, time.UTC)
	repository := &repositoryStub{candidates: []ImageCandidate{{
		EventID: "event-1", OrganizationID: "organization-1", ProjectID: "project-1",
		Repository: "projects/project-1/team/api",
		Digest:     "sha256:" + strings.Repeat("b", 64),
	}}}
	importer := &artifactImporterStub{}
	useCase, err := NewUseCase(Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "registry", Issuer: "owndock",
		CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, repository, passwordStub{}, &auditStub{}, func() (string, error) { return "id", nil }, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	useCase.WithArtifactImporter(importer)
	principal := security.Principal{UserID: "user-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleDeveloper}
	created, err := useCase.ImportImageCandidate(t.Context(), principal, "project-1", "event-1",
		"application-1", "linux/amd64", runtimespec.Spec{}, "request-1")
	if err != nil || created.ArtifactID != "artifact-1" || created.ApplicationID != "application-1" ||
		importer.calls != 1 || importer.request.ImageDigest != "registry.example.com/projects/project-1/team/api@"+repository.candidates[0].Digest {
		t.Fatalf("created=%+v importer=%+v err=%v", created, importer, err)
	}
	replayed, err := useCase.ImportImageCandidate(t.Context(), principal, "project-1", "event-1",
		"application-1", "linux/amd64", runtimespec.Spec{}, "request-2")
	if err != nil || replayed.ArtifactID != created.ArtifactID || importer.calls != 1 {
		t.Fatalf("replayed=%+v calls=%d err=%v", replayed, importer.calls, err)
	}
	if _, err := useCase.ImportImageCandidate(t.Context(), principal, "project-1", "event-1",
		"application-2", "linux/amd64", runtimespec.Spec{}, "request-3"); !errors.Is(err, ErrImageAlreadyImported) {
		t.Fatalf("conflicting application error = %v", err)
	}
}

func TestServiceCredentialIssuerAuthorizesOnlyExactRequestedProjectRepository(t *testing.T) {
	now := time.Date(2026, 10, 3, 4, 0, 0, 0, time.UTC)
	repository := &repositoryStub{}
	config := Config{Enabled: true, PublicURL: "https://registry.example.com", Service: "registry",
		Issuer: "owndock", CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute}
	issuer, err := NewServiceCredentialIssuer(config, repository, passwordStub{},
		func() (string, error) { return "service-1", nil }, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	credential, err := issuer.IssueProjectPull(t.Context(), "project-1")
	if err != nil || !repository.grant.ProjectScope || repository.grant.Repository != "projects/project-1" {
		t.Fatalf("credential=%+v grant=%+v err=%v", credential, repository.grant, err)
	}
	useCase, _ := NewUseCase(config, repository, passwordStub{}, &auditStub{},
		func() (string, error) { return "id", nil }, func() time.Time { return now })
	authorization, err := useCase.Authorize(t.Context(), credential.Username, credential.Password, "registry", []RequestedAccess{
		{Type: "repository", Name: "projects/project-1/team/api", Actions: []string{"pull", "push"}},
		{Type: "repository", Name: "projects/project-2/team/api", Actions: []string{"pull"}},
	})
	if err != nil || len(authorization.Access) != 1 || authorization.Access[0].Name != "projects/project-1/team/api" ||
		!slices.Equal(authorization.Access[0].Actions, []string{"pull"}) {
		t.Fatalf("authorization=%+v err=%v", authorization, err)
	}
}

func TestManifestPushRejectsNonProjectAndMutableTargets(t *testing.T) {
	now := time.Date(2026, 10, 3, 2, 0, 0, 0, time.UTC)
	useCase, _ := NewUseCase(Config{
		Enabled: true, PublicURL: "https://registry.example.com", Service: "registry", Issuer: "owndock",
		CredentialTTL: 15 * time.Minute, TokenTTL: 5 * time.Minute,
	}, &repositoryStub{grant: Grant{OrganizationID: "organization-1", ProjectID: "project-1", Username: "owndock_grant-1", Repository: "projects/project-1/api", Actions: []string{"push"}}}, passwordStub{}, &auditStub{}, func() (string, error) { return "id", nil }, func() time.Time { return now })
	valid := ManifestPush{
		EventID: "event-1", Repository: "projects/project-1/api",
		Digest:    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		MediaType: "application/vnd.docker.distribution.manifest.v2+json", PushedAt: now,
	}
	for _, mutate := range []func(*ManifestPush){
		func(item *ManifestPush) { item.Repository = "library/api" },
		func(item *ManifestPush) { item.Digest = "latest" },
		func(item *ManifestPush) { item.MediaType = "application/octet-stream" },
		func(item *ManifestPush) { item.Tag = "bad/tag" },
		func(item *ManifestPush) { item.Size = 8*1024*1024 + 1 },
	} {
		item := valid
		mutate(&item)
		if err := useCase.RecordManifestPush(t.Context(), item); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("RecordManifestPush(%+v) error = %v", item, err)
		}
	}
}
