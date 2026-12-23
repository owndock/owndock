package biz

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrDisabled                  = errors.New("internal registry is disabled")
	ErrInvalidRequest            = errors.New("internal registry request is invalid")
	ErrInvalidCredentials        = errors.New("internal registry credentials are invalid")
	ErrDuplicateEvent            = errors.New("internal registry event already exists")
	ErrImageNotFound             = errors.New("internal registry image was not found")
	ErrApplicationNotFound       = errors.New("internal registry target application was not found")
	ErrImageAlreadyImported      = errors.New("internal registry image is already imported")
	ErrArtifactImportUnavailable = errors.New("internal registry artifact import is unavailable")
)

var repositoryComponent = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

type Config struct {
	Enabled       bool
	PublicURL     string
	Service       string
	Issuer        string
	CredentialTTL time.Duration
	TokenTTL      time.Duration
}

func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	parsed, err := url.Parse(c.PublicURL)
	if err != nil || parsed.Host == "" || c.Service == "" || c.Issuer == "" ||
		c.CredentialTTL < 5*time.Minute || c.CredentialTTL > 24*time.Hour ||
		c.TokenTTL < time.Minute || c.TokenTTL > 15*time.Minute || c.TokenTTL > c.CredentialTTL {
		return ErrInvalidRequest
	}
	return nil
}

type Info struct {
	Enabled              bool
	Server               string
	Namespace            string
	CredentialTTLSeconds int64
	TokenTTLSeconds      int64
}

type Grant struct {
	ID             string
	OrganizationID string
	ProjectID      string
	ActorID        string
	Username       string
	PasswordHash   string
	Repository     string
	ProjectScope   bool
	Actions        []string
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

type IssuedCredential struct {
	Server     string
	Namespace  string
	Repository string
	Username   string
	Password   string
	Actions    []string
	ExpiresAt  time.Time
}

type Access struct {
	Type    string
	Name    string
	Actions []string
}

type TokenAuthorization struct {
	Subject   string
	Audience  string
	Issuer    string
	Access    []Access
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type RequestedAccess struct {
	Type    string
	Name    string
	Actions []string
}

type ImageCandidate struct {
	TagRemoved     bool
	EventID        string
	OrganizationID string
	ProjectID      string
	Repository     string
	Digest         string
	MediaType      string
	Tag            string
	Size           int64
	PushedBy       string
	PushedAt       time.Time
	ReceivedAt     time.Time
	ArtifactID     string
	ApplicationID  string
	ImportedAt     time.Time
}

type ManifestPush struct {
	EventID    string
	Repository string
	Digest     string
	MediaType  string
	Tag        string
	Size       int64
	PushedBy   string
	PushedAt   time.Time
}

type ArtifactImportRequest struct {
	OrganizationID string
	ProjectID      string
	ApplicationID  string
	ImageDigest    string
	EventID        string
	TargetPlatform string
	RuntimeSpec    runtimespec.Spec
	RequestID      string
}

type ArtifactImporter interface {
	ImportInternalRegistryArtifact(context.Context, security.Principal, ArtifactImportRequest) (string, error)
}

type Repository interface {
	Create(context.Context, Grant) error
	GetByUsername(context.Context, string) (Grant, error)
	CreateImageCandidate(context.Context, ImageCandidate) error
	GetImageCandidate(context.Context, string) (ImageCandidate, error)
	ListImageCandidates(context.Context, string, int64) ([]ImageCandidate, error)
	ClaimImageCandidate(context.Context, string, string, string, time.Time) error
}

type PasswordHasher interface {
	Hash(string) (string, error)
	Verify(string, string) bool
	DummyHash() string
}

type UseCase struct {
	config     Config
	repository Repository
	passwords  PasswordHasher
	audit      sharedaudit.Recorder
	newID      func() (string, error)
	now        func() time.Time
	importer   ArtifactImporter
}

func (u *UseCase) WithArtifactImporter(importer ArtifactImporter) *UseCase {
	u.importer = importer
	return u
}

func NewUseCase(config Config, repository Repository, passwords PasswordHasher, audit sharedaudit.Recorder, newID func() (string, error), now func() time.Time) (*UseCase, error) {
	if err := config.Validate(); err != nil || repository == nil || passwords == nil || audit == nil || newID == nil || now == nil {
		return nil, ErrInvalidRequest
	}
	return &UseCase{config: config, repository: repository, passwords: passwords, audit: audit, newID: newID, now: now}, nil
}

func (u *UseCase) Info(principal security.Principal, projectID string) (Info, error) {
	if err := principal.Require(security.PermissionRegistryRead); err != nil {
		return Info{}, err
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" || len(projectID) > 160 || strings.ToLower(projectID) != projectID {
		return Info{}, ErrInvalidRequest
	}
	info := Info{Enabled: u.config.Enabled}
	if !u.config.Enabled {
		return info, nil
	}
	parsed, _ := url.Parse(u.config.PublicURL)
	info.Server = parsed.Host
	info.Namespace = projectNamespace(projectID)
	info.CredentialTTLSeconds = int64(u.config.CredentialTTL.Seconds())
	info.TokenTTLSeconds = int64(u.config.TokenTTL.Seconds())
	return info, nil
}

func (u *UseCase) Issue(ctx context.Context, principal security.Principal, projectID, repository string, actions []string, requestID string) (IssuedCredential, error) {
	if err := principal.Require(security.PermissionInternalRegistryPush); err != nil {
		return IssuedCredential{}, err
	}
	if !u.config.Enabled {
		return IssuedCredential{}, ErrDisabled
	}
	projectID = strings.TrimSpace(projectID)
	repository = strings.TrimSpace(repository)
	actions = normalizeActions(actions)
	if projectID == "" || len(projectID) > 160 || strings.ToLower(projectID) != projectID || !validRepository(repository) || len(actions) == 0 {
		return IssuedCredential{}, ErrInvalidRequest
	}
	id, err := u.newID()
	if err != nil {
		return IssuedCredential{}, err
	}
	passwordBytes := make([]byte, 32)
	if _, err := rand.Read(passwordBytes); err != nil {
		return IssuedCredential{}, err
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	passwordHash, err := u.passwords.Hash(password)
	if err != nil {
		return IssuedCredential{}, err
	}
	now := u.now().UTC()
	parsed, _ := url.Parse(u.config.PublicURL)
	namespace := projectNamespace(projectID)
	fullRepository := namespace + "/" + repository
	grant := Grant{
		ID: id, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Username: "owndock_" + id,
		PasswordHash: passwordHash, Repository: fullRepository,
		Actions: actions, CreatedAt: now, ExpiresAt: now.Add(u.config.CredentialTTL),
	}
	if err := u.repository.Create(ctx, grant); err != nil {
		return IssuedCredential{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return IssuedCredential{}, err
	}
	if err := u.audit.Record(ctx, sharedaudit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: "internal_registry.credential.issue",
		ResourceType: "registry_repository", ResourceID: fullRepository,
		RequestID: requestID, CreatedAt: now,
	}); err != nil {
		return IssuedCredential{}, err
	}
	return IssuedCredential{
		Server: parsed.Host, Namespace: namespace, Repository: fullRepository,
		Username: grant.Username, Password: password,
		Actions: append([]string{}, actions...), ExpiresAt: grant.ExpiresAt,
	}, nil
}

func (u *UseCase) Authorize(ctx context.Context, username, password, service string, requested []RequestedAccess) (TokenAuthorization, error) {
	now := u.now().UTC()
	if !u.config.Enabled || service != u.config.Service || username == "" || password == "" {
		return TokenAuthorization{}, ErrInvalidCredentials
	}
	grant, err := u.repository.GetByUsername(ctx, username)
	if err != nil {
		if !errors.Is(err, ErrInvalidCredentials) {
			return TokenAuthorization{}, err
		}
		// Keep the expensive password path for unknown users to reduce username
		// enumeration signal at the token endpoint.
		u.passwords.Verify(password, u.passwords.DummyHash())
		return TokenAuthorization{}, ErrInvalidCredentials
	}
	if !u.passwords.Verify(password, grant.PasswordHash) || !now.Before(grant.ExpiresAt) {
		return TokenAuthorization{}, ErrInvalidCredentials
	}
	access := make([]Access, 0, len(requested))
	for _, item := range requested {
		allowedRepository := item.Name == grant.Repository || grant.ProjectScope &&
			strings.HasPrefix(item.Name, projectNamespace(grant.ProjectID)+"/")
		if item.Type != "repository" || !allowedRepository {
			continue
		}
		actions := make([]string, 0, len(item.Actions))
		for _, action := range item.Actions {
			if slices.Contains(grant.Actions, action) && !slices.Contains(actions, action) {
				actions = append(actions, action)
			}
		}
		if len(actions) > 0 {
			access = append(access, Access{Type: "repository", Name: item.Name, Actions: actions})
		}
	}
	expiresAt := now.Add(u.config.TokenTTL)
	if expiresAt.After(grant.ExpiresAt) {
		expiresAt = grant.ExpiresAt
	}
	return TokenAuthorization{
		Subject: grant.Username, Audience: u.config.Service, Issuer: u.config.Issuer,
		Access: access, IssuedAt: now, ExpiresAt: expiresAt,
	}, nil
}

func (u *UseCase) RecordManifestPush(ctx context.Context, input ManifestPush) error {
	if !u.config.Enabled {
		return ErrDisabled
	}
	input.EventID, input.Repository = strings.TrimSpace(input.EventID), strings.TrimSpace(input.Repository)
	input.Digest, input.MediaType = strings.TrimSpace(input.Digest), strings.TrimSpace(input.MediaType)
	input.Tag, input.PushedBy = strings.TrimSpace(input.Tag), strings.TrimSpace(input.PushedBy)
	projectID, ok := projectFromRepository(input.Repository)
	if !ok || !validEventIdentifier(input.EventID) || !validManifestDigest(input.Digest) ||
		!validManifestMediaType(input.MediaType) || !validTag(input.Tag) || input.Size < 0 ||
		input.Size > 8*1024*1024 || input.PushedAt.IsZero() || len(input.PushedBy) > 200 {
		return ErrInvalidRequest
	}
	grant, err := u.repository.GetByUsername(ctx, input.PushedBy)
	if err != nil || grant.ProjectID != projectID || grant.Repository != input.Repository ||
		!slices.Contains(grant.Actions, "push") {
		return ErrInvalidRequest
	}
	candidate := ImageCandidate{
		EventID: input.EventID, OrganizationID: grant.OrganizationID,
		ProjectID: projectID, Repository: input.Repository,
		Digest: input.Digest, MediaType: input.MediaType, Tag: input.Tag, Size: input.Size,
		PushedBy: input.PushedBy, PushedAt: input.PushedAt.UTC(), ReceivedAt: u.now().UTC(),
	}
	if err := u.repository.CreateImageCandidate(ctx, candidate); err != nil {
		if !errors.Is(err, ErrDuplicateEvent) {
			return err
		}
		existing, getErr := u.repository.GetImageCandidate(ctx, input.EventID)
		if getErr != nil || !sameImageCandidate(existing, candidate) {
			return ErrInvalidRequest
		}
	}
	return nil
}

func (u *UseCase) ListImageCandidates(ctx context.Context, principal security.Principal, projectID string) ([]ImageCandidate, error) {
	if err := principal.Require(security.PermissionRegistryRead); err != nil {
		return nil, err
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" || len(projectID) > 160 || strings.ToLower(projectID) != projectID {
		return nil, ErrInvalidRequest
	}
	return u.repository.ListImageCandidates(ctx, projectID, 100)
}

func (u *UseCase) ImportImageCandidate(ctx context.Context, principal security.Principal,
	projectID, eventID, applicationID, targetPlatform string, runtimeSpec runtimespec.Spec,
	requestID string) (ImageCandidate, error) {
	if err := principal.Require(security.PermissionArtifactCreate); err != nil {
		return ImageCandidate{}, err
	}
	projectID, eventID, applicationID = strings.TrimSpace(projectID), strings.TrimSpace(eventID), strings.TrimSpace(applicationID)
	if projectID == "" || eventID == "" || applicationID == "" {
		return ImageCandidate{}, ErrInvalidRequest
	}
	if u.importer == nil {
		return ImageCandidate{}, ErrArtifactImportUnavailable
	}
	candidate, err := u.repository.GetImageCandidate(ctx, eventID)
	if err != nil {
		return ImageCandidate{}, ErrImageNotFound
	}
	if candidate.ProjectID != projectID || candidate.OrganizationID != principal.OrganizationID {
		return ImageCandidate{}, ErrImageNotFound
	}
	if candidate.ArtifactID != "" {
		if candidate.ApplicationID == applicationID {
			return candidate, nil
		}
		return ImageCandidate{}, ErrImageAlreadyImported
	}
	parsed, _ := url.Parse(u.config.PublicURL)
	artifactID, err := u.importer.ImportInternalRegistryArtifact(ctx, principal, ArtifactImportRequest{
		OrganizationID: principal.OrganizationID, ProjectID: projectID, ApplicationID: applicationID,
		ImageDigest: parsed.Host + "/" + candidate.Repository + "@" + candidate.Digest,
		EventID:     candidate.EventID, TargetPlatform: strings.TrimSpace(targetPlatform),
		RuntimeSpec: runtimeSpec, RequestID: requestID,
	})
	if err != nil {
		return ImageCandidate{}, err
	}
	importedAt := u.now().UTC()
	if err := u.repository.ClaimImageCandidate(ctx, eventID, applicationID, artifactID, importedAt); err != nil {
		existing, getErr := u.repository.GetImageCandidate(ctx, eventID)
		if getErr == nil && existing.ArtifactID == artifactID && existing.ApplicationID == applicationID {
			return existing, nil
		}
		return ImageCandidate{}, ErrImageAlreadyImported
	}
	candidate.ArtifactID, candidate.ApplicationID, candidate.ImportedAt = artifactID, applicationID, importedAt
	return candidate, nil
}

type ServiceCredentialIssuer struct {
	config     Config
	repository Repository
	passwords  PasswordHasher
	newID      func() (string, error)
	now        func() time.Time
}

func NewServiceCredentialIssuer(config Config, repository Repository, passwords PasswordHasher,
	newID func() (string, error), now func() time.Time) (*ServiceCredentialIssuer, error) {
	if err := config.Validate(); err != nil || !config.Enabled || repository == nil || passwords == nil ||
		newID == nil || now == nil {
		return nil, ErrInvalidRequest
	}
	return &ServiceCredentialIssuer{config: config, repository: repository, passwords: passwords, newID: newID, now: now}, nil
}

func (i *ServiceCredentialIssuer) IssueProjectPull(ctx context.Context, projectID string) (IssuedCredential, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" || len(projectID) > 160 || strings.ToLower(projectID) != projectID {
		return IssuedCredential{}, ErrInvalidRequest
	}
	id, err := i.newID()
	if err != nil {
		return IssuedCredential{}, err
	}
	passwordBytes := make([]byte, 32)
	if _, err := rand.Read(passwordBytes); err != nil {
		return IssuedCredential{}, err
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	passwordHash, err := i.passwords.Hash(password)
	if err != nil {
		return IssuedCredential{}, err
	}
	now := i.now().UTC()
	parsed, _ := url.Parse(i.config.PublicURL)
	namespace := projectNamespace(projectID)
	grant := Grant{
		ID: id, ProjectID: projectID, ActorID: "owndock-evidence-worker",
		Username: "owndock_service_" + id, PasswordHash: passwordHash,
		Repository: namespace, ProjectScope: true, Actions: []string{"pull"},
		CreatedAt: now, ExpiresAt: now.Add(i.config.CredentialTTL),
	}
	if err := i.repository.Create(ctx, grant); err != nil {
		return IssuedCredential{}, err
	}
	return IssuedCredential{
		Server: parsed.Host, Namespace: namespace, Repository: namespace,
		Username: grant.Username, Password: password, Actions: []string{"pull"}, ExpiresAt: grant.ExpiresAt,
	}, nil
}

func projectFromRepository(repository string) (string, bool) {
	parts := strings.Split(repository, "/")
	if len(parts) < 3 || parts[0] != "projects" || parts[1] == "" || len(parts[1]) > 160 ||
		strings.ToLower(parts[1]) != parts[1] || !validRepository(strings.Join(parts[2:], "/")) {
		return "", false
	}
	return parts[1], true
}

func validEventIdentifier(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

var manifestDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var registryTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

func validManifestDigest(value string) bool { return manifestDigest.MatchString(value) }

func validManifestMediaType(value string) bool {
	switch value {
	case "application/vnd.oci.image.manifest.v1+json",
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.docker.distribution.manifest.list.v2+json":
		return true
	default:
		return false
	}
}

func validTag(value string) bool { return value == "" || registryTag.MatchString(value) }

func sameImageCandidate(left, right ImageCandidate) bool {
	return left.EventID == right.EventID && left.OrganizationID == right.OrganizationID && left.ProjectID == right.ProjectID &&
		left.Repository == right.Repository && left.Digest == right.Digest &&
		left.MediaType == right.MediaType && left.Tag == right.Tag && left.Size == right.Size &&
		left.PushedBy == right.PushedBy && left.PushedAt.Equal(right.PushedAt)
}

func projectNamespace(projectID string) string {
	return "projects/" + strings.ToLower(projectID)
}

func validRepository(value string) bool {
	if value == "" || len(value) > 180 || strings.ToLower(value) != value {
		return false
	}
	parts := strings.Split(value, "/")
	if len(parts) > 8 {
		return false
	}
	for _, part := range parts {
		if !repositoryComponent.MatchString(part) {
			return false
		}
	}
	return true
}

func normalizeActions(values []string) []string {
	result := make([]string, 0, 2)
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value != raw || value != "pull" && value != "push" {
			return nil
		}
		if (value == "pull" || value == "push") && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}
