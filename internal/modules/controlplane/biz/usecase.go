package biz

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/listpage"
	"github.com/owndock/owndock/internal/shared/registryauth"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

type ArtifactReleaseInput struct {
	ArtifactID           string
	OrganizationID       string
	ProjectID            string
	ApplicationID        string
	RegistryCredentialID string
	ImageDigest          string
	RuntimeSpec          runtimespec.Spec
	ActorID              string
	RequestID            string
}

type IDGenerator func() (string, error)
type Clock func() time.Time

type ManagedHostLookup interface {
	ConnectionMode(context.Context, string, string) (runtimeaccess.Mode, bool, error)
}

type UseCase struct {
	projects             ProjectRepository
	search               SearchRepository
	members              ProjectMemberRepository
	applications         ApplicationRepository
	releases             ReleaseRepository
	artifactReleases     ArtifactReleaseRepository
	targets              RuntimeTargetRepository
	targetProbes         RuntimeTargetProbeRepository
	targetProber         RuntimeTargetProber
	targetLifecycle      RuntimeTargetLifecycleRepository
	targetRetirer        RuntimeTargetRetirer
	targetDependencies   []RuntimeTargetDependency
	resourceLifecycle    ProductResourceLifecycleRepository
	resourceRetirer      ProductResourceRetirer
	resourceDependencies []ProductResourceDependency
	managedHosts         ManagedHostLookup
	registries           RegistryCredentialRepository
	environments         EnvironmentRepository
	templates            TemplateCatalog
	transaction          transaction.Manager
	audit                sharedaudit.Recorder
	auditReader          sharedaudit.Reader
	newID                IDGenerator
	now                  Clock
}

func (u *UseCase) WithProductResourceDependencies(
	dependencies ...ProductResourceDependency,
) *UseCase {
	u.resourceDependencies = append(u.resourceDependencies[:0], dependencies...)
	return u
}

func (u *UseCase) WithProductResourceRetirement(
	repository ProductResourceLifecycleRepository,
	retirer ProductResourceRetirer,
) *UseCase {
	u.resourceLifecycle = repository
	u.resourceRetirer = retirer
	return u
}

func (u *UseCase) WithRuntimeTargetDependencies(
	dependencies ...RuntimeTargetDependency,
) *UseCase {
	u.targetDependencies = append(
		u.targetDependencies[:0], dependencies...,
	)
	return u
}

func (u *UseCase) WithRuntimeTargetRetirement(
	repository RuntimeTargetLifecycleRepository,
	retirer RuntimeTargetRetirer,
) *UseCase {
	u.targetLifecycle = repository
	u.targetRetirer = retirer
	return u
}

func (u *UseCase) WithProjectMembers(repository ProjectMemberRepository) *UseCase {
	u.members = repository
	return u
}

func (u *UseCase) WithSearch(repository SearchRepository) *UseCase {
	u.search = repository
	return u
}

func (u *UseCase) WithTemplates(catalog TemplateCatalog) *UseCase {
	u.templates = catalog
	return u
}

func (u *UseCase) WithArtifactReleases(repository ArtifactReleaseRepository) *UseCase {
	u.artifactReleases = repository
	return u
}

func (u *UseCase) WithManagedHosts(lookup ManagedHostLookup) *UseCase {
	u.managedHosts = lookup
	return u
}

func (u *UseCase) WithRuntimeTargetProbe(
	repository RuntimeTargetProbeRepository,
	prober RuntimeTargetProber,
) *UseCase {
	u.targetProbes = repository
	u.targetProber = prober
	return u
}

func NewUseCaseWithEnvironment(
	projects ProjectRepository,
	applications ApplicationRepository,
	releases ReleaseRepository,
	targets RuntimeTargetRepository,
	environments EnvironmentRepository,
	transaction transaction.Manager,
	auditRecorder sharedaudit.Recorder,
	auditReader sharedaudit.Reader,
	newID IDGenerator,
	now Clock,
) *UseCase {
	useCase := NewUseCase(projects, applications, releases, targets, transaction, auditRecorder, auditReader, newID, now)
	useCase.environments = environments
	return useCase
}

func NewUseCaseWithResources(
	projects ProjectRepository,
	applications ApplicationRepository,
	releases ReleaseRepository,
	targets RuntimeTargetRepository,
	registries RegistryCredentialRepository,
	environments EnvironmentRepository,
	transaction transaction.Manager,
	auditRecorder sharedaudit.Recorder,
	auditReader sharedaudit.Reader,
	newID IDGenerator,
	now Clock,
) *UseCase {
	useCase := NewUseCaseWithEnvironment(
		projects, applications, releases, targets, environments,
		transaction, auditRecorder, auditReader, newID, now,
	)
	useCase.registries = registries
	return useCase
}

func NewUseCase(
	projects ProjectRepository,
	applications ApplicationRepository,
	releases ReleaseRepository,
	targets RuntimeTargetRepository,
	transaction transaction.Manager,
	auditRecorder sharedaudit.Recorder,
	auditReader sharedaudit.Reader,
	newID IDGenerator,
	now Clock,
) *UseCase {
	return &UseCase{
		projects: projects, applications: applications, releases: releases, targets: targets,
		transaction: transaction, audit: auditRecorder, auditReader: auditReader,
		newID: newID, now: now,
	}
}

func (u *UseCase) ListProjects(ctx context.Context, principal security.Principal) ([]Project, error) {
	if err := principal.Require(security.PermissionProjectRead); err != nil {
		return nil, err
	}
	if principal.Role == security.RoleOwner {
		return u.projects.ListProjects(ctx, principal.OrganizationID)
	}
	if u.members == nil {
		return nil, ErrNotFound
	}
	projectIDs, err := u.members.ListProjectIDsForUser(ctx, principal.OrganizationID, principal.UserID)
	if err != nil {
		return nil, err
	}
	if len(projectIDs) == 0 {
		return []Project{}, nil
	}
	if page, ok := listpage.From(ctx, "projects"); ok {
		page.AllowedProjects = projectIDs
		ctx = listpage.With(ctx, page)
	}
	items, err := u.projects.ListProjects(ctx, principal.OrganizationID)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(projectIDs))
	for _, projectID := range projectIDs {
		allowed[projectID] = struct{}{}
	}
	result := make([]Project, 0, len(projectIDs))
	for _, item := range items {
		if _, ok := allowed[item.ID]; ok {
			result = append(result, item)
		}
	}
	return result, nil
}

func (u *UseCase) SearchResources(
	ctx context.Context,
	principal security.Principal,
	query string,
	types []SearchResourceType,
	limit int,
) ([]SearchResource, bool, error) {
	if err := principal.Require(security.PermissionProjectRead); err != nil {
		return nil, false, err
	}
	query = strings.ToLower(strings.TrimSpace(query))
	if length := len([]rune(query)); length < 2 || length > 80 || limit < 1 || limit > 50 || u.search == nil {
		return nil, false, ErrInvalidSearch
	}
	requested := make(map[SearchResourceType]struct{}, len(types))
	if len(types) == 0 {
		types = []SearchResourceType{
			SearchResourceProject, SearchResourceApplication,
			SearchResourceEnvironment, SearchResourceRuntimeTarget,
		}
	}
	for _, resourceType := range types {
		if !resourceType.Valid() {
			return nil, false, ErrInvalidSearch
		}
		requested[resourceType] = struct{}{}
	}
	projects, err := u.ListProjects(ctx, principal)
	if err != nil {
		return nil, false, err
	}
	projectNames := make(map[string]string, len(projects))
	projectIDs := make([]string, 0, len(projects))
	items := make([]SearchResource, 0, limit+1)
	for _, project := range projects {
		projectNames[project.ID] = project.Name
		projectIDs = append(projectIDs, project.ID)
		if _, ok := requested[SearchResourceProject]; ok && strings.Contains(strings.ToLower(project.Name), query) {
			items = append(items, SearchResource{Type: SearchResourceProject, ID: project.ID, Name: project.Name,
				ProjectID: project.ID, ProjectName: project.Name})
		}
	}
	resourceTypes := make([]SearchResourceType, 0, len(requested))
	for resourceType := range requested {
		if resourceType != SearchResourceProject {
			resourceTypes = append(resourceTypes, resourceType)
		}
	}
	if len(projectIDs) > 0 && len(resourceTypes) > 0 {
		resources, searchErr := u.search.SearchProjectResources(
			ctx, projectIDs, query, resourceTypes, int64(limit+1),
		)
		if searchErr != nil {
			return nil, false, searchErr
		}
		for _, item := range resources {
			projectName, ok := projectNames[item.ProjectID]
			if !ok {
				continue
			}
			item.ProjectName = projectName
			items = append(items, item)
		}
	}
	typeOrder := map[SearchResourceType]int{
		SearchResourceProject: 0, SearchResourceApplication: 1,
		SearchResourceEnvironment: 2, SearchResourceRuntimeTarget: 3,
	}
	sort.SliceStable(items, func(left, right int) bool {
		leftPrefix := strings.HasPrefix(strings.ToLower(items[left].Name), query)
		rightPrefix := strings.HasPrefix(strings.ToLower(items[right].Name), query)
		if leftPrefix != rightPrefix {
			return leftPrefix
		}
		if typeOrder[items[left].Type] != typeOrder[items[right].Type] {
			return typeOrder[items[left].Type] < typeOrder[items[right].Type]
		}
		leftName, rightName := strings.ToLower(items[left].Name), strings.ToLower(items[right].Name)
		if leftName != rightName {
			return leftName < rightName
		}
		return items[left].ID < items[right].ID
	})
	truncated := len(items) > limit
	if truncated {
		items = items[:limit]
	}
	return items, truncated, nil
}

func (u *UseCase) ListProjectMembers(
	ctx context.Context, principal security.Principal, projectID string,
) ([]ProjectMember, error) {
	if err := principal.Require(security.PermissionProjectMemberRead); err != nil {
		return nil, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return nil, err
	}
	if u.members == nil {
		return nil, ErrNotFound
	}
	return u.members.ListProjectMembers(ctx, projectID)
}

func (u *UseCase) CreateProjectMember(
	ctx context.Context, principal security.Principal, projectID, email string,
	role security.Role, requestID string,
) (ProjectMember, error) {
	if err := principal.Require(security.PermissionProjectMemberManage); err != nil {
		return ProjectMember{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return ProjectMember{}, err
	}
	if u.members == nil {
		return ProjectMember{}, ErrNotFound
	}
	if !validProjectMemberRole(role) {
		return ProjectMember{}, ErrInvalidProjectMember
	}
	email, err := normalizeProjectMemberEmail(email)
	if err != nil {
		return ProjectMember{}, err
	}
	user, err := u.members.FindOrganizationUserByEmail(ctx, principal.OrganizationID, email)
	if err != nil {
		return ProjectMember{}, err
	}
	if user.ID == principal.UserID {
		return ProjectMember{}, ErrCannotModifySelf
	}
	auditID, err := u.newID()
	if err != nil {
		return ProjectMember{}, err
	}
	now := u.now().UTC()
	item, err := NewProjectMember(projectID, user, role, principal.UserID, now)
	if err != nil {
		return ProjectMember{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, createErr := u.members.CreateProjectMember(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.record(transactionContext, principal, auditID, "project_member.create", "project_member", item.UserID, projectID, requestID, now)
	})
	return item, err
}

func (u *UseCase) UpdateProjectMember(
	ctx context.Context, principal security.Principal, projectID, userID string,
	role security.Role, expectedVersion uint64, requestID string,
) (ProjectMember, error) {
	if err := principal.Require(security.PermissionProjectMemberManage); err != nil {
		return ProjectMember{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return ProjectMember{}, err
	}
	if u.members == nil {
		return ProjectMember{}, ErrNotFound
	}
	if expectedVersion == 0 {
		return ProjectMember{}, ErrInvalidProjectMember
	}
	if strings.TrimSpace(userID) == principal.UserID {
		return ProjectMember{}, ErrCannotModifySelf
	}
	current, err := u.members.GetProjectMember(ctx, projectID, userID)
	if err != nil {
		return ProjectMember{}, err
	}
	item, err := current.ChangeRole(role, principal.UserID, u.now().UTC())
	if err != nil {
		return ProjectMember{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return ProjectMember{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		updated, updateErr := u.members.UpdateProjectMember(transactionContext, item, expectedVersion)
		if updateErr != nil {
			return updateErr
		}
		item = updated
		return u.record(transactionContext, principal, auditID, "project_member.update", "project_member", item.UserID, projectID, requestID, item.UpdatedAt)
	})
	return item, err
}

func (u *UseCase) DeleteProjectMember(
	ctx context.Context, principal security.Principal, projectID, userID string,
	expectedVersion uint64, requestID string,
) error {
	if err := principal.Require(security.PermissionProjectMemberManage); err != nil {
		return err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return err
	}
	if u.members == nil {
		return ErrNotFound
	}
	userID = strings.TrimSpace(userID)
	if expectedVersion == 0 {
		return ErrInvalidProjectMember
	}
	if userID == principal.UserID {
		return ErrCannotModifySelf
	}
	auditID, err := u.newID()
	if err != nil {
		return err
	}
	now := u.now().UTC()
	return u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if deleteErr := u.members.DeleteProjectMember(transactionContext, projectID, userID, expectedVersion); deleteErr != nil {
			return deleteErr
		}
		return u.record(transactionContext, principal, auditID, "project_member.delete", "project_member", userID, projectID, requestID, now)
	})
}

func (u *UseCase) CreateProject(ctx context.Context, principal security.Principal, name, requestID string) (Project, error) {
	if err := principal.Require(security.PermissionProjectCreate); err != nil {
		return Project{}, err
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return Project{}, err
	}
	item, err := NewProject(id, principal.OrganizationID, name, principal.UserID, now)
	if err != nil {
		return Project{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, err := u.projects.CreateProject(transactionContext, item)
		if err != nil {
			return err
		}
		item = created
		return u.record(transactionContext, principal, auditID, "project.create", "project", item.ID, item.ID, requestID, now)
	})
	return item, err
}

func (u *UseCase) ListApplications(ctx context.Context, principal security.Principal, projectID string) ([]Application, error) {
	if err := principal.Require(security.PermissionApplicationRead); err != nil {
		return nil, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return nil, err
	}
	return u.applications.ListApplications(ctx, projectID)
}

func (u *UseCase) CreateApplication(
	ctx context.Context,
	principal security.Principal,
	projectID, name, requestID string,
) (Application, error) {
	return u.CreateApplicationFromTemplate(
		ctx, principal, projectID, name, "", requestID,
	)
}

func (u *UseCase) ListTemplates(
	ctx context.Context,
	principal security.Principal,
) ([]Template, error) {
	if err := principal.Require(security.PermissionApplicationRead); err != nil {
		return nil, err
	}
	if u.templates == nil {
		return nil, ErrInvalidTemplate
	}
	return u.templates.ListTemplates(ctx, principal.OrganizationID)
}

func (u *UseCase) GetTemplate(
	ctx context.Context,
	principal security.Principal,
	templateID string,
) (Template, error) {
	if err := principal.Require(security.PermissionApplicationRead); err != nil {
		return Template{}, err
	}
	if u.templates == nil {
		return Template{}, ErrInvalidTemplate
	}
	return u.templates.GetTemplate(ctx, principal.OrganizationID, strings.TrimSpace(templateID))
}

func (u *UseCase) CreateTemplate(
	ctx context.Context, principal security.Principal, item Template, requestID string,
) (Template, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return Template{}, err
	}
	if u.templates == nil {
		return Template{}, ErrInvalidTemplate
	}
	item.Version = 1
	item.BuiltIn = false
	item, err := NormalizeTemplate(item)
	if err != nil {
		return Template{}, err
	}
	if _, err := u.templates.GetTemplate(ctx, principal.OrganizationID, item.ID); err == nil {
		return Template{}, ErrTemplateConflict
	} else if !errors.Is(err, ErrNotFound) {
		return Template{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Template{}, err
	}
	now := u.now().UTC()
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, createErr := u.templates.CreateTemplate(
			transactionContext, principal.OrganizationID, item, principal.UserID, now,
		)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.record(transactionContext, principal, auditID, "template.create", "template", item.ID, "", requestID, now)
	})
	return item, err
}

func (u *UseCase) UpdateTemplate(
	ctx context.Context, principal security.Principal, templateID string,
	item Template, expectedVersion uint64, requestID string,
) (Template, error) {
	if err := principal.Require(security.PermissionOrganizationManage); err != nil {
		return Template{}, err
	}
	if u.templates == nil || expectedVersion == 0 {
		return Template{}, ErrInvalidTemplate
	}
	templateID = strings.TrimSpace(templateID)
	current, err := u.templates.GetTemplate(ctx, principal.OrganizationID, templateID)
	if err != nil {
		return Template{}, err
	}
	if current.BuiltIn || current.Version != expectedVersion {
		return Template{}, ErrTemplateConflict
	}
	item.ID = templateID
	item.Version = expectedVersion + 1
	item.BuiltIn = false
	item, err = NormalizeTemplate(item)
	if err != nil {
		return Template{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return Template{}, err
	}
	now := u.now().UTC()
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		updated, updateErr := u.templates.UpdateTemplate(
			transactionContext, principal.OrganizationID, item, expectedVersion,
			principal.UserID, now,
		)
		if updateErr != nil {
			return updateErr
		}
		item = updated
		return u.record(transactionContext, principal, auditID, "template.update", "template", item.ID, "", requestID, now)
	})
	return item, err
}

func (u *UseCase) CreateApplicationFromTemplate(
	ctx context.Context,
	principal security.Principal,
	projectID, name, templateID, requestID string,
) (Application, error) {
	if err := principal.Require(security.PermissionApplicationWrite); err != nil {
		return Application{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return Application{}, err
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return Application{}, err
	}
	var selected *Template
	templateID = strings.TrimSpace(templateID)
	if templateID != "" {
		if u.templates == nil {
			return Application{}, ErrInvalidTemplate
		}
		template, templateErr := u.templates.GetTemplate(ctx, principal.OrganizationID, templateID)
		if templateErr != nil {
			return Application{}, templateErr
		}
		selected = &template
	}
	item, err := NewApplicationFromTemplate(
		id, projectID, name, principal.UserID, now, selected,
	)
	if err != nil {
		return Application{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, err := u.applications.CreateApplication(transactionContext, item)
		if err != nil {
			return err
		}
		item = created
		action := "application.create"
		if item.TemplateSnapshot != nil {
			action = "application.create_from_template"
		}
		return u.record(transactionContext, principal, auditID, action, "application", item.ID, projectID, requestID, now)
	})
	return item, err
}

func (u *UseCase) ListReleases(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID string,
) ([]Release, error) {
	if err := principal.Require(security.PermissionReleaseRead); err != nil {
		return nil, err
	}
	if err := u.requireProjectAndApplicationAnyStatus(ctx, principal, projectID, applicationID); err != nil {
		return nil, err
	}
	return u.releases.ListReleases(ctx, projectID, applicationID)
}

func (u *UseCase) requireProjectAndApplicationAnyStatus(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID string,
) error {
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return err
	}
	exists, err := u.applications.ApplicationExistsAnyStatus(ctx, projectID, applicationID)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (u *UseCase) CreateRelease(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID, image, requestID string,
) (Release, error) {
	return u.CreateReleaseWithRegistry(
		ctx, principal, projectID, applicationID, image, "", requestID,
	)
}

func (u *UseCase) CreateReleaseWithRegistry(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID, image, registryCredentialID, requestID string,
) (Release, error) {
	return u.CreateReleaseWithRuntimeSpec(
		ctx, principal, projectID, applicationID, image, registryCredentialID,
		runtimespec.Spec{}, requestID,
	)
}

func (u *UseCase) CreateReleaseWithRuntimeSpec(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID, image, registryCredentialID string,
	runtimeSpec runtimespec.Spec,
	requestID string,
) (Release, error) {
	if err := principal.Require(security.PermissionReleaseCreate); err != nil {
		return Release{}, err
	}
	if err := u.requireProjectAndApplication(ctx, principal, projectID, applicationID); err != nil {
		return Release{}, err
	}
	if registryCredentialID != "" {
		if u.registries == nil {
			return Release{}, ErrNotFound
		}
		credential, err := u.registries.GetRegistryCredential(ctx, projectID, registryCredentialID)
		if err != nil {
			return Release{}, err
		}
		imageRegistry, err := ImageRegistry(image)
		if err != nil {
			return Release{}, err
		}
		if imageRegistry != credential.Server {
			return Release{}, ErrInvalidRegistry
		}
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return Release{}, err
	}
	item, err := NewReleaseWithRuntimeSpec(
		id, projectID, applicationID, image, registryCredentialID,
		runtimeSpec, principal.UserID, now,
	)
	if err != nil {
		return Release{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		active, fenceErr := u.releases.FenceProductResourceAdmission(
			transactionContext, projectID, applicationID, "",
		)
		if fenceErr != nil {
			return fenceErr
		}
		if !active {
			return ErrNotFound
		}
		created, err := u.releases.CreateRelease(transactionContext, item)
		if err != nil {
			return err
		}
		item = created
		return u.record(transactionContext, principal, auditID, "release.create", "release", item.ID, projectID, requestID, now)
	})
	return item, err
}

// CreateReleaseFromArtifact is the narrow system boundary used by the Build
// module. It is idempotent by SourceArtifactID and deliberately does not
// expose a way to mutate an existing Release.
func (u *UseCase) CreateReleaseFromArtifact(ctx context.Context, input ArtifactReleaseInput) (Release, error) {
	input.ArtifactID = strings.TrimSpace(input.ArtifactID)
	input.OrganizationID = strings.TrimSpace(input.OrganizationID)
	input.ProjectID = strings.TrimSpace(input.ProjectID)
	input.ApplicationID = strings.TrimSpace(input.ApplicationID)
	input.RegistryCredentialID = strings.TrimSpace(input.RegistryCredentialID)
	input.ActorID = strings.TrimSpace(input.ActorID)
	if input.ArtifactID == "" || input.OrganizationID == "" || input.ProjectID == "" ||
		input.ApplicationID == "" || input.RegistryCredentialID == "" || input.ActorID == "" {
		return Release{}, ErrNotFound
	}
	if u.artifactReleases == nil {
		return Release{}, ErrNotFound
	}
	if existing, err := u.artifactReleases.GetReleaseByArtifact(ctx, input.ProjectID, input.ArtifactID); err == nil {
		if releaseMatchesArtifact(existing, input) {
			return existing, nil
		}
		return Release{}, ErrDuplicateRelease
	} else if !errors.Is(err, ErrNotFound) {
		return Release{}, err
	}
	projectExists, err := u.projects.ProjectExists(ctx, input.OrganizationID, input.ProjectID)
	if err != nil {
		return Release{}, err
	}
	applicationExists, err := u.applications.ApplicationExists(ctx, input.ProjectID, input.ApplicationID)
	if err != nil {
		return Release{}, err
	}
	if !projectExists || !applicationExists || u.registries == nil {
		return Release{}, ErrNotFound
	}
	credential, err := u.registries.GetRegistryCredential(ctx, input.ProjectID, input.RegistryCredentialID)
	if err != nil {
		return Release{}, err
	}
	imageRegistry, err := ImageRegistry(input.ImageDigest)
	if err != nil || imageRegistry != credential.Server {
		return Release{}, ErrInvalidRegistry
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return Release{}, err
	}
	item, err := NewReleaseFromArtifact(
		id, input.ProjectID, input.ApplicationID, input.ImageDigest,
		input.RegistryCredentialID, input.ArtifactID, input.RuntimeSpec,
		input.ActorID, now,
	)
	if err != nil {
		return Release{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		active, fenceErr := u.releases.FenceProductResourceAdmission(
			transactionContext, input.ProjectID, input.ApplicationID, "",
		)
		if fenceErr != nil {
			return fenceErr
		}
		if !active {
			return ErrNotFound
		}
		created, createErr := u.releases.CreateRelease(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.audit.Record(transactionContext, sharedaudit.Event{
			ID: auditID, OrganizationID: input.OrganizationID, ProjectID: input.ProjectID,
			ActorID: input.ActorID, Action: "release.create_from_artifact",
			ResourceType: "release", ResourceID: item.ID,
			RequestID: input.RequestID, CreatedAt: now,
		})
	})
	if errors.Is(err, ErrDuplicateRelease) {
		existing, getErr := u.artifactReleases.GetReleaseByArtifact(ctx, input.ProjectID, input.ArtifactID)
		if getErr == nil && releaseMatchesArtifact(existing, input) {
			return existing, nil
		}
	}
	return item, err
}

func releaseMatchesArtifact(item Release, input ArtifactReleaseInput) bool {
	normalizedSpec, err := canonicalRuntimeSpec(input.RuntimeSpec)
	if err != nil {
		return false
	}
	storedSpec, err := canonicalRuntimeSpec(item.RuntimeSpec)
	return err == nil && item.ProjectID == input.ProjectID &&
		item.ApplicationID == input.ApplicationID && item.SourceArtifactID == input.ArtifactID &&
		item.ImageDigest == strings.TrimSpace(input.ImageDigest) &&
		item.RegistryCredentialID == input.RegistryCredentialID &&
		reflect.DeepEqual(storedSpec, normalizedSpec)
}

func canonicalRuntimeSpec(value runtimespec.Spec) (runtimespec.Spec, error) {
	normalized, err := runtimespec.Normalize(value)
	if err != nil {
		return runtimespec.Spec{}, err
	}
	if len(normalized.Ports) == 0 {
		normalized.Ports = nil
	}
	if len(normalized.EnvironmentKeys) == 0 {
		normalized.EnvironmentKeys = nil
	}
	if normalized.HealthCheck != nil && len(normalized.HealthCheck.Command) == 0 {
		normalized.HealthCheck.Command = nil
	}
	return normalized, nil
}

func (u *UseCase) ListRegistryCredentials(
	ctx context.Context,
	principal security.Principal,
	projectID string,
) ([]RegistryCredential, error) {
	if u.registries == nil {
		return nil, ErrNotFound
	}
	if err := principal.Require(security.PermissionRegistryRead); err != nil {
		return nil, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return nil, err
	}
	return u.registries.ListRegistryCredentials(ctx, projectID)
}

func (u *UseCase) CreateRegistryCredential(
	ctx context.Context,
	principal security.Principal,
	projectID, name, server string, authenticationMode registryauth.Mode,
	username, passwordRef, requestID string,
) (RegistryCredential, error) {
	if u.registries == nil {
		return RegistryCredential{}, ErrNotFound
	}
	if err := principal.Require(security.PermissionRegistryWrite); err != nil {
		return RegistryCredential{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return RegistryCredential{}, err
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return RegistryCredential{}, err
	}
	item, err := NewRegistryCredential(
		id, projectID, name, server, authenticationMode,
		username, passwordRef, principal.UserID, now,
	)
	if err != nil {
		return RegistryCredential{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, createErr := u.registries.CreateRegistryCredential(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.record(
			transactionContext, principal, auditID, "registry_credential.create",
			"registry_credential", item.ID, projectID, requestID, now,
		)
	})
	return item, err
}

func (u *UseCase) ListRuntimeTargets(
	ctx context.Context,
	principal security.Principal,
	projectID string,
) ([]RuntimeTarget, error) {
	if err := principal.Require(security.PermissionRuntimeTargetRead); err != nil {
		return nil, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return nil, err
	}
	return u.targets.ListRuntimeTargets(ctx, projectID)
}

func (u *UseCase) CreateRuntimeTarget(
	ctx context.Context,
	principal security.Principal,
	projectID, name, managedHostID string,
	connectionMode runtimeaccess.Mode,
	endpoint, tlsServerName, credentialRef, requestID string,
) (RuntimeTarget, error) {
	if err := principal.Require(security.PermissionRuntimeTargetWrite); err != nil {
		return RuntimeTarget{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return RuntimeTarget{}, err
	}
	if u.managedHosts == nil {
		return RuntimeTarget{}, ErrManagedHostNotFound
	}
	hostMode, found, err := u.managedHosts.ConnectionMode(
		ctx, principal.OrganizationID, managedHostID,
	)
	if err != nil {
		return RuntimeTarget{}, err
	}
	if !found {
		return RuntimeTarget{}, ErrManagedHostNotFound
	}
	if hostMode != connectionMode {
		return RuntimeTarget{}, ErrRuntimeTargetHostMismatch
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return RuntimeTarget{}, err
	}
	item, err := NewRuntimeTarget(
		id, projectID, name, managedHostID, connectionMode,
		endpoint, tlsServerName, credentialRef, principal.UserID, now,
	)
	if err != nil {
		return RuntimeTarget{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		created, err := u.targets.CreateRuntimeTarget(transactionContext, item)
		if err != nil {
			return err
		}
		item = created
		return u.record(transactionContext, principal, auditID, "runtime_target.create", "runtime_target", item.ID, projectID, requestID, now)
	})
	return item, err
}

func (u *UseCase) ProbeRuntimeTarget(
	ctx context.Context,
	principal security.Principal,
	projectID, targetID, requestID string,
) (RuntimeTarget, error) {
	if u.targetProbes == nil || u.targetProber == nil {
		return RuntimeTarget{}, ErrNotFound
	}
	if err := principal.Require(security.PermissionRuntimeTargetWrite); err != nil {
		return RuntimeTarget{}, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return RuntimeTarget{}, err
	}
	target, err := u.targetProbes.GetRuntimeTarget(ctx, projectID, targetID)
	if err != nil {
		return RuntimeTarget{}, err
	}
	status, err := u.targetProber.ProbeRuntimeTarget(ctx, target)
	if err != nil {
		return RuntimeTarget{}, err
	}
	if err := ctx.Err(); err != nil {
		return RuntimeTarget{}, err
	}
	switch status {
	case RuntimeTargetStatusReady, RuntimeTargetStatusUnreachable, RuntimeTargetStatusCredentialError:
	default:
		status = RuntimeTargetStatusUnreachable
	}
	auditID, err := u.newID()
	if err != nil {
		return RuntimeTarget{}, err
	}
	now := u.now().UTC()
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		updated, updateErr := u.targetProbes.UpdateRuntimeTargetProbe(
			transactionContext, projectID, targetID, status, now,
		)
		if updateErr != nil {
			return updateErr
		}
		target = updated
		return u.record(
			transactionContext, principal, auditID,
			"runtime_target.probe."+string(status), "runtime_target",
			target.ID, projectID, requestID, now,
		)
	})
	return target, err
}

// DeleteRuntimeTarget starts a durable lifecycle operation. The first call
// atomically moves the target out of ready, which closes deployment admission.
// It returns completed=false while background workers drain cancellations.
func (u *UseCase) DeleteRuntimeTarget(
	ctx context.Context,
	principal security.Principal,
	projectID, targetID, requestID string,
) (completed bool, err error) {
	if u.targetLifecycle == nil || u.targetRetirer == nil {
		return false, ErrRuntimeTargetRetirementUnavailable
	}
	if err := principal.Require(security.PermissionRuntimeTargetWrite); err != nil {
		return false, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return false, err
	}
	auditID, err := u.newID()
	if err != nil {
		return false, err
	}
	now := u.now().UTC()
	var target RuntimeTarget
	found := true
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		var changed bool
		var beginErr error
		target, changed, beginErr = u.targetLifecycle.BeginRuntimeTargetRetirement(
			transactionContext, projectID, targetID, RuntimeTargetRetirement{
				OrganizationID: principal.OrganizationID,
				ActorID:        principal.UserID,
				RequestID:      requestID,
				StartedAt:      now,
			},
		)
		if errors.Is(beginErr, ErrNotFound) {
			found = false
			return nil
		}
		if beginErr != nil || !changed {
			return beginErr
		}
		return u.record(
			transactionContext, principal, auditID,
			"runtime_target.retirement_started", "runtime_target",
			targetID, projectID, requestID, now,
		)
	})
	if err != nil || !found {
		return !found, err
	}
	return u.continueRuntimeTargetRetirement(ctx, target)
}

// ContinueRuntimeTargetRetirements resumes durable retirement workflows after
// an API request has returned and after process restarts. Pending work is not
// an error; it will be scanned again on the next bounded worker poll.
func (u *UseCase) ContinueRuntimeTargetRetirements(
	ctx context.Context,
	limit int64,
) (int, error) {
	if u.targetLifecycle == nil || u.targetRetirer == nil {
		return 0, ErrRuntimeTargetRetirementUnavailable
	}
	if limit < 1 || limit > 100 {
		return 0, errors.New("runtime target retirement limit must be between 1 and 100")
	}
	targets, err := u.targetLifecycle.ListRetiringRuntimeTargets(ctx, limit)
	if err != nil {
		return 0, err
	}
	processed := 0
	var result error
	for _, target := range targets {
		completed, continueErr := u.continueRuntimeTargetRetirement(ctx, target)
		if continueErr != nil {
			result = errors.Join(result, continueErr)
			continue
		}
		if completed {
			processed++
		}
	}
	return processed, result
}

func (u *UseCase) continueRuntimeTargetRetirement(
	ctx context.Context,
	target RuntimeTarget,
) (bool, error) {
	retirement := target.Retirement
	if retirement == nil || strings.TrimSpace(retirement.OrganizationID) == "" ||
		strings.TrimSpace(retirement.ActorID) == "" || retirement.StartedAt.IsZero() {
		return false, ErrRuntimeTargetRetirementUnavailable
	}
	principal := security.Principal{
		UserID: retirement.ActorID, OrganizationID: retirement.OrganizationID,
	}
	dependenciesPending := false
	for _, dependency := range u.targetDependencies {
		if dependency == nil {
			return false, ErrRuntimeTargetRetirementUnavailable
		}
		pending, err := dependency.ConvergeRuntimeTarget(
			ctx, retirement.OrganizationID, target.ProjectID, target.ID,
			retirement.ActorID, retirement.RequestID,
		)
		if err != nil {
			return false, err
		}
		dependenciesPending = dependenciesPending || pending
	}
	if dependenciesPending {
		return false, nil
	}
	if err := u.targetRetirer.RetireRuntimeTarget(
		ctx, target, principal, retirement.RequestID,
	); err != nil {
		if errors.Is(err, ErrRuntimeTargetRetirementPending) {
			return false, nil
		}
		return false, err
	}
	deleteAuditID, err := u.newID()
	if err != nil {
		return false, err
	}
	deletedAt := u.now().UTC()
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		if deleteErr := u.targetLifecycle.DeleteRetiringRuntimeTarget(
			transactionContext, target.ProjectID, target.ID,
		); deleteErr != nil {
			return deleteErr
		}
		return u.record(
			transactionContext, principal, deleteAuditID,
			"runtime_target.delete", "runtime_target", target.ID,
			target.ProjectID, retirement.RequestID, deletedAt,
		)
	})
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	return err == nil, err
}

func (u *UseCase) ListEnvironments(ctx context.Context, principal security.Principal, projectID string) ([]Environment, error) {
	if u.environments == nil {
		return nil, ErrNotFound
	}
	if err := principal.Require(security.PermissionEnvironmentRead); err != nil {
		return nil, err
	}
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return nil, err
	}
	return u.environments.ListEnvironments(ctx, projectID)
}

func (u *UseCase) CreateEnvironment(ctx context.Context, principal security.Principal, projectID, applicationID, name, stage, requestID string) (Environment, error) {
	return u.CreateEnvironmentWithVariables(
		ctx, principal, projectID, applicationID, name, stage, nil, requestID,
	)
}

func (u *UseCase) CreateEnvironmentWithVariables(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID, name, stage string,
	variables map[string]string,
	requestID string,
) (Environment, error) {
	if u.environments == nil {
		return Environment{}, ErrNotFound
	}
	if err := principal.Require(security.PermissionEnvironmentWrite); err != nil {
		return Environment{}, err
	}
	if applicationID == "" {
		return Environment{}, ErrInvalidName
	}
	if err := u.requireProjectAndApplication(ctx, principal, projectID, applicationID); err != nil {
		return Environment{}, err
	}
	id, auditID, now, err := u.identifiers()
	if err != nil {
		return Environment{}, err
	}
	item, err := NewEnvironmentWithVariables(
		id, projectID, name, stage, variables, principal.UserID, now,
	)
	if err != nil {
		return Environment{}, err
	}
	err = u.transaction.WithinTransaction(ctx, func(transactionContext context.Context) error {
		item.ApplicationID = applicationID
		created, createErr := u.environments.CreateEnvironment(transactionContext, item)
		if createErr != nil {
			return createErr
		}
		item = created
		return u.record(transactionContext, principal, auditID, "environment.create", "environment", item.ID, projectID, requestID, now)
	})
	return item, err
}

func (u *UseCase) ListAuditEvents(
	ctx context.Context,
	principal security.Principal,
	query sharedaudit.Filter,
) ([]sharedaudit.Event, error) {
	if err := principal.Require(security.PermissionAuditRead); err != nil {
		return nil, err
	}
	if query.ProjectID != "" {
		if err := u.requireProject(ctx, principal, query.ProjectID); err != nil {
			return nil, err
		}
	}
	return u.auditReader.List(ctx, principal.OrganizationID, query)
}

func (u *UseCase) ExportAuditEvents(
	ctx context.Context,
	principal security.Principal,
	query sharedaudit.Filter,
	requestID string,
) ([]sharedaudit.Event, error) {
	query.Limit = 1001
	items, err := u.ListAuditEvents(ctx, principal, query)
	if err != nil {
		return nil, err
	}
	if len(items) > 1000 {
		return nil, ErrAuditExportTooLarge
	}
	auditID, err := u.newID()
	if err != nil {
		return nil, err
	}
	if err := u.record(ctx, principal, auditID, "audit.export", "audit_events", principal.OrganizationID, query.ProjectID, requestID, u.now().UTC()); err != nil {
		return nil, err
	}
	return items, nil
}

func (u *UseCase) requireProject(ctx context.Context, principal security.Principal, projectID string) error {
	exists, err := u.projects.ProjectExists(ctx, principal.OrganizationID, projectID)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if principal.Role != security.RoleOwner && u.members != nil {
		if _, err := u.members.ResolveProjectRole(ctx, principal.OrganizationID, projectID, principal.UserID); err != nil {
			return err
		}
	}
	return nil
}

func (u *UseCase) requireProjectAndApplication(
	ctx context.Context,
	principal security.Principal,
	projectID, applicationID string,
) error {
	if err := u.requireProject(ctx, principal, projectID); err != nil {
		return err
	}
	exists, err := u.applications.ApplicationExists(ctx, projectID, applicationID)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (u *UseCase) identifiers() (string, string, time.Time, error) {
	id, err := u.newID()
	if err != nil {
		return "", "", time.Time{}, err
	}
	auditID, err := u.newID()
	if err != nil {
		return "", "", time.Time{}, err
	}
	return id, auditID, u.now().UTC(), nil
}

func (u *UseCase) record(
	ctx context.Context,
	principal security.Principal,
	auditID, action, resourceType, resourceID, projectID, requestID string,
	now time.Time,
) error {
	return u.audit.Record(ctx, sharedaudit.Event{
		ID: auditID, OrganizationID: principal.OrganizationID, ProjectID: projectID,
		ActorID: principal.UserID, Action: action, ResourceType: resourceType,
		ResourceID: resourceID, RequestID: requestID, CreatedAt: now,
	})
}
