package biz

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/registryauth"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/owndock/owndock/internal/shared/transaction"
)

func TestAcceptedProductResourceFlow(t *testing.T) {
	store := &fakeStore{}
	audits := &fakeAudits{}
	ids := 0
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) {
			ids++
			return fmt.Sprintf("id-%d", ids), nil
		},
		func() time.Time { return time.Unix(100, 0) },
	).WithManagedHosts(store)
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner,
	}
	project, err := useCase.CreateProject(context.Background(), owner, "Delivery", "request-1")
	if err != nil {
		t.Fatalf("CreateProject() error = %v", err)
	}
	application, err := useCase.CreateApplication(context.Background(), owner, project.ID, "API", "request-2")
	if err != nil {
		t.Fatalf("CreateApplication() error = %v", err)
	}
	release, err := useCase.CreateRelease(
		context.Background(), owner, project.ID, application.ID,
		"registry.example.com/team/api@sha256:"+strings.Repeat("b", 64),
		"request-3",
	)
	if err != nil {
		t.Fatalf("CreateRelease() error = %v", err)
	}
	target, err := useCase.CreateRuntimeTarget(
		context.Background(), owner, project.ID, "production", "host-1",
		runtimeaccess.ModeDirectDocker,
		"tcp://docker.example.com:2376", "docker.example.com", "secret://docker",
		"request-4",
	)
	if err != nil {
		t.Fatalf("CreateRuntimeTarget() error = %v", err)
	}
	if release.ApplicationID != application.ID || target.ProjectID != project.ID {
		t.Fatalf("release=%+v target=%+v", release, target)
	}
	events, err := useCase.ListAuditEvents(context.Background(), owner, sharedaudit.Filter{ProjectID: project.ID, Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents() error = %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("audit count = %d, want 4", len(events))
	}

	viewer := owner
	viewer.Role = security.RoleViewer
	if _, err := useCase.CreateApplication(context.Background(), viewer, project.ID, "Denied", "request-5"); err != security.ErrForbidden {
		t.Fatalf("viewer CreateApplication() error = %v, want ErrForbidden", err)
	}
}

func TestSearchResourcesIsBoundedSortedAndProjectScoped(t *testing.T) {
	store := &fakeStore{
		projects: []Project{
			{ID: "project-a", OrganizationID: "organization", Name: "API Platform"},
			{ID: "project-b", OrganizationID: "other", Name: "API Secret"},
		},
		applications: []Application{
			{ID: "application-a", ProjectID: "project-a", Name: "API Gateway", Status: ProductResourceStatusActive},
			{ID: "application-b", ProjectID: "project-b", Name: "API Hidden", Status: ProductResourceStatusActive},
		},
		environments: []Environment{{ID: "environment-a", ProjectID: "project-a", Name: "API Staging", Status: ProductResourceStatusActive}},
	}
	useCase := NewUseCaseWithEnvironment(
		store, store, store, store, store, transaction.Passthrough{},
		&fakeAudits{}, &fakeAudits{}, func() (string, error) { return "id", nil }, time.Now,
	).WithSearch(store)
	owner := security.Principal{UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner}
	items, truncated, err := useCase.SearchResources(t.Context(), owner, " api ", nil, 2)
	if err != nil || !truncated || len(items) != 2 {
		t.Fatalf("SearchResources() = %+v, truncated=%t, error=%v", items, truncated, err)
	}
	if items[0].Type != SearchResourceProject || items[0].ID != "project-a" ||
		items[1].Type != SearchResourceApplication || items[1].ProjectName != "API Platform" {
		t.Fatalf("ordered search results = %+v", items)
	}
	for _, item := range items {
		if item.ProjectID == "project-b" {
			t.Fatalf("cross-organization result leaked: %+v", item)
		}
	}
	if _, _, err := useCase.SearchResources(t.Context(), owner, "a", nil, 20); !errors.Is(err, ErrInvalidSearch) {
		t.Fatalf("short query error = %v", err)
	}
}

func TestAuditExportIsBoundedAndAudited(t *testing.T) {
	store := &fakeStore{}
	audits := &fakeAudits{events: []sharedaudit.Event{{
		ID: "event-1", OrganizationID: "organization", ProjectID: "project-1", ActorID: "owner",
		Action: "deployment.create", ResourceType: "deployment", ResourceID: "deployment-1", CreatedAt: time.Unix(99, 0),
	}}}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{}, audits, audits,
		func() (string, error) { return "audit-export-1", nil }, func() time.Time { return time.Unix(100, 0) },
	)
	owner := security.Principal{UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner}
	items, err := useCase.ExportAuditEvents(context.Background(), owner, sharedaudit.Filter{Action: "deployment.create"}, "request-export")
	if err != nil || len(items) != 1 {
		t.Fatalf("ExportAuditEvents() items = %d, error = %v", len(items), err)
	}
	last := audits.events[len(audits.events)-1]
	if last.Action != "audit.export" || last.RequestID != "request-export" || last.ResourceType != "audit_events" {
		t.Fatalf("export audit event = %+v", last)
	}

	audits.events = make([]sharedaudit.Event, 1001)
	for index := range audits.events {
		audits.events[index] = sharedaudit.Event{ID: fmt.Sprintf("event-%04d", index), OrganizationID: "organization"}
	}
	if _, err := useCase.ExportAuditEvents(context.Background(), owner, sharedaudit.Filter{}, "request-large"); !errors.Is(err, ErrAuditExportTooLarge) {
		t.Fatalf("large ExportAuditEvents() error = %v, want ErrAuditExportTooLarge", err)
	}
}

func TestReleaseCreationFailsWhenApplicationAdmissionFenceCloses(t *testing.T) {
	active := false
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{
			ID: "application-1", ProjectID: "project-1", Status: ProductResourceStatusActive,
		}},
		admissionActive: &active,
	}
	audits := &fakeAudits{}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{}, audits, audits,
		func() (string, error) { return "release-1", nil }, time.Now,
	)
	principal := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-1", Role: security.RoleOwner,
	}
	if _, err := useCase.CreateRelease(
		t.Context(), principal, "project-1", "application-1",
		"registry.example.com/team/api@sha256:"+strings.Repeat("a", 64), "request-1",
	); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed Application fence error = %v", err)
	}
	if len(store.releases) != 0 || len(audits.events) != 0 {
		t.Fatalf("release or audit persisted after closed fence: %+v / %+v", store.releases, audits.events)
	}

	fenceFailure := errors.New("fence unavailable")
	store.admissionErr = fenceFailure
	if _, err := useCase.CreateRelease(
		t.Context(), principal, "project-1", "application-1",
		"registry.example.com/team/api@sha256:"+strings.Repeat("b", 64), "request-2",
	); !errors.Is(err, fenceFailure) {
		t.Fatalf("fence failure = %v", err)
	}
}

type runtimeTargetRetirerProbe struct {
	err    error
	calls  int
	onCall func()
}

type productResourceRetirerProbe struct {
	scopes []ProductResourceRetirementScope
	err    error
}

type productResourceDependencyProbe struct {
	calls   int
	pending bool
	err     error
}

func (p *productResourceDependencyProbe) ConvergeProductResource(
	context.Context, string, string, string, string, string, string,
) (bool, error) {
	p.calls++
	return p.pending, p.err
}

func (p *productResourceRetirerProbe) RetireProductResource(
	_ context.Context,
	scope ProductResourceRetirementScope,
	_ security.Principal,
	_ string,
) error {
	p.scopes = append(p.scopes, scope)
	return p.err
}

func TestProductResourceRetirementFencesAdmissionAndResumes(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{
			ID: "application-1", ProjectID: "project-1", Status: ProductResourceStatusActive,
		}},
		environments: []Environment{{
			ID: "environment-1", ProjectID: "project-1", Status: ProductResourceStatusActive,
		}},
	}
	retirer := &productResourceRetirerProbe{err: ErrResourceRetirementPending}
	dependency := &productResourceDependencyProbe{}
	sequence := 0
	useCase := NewUseCaseWithEnvironment(
		store, store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) {
			sequence++
			return fmt.Sprintf("id-%d", sequence), nil
		},
		func() time.Time { return time.Unix(100, 0) },
	).WithProductResourceRetirement(store, retirer).
		WithProductResourceDependencies(dependency)
	owner := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleOwner,
	}
	completed, err := useCase.DeleteApplication(
		t.Context(), owner, "project-1", "application-1", "request-1",
	)
	if err != nil || completed {
		t.Fatalf("DeleteApplication() = %v, %v", completed, err)
	}
	completed, err = useCase.DeleteEnvironment(
		t.Context(), owner, "project-1", "environment-1", "request-2",
	)
	if err != nil || completed {
		t.Fatalf("DeleteEnvironment() = %v, %v", completed, err)
	}
	if exists, _ := store.ApplicationExists(t.Context(), "project-1", "application-1"); exists {
		t.Fatal("retiring Application still admits writes")
	}
	if items, _ := store.ListEnvironments(t.Context(), "project-1"); len(items) != 0 {
		t.Fatalf("retiring Environment remained visible: %+v", items)
	}
	retirer.err = nil
	processed, err := useCase.ContinueProductResourceRetirements(t.Context(), 10)
	if err != nil || processed != 2 {
		t.Fatalf("ContinueProductResourceRetirements() = %d, %v", processed, err)
	}
	if store.applications[0].Status != ProductResourceStatusRetired ||
		store.environments[0].Status != ProductResourceStatusRetired ||
		len(retirer.scopes) != 4 || dependency.calls != 4 {
		t.Fatalf("retirement result = %+v / %+v / %+v", store.applications, store.environments, retirer.scopes)
	}
	if exists, _ := store.ApplicationExistsAnyStatus(t.Context(), "project-1", "application-1"); !exists {
		t.Fatal("retired Application history was removed")
	}
}

func TestProductResourceRetirementHandlesIdempotencyDependenciesAndCorruptMetadata(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{
			ID: "application-1", ProjectID: "project-1", Status: ProductResourceStatusActive,
		}},
		environments: []Environment{{
			ID: "environment-1", ProjectID: "project-1", Status: ProductResourceStatusRetiring,
		}},
	}
	retirer := &productResourceRetirerProbe{}
	dependency := &productResourceDependencyProbe{pending: true}
	useCase := NewUseCaseWithEnvironment(
		store, store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-1", nil },
		func() time.Time { return time.Unix(100, 0) },
	).WithProductResourceRetirement(store, retirer).
		WithProductResourceDependencies(dependency)
	owner := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleOwner,
	}
	completed, err := useCase.DeleteApplication(
		t.Context(), owner, "project-1", "missing", "request-missing",
	)
	if err != nil || !completed {
		t.Fatalf("missing resource deletion = %t/%v", completed, err)
	}
	completed, err = useCase.DeleteApplication(
		t.Context(), owner, "project-1", "application-1", "request-1",
	)
	if err != nil || completed || store.applications[0].Status != ProductResourceStatusRetiring {
		t.Fatalf("pending dependency deletion = %t/%v/%+v", completed, err, store.applications[0])
	}
	if len(retirer.scopes) != 0 {
		t.Fatalf("runtime retirement ran before dependencies converged: %+v", retirer.scopes)
	}
	dependency.pending = false
	completed, err = useCase.DeleteApplication(
		t.Context(), owner, "project-1", "application-1", "request-retry",
	)
	if err != nil || !completed || store.applications[0].Status != ProductResourceStatusRetired {
		t.Fatalf("idempotent continuation = %t/%v/%+v", completed, err, store.applications[0])
	}
	if _, err := useCase.ContinueProductResourceRetirements(t.Context(), 10); !errors.Is(err, ErrResourceRetirementUnavailable) {
		t.Fatalf("corrupt retirement metadata error = %v", err)
	}
}

func TestProductResourceRetirementPropagatesDependencyAndRetirerErrors(t *testing.T) {
	probeError := errors.New("dependency failed")
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{
			ID: "application-1", ProjectID: "project-1", Status: ProductResourceStatusActive,
		}},
	}
	retirer := &productResourceRetirerProbe{}
	dependency := &productResourceDependencyProbe{err: probeError}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-1", nil }, time.Now,
	).WithProductResourceRetirement(store, retirer).
		WithProductResourceDependencies(dependency)
	owner := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleOwner,
	}
	if _, err := useCase.DeleteApplication(
		t.Context(), owner, "project-1", "application-1", "request-1",
	); !errors.Is(err, probeError) {
		t.Fatalf("dependency error = %v", err)
	}
	dependency.err = nil
	retirer.err = probeError
	if _, err := useCase.ContinueProductResourceRetirements(t.Context(), 10); !errors.Is(err, probeError) {
		t.Fatalf("retirer error = %v", err)
	}
	useCase.WithProductResourceDependencies(nil)
	if _, err := useCase.ContinueProductResourceRetirements(t.Context(), 10); !errors.Is(err, ErrResourceRetirementUnavailable) {
		t.Fatalf("nil dependency error = %v", err)
	}
}

func TestProductResourceRetirementValidatesPermissionConfigurationAndLimit(t *testing.T) {
	store := &fakeStore{projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}}}
	owner := security.Principal{UserID: "owner-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleOwner}
	viewer := security.Principal{UserID: "viewer-1", OrganizationID: "organization-1", SessionID: "session-2", Role: security.RoleViewer}
	useCase := NewUseCaseWithEnvironment(
		store, store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "id-1", nil }, time.Now,
	)
	if _, err := useCase.DeleteApplication(t.Context(), viewer, "project-1", "application-1", "request-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer error = %v", err)
	}
	if _, err := useCase.DeleteEnvironment(t.Context(), viewer, "project-1", "environment-1", "request-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer Environment error = %v", err)
	}
	if _, err := useCase.DeleteApplication(t.Context(), owner, "missing-project", "application-1", "request-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing project error = %v", err)
	}
	if _, err := useCase.DeleteApplication(t.Context(), owner, "project-1", "application-1", "request-1"); !errors.Is(err, ErrResourceRetirementUnavailable) {
		t.Fatalf("unconfigured Application error = %v", err)
	}
	if _, err := useCase.DeleteEnvironment(t.Context(), owner, "project-1", "environment-1", "request-1"); !errors.Is(err, ErrResourceRetirementUnavailable) {
		t.Fatalf("unconfigured error = %v", err)
	}
	if _, err := useCase.ContinueProductResourceRetirements(t.Context(), 10); !errors.Is(err, ErrResourceRetirementUnavailable) {
		t.Fatalf("unconfigured continuation error = %v", err)
	}
	configured := useCase.WithProductResourceRetirement(store, &productResourceRetirerProbe{})
	if completed, err := configured.DeleteEnvironment(t.Context(), owner, "project-1", "missing-environment", "request-1"); err != nil || !completed {
		t.Fatalf("missing Environment deletion = %t/%v", completed, err)
	}
	if _, err := configured.ContinueProductResourceRetirements(t.Context(), 0); err == nil {
		t.Fatal("invalid limit was accepted")
	}
}

func TestProductResourceRetirementPropagatesIdentifierFailure(t *testing.T) {
	store := &fakeStore{
		projects:     []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{ID: "application-1", ProjectID: "project-1"}},
		environments: []Environment{{ID: "environment-1", ProjectID: "project-1"}},
	}
	probeError := errors.New("identifier failed")
	useCase := NewUseCaseWithEnvironment(
		store, store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "", probeError }, time.Now,
	).WithProductResourceRetirement(store, &productResourceRetirerProbe{})
	owner := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1", SessionID: "session-1", Role: security.RoleOwner,
	}
	if _, err := useCase.DeleteApplication(t.Context(), owner, "project-1", "application-1", "request-1"); !errors.Is(err, probeError) {
		t.Fatalf("Application identifier error = %v", err)
	}
	if _, err := useCase.DeleteEnvironment(t.Context(), owner, "project-1", "environment-1", "request-1"); !errors.Is(err, probeError) {
		t.Fatalf("Environment identifier error = %v", err)
	}
}

type runtimeTargetDependencyProbe struct {
	pending bool
	calls   int
}

func (p *runtimeTargetDependencyProbe) ConvergeRuntimeTarget(
	context.Context,
	string,
	string,
	string,
	string,
	string,
) (bool, error) {
	p.calls++
	return p.pending, nil
}

func (p *runtimeTargetRetirerProbe) RetireRuntimeTarget(
	context.Context,
	RuntimeTarget,
	security.Principal,
	string,
) error {
	p.calls++
	if p.onCall != nil {
		p.onCall()
	}
	return p.err
}

func TestDeleteRuntimeTargetFencesAndBackgroundContinuationCompletes(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		targets: []RuntimeTarget{{
			ID: "target-1", ProjectID: "project-1", Name: "production",
			ManagedHostID: "host-1", ConnectionMode: runtimeaccess.ModeAgent,
			Status: RuntimeTargetStatusReady,
		}},
	}
	audits := &fakeAudits{}
	retirer := &runtimeTargetRetirerProbe{err: ErrRuntimeTargetRetirementPending}
	ids := 0
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{}, audits, audits,
		func() (string, error) {
			ids++
			return fmt.Sprintf("id-%d", ids), nil
		},
		func() time.Time { return time.Unix(int64(100+ids), 0) },
	).WithRuntimeTargetRetirement(store, retirer)
	principal := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-1", Role: security.RoleOwner,
	}
	completed, err := useCase.DeleteRuntimeTarget(
		t.Context(), principal, "project-1", "target-1", "request-1",
	)
	if err != nil || completed || store.targets[0].Status != RuntimeTargetStatusRetiring {
		t.Fatalf("first delete = %v/%v, target = %+v", completed, err, store.targets)
	}
	if retirement := store.targets[0].Retirement; retirement == nil ||
		retirement.OrganizationID != principal.OrganizationID ||
		retirement.ActorID != principal.UserID ||
		retirement.RequestID != "request-1" {
		t.Fatalf("retirement metadata = %+v", retirement)
	}
	retirer.err = nil
	processed, err := useCase.ContinueRuntimeTargetRetirements(t.Context(), 10)
	if err != nil || processed != 1 || len(store.targets) != 0 || retirer.calls != 2 {
		t.Fatalf("continuation = %d/%v, targets = %+v calls = %d", processed, err, store.targets, retirer.calls)
	}
	if len(audits.events) != 2 ||
		audits.events[0].Action != "runtime_target.retirement_started" ||
		audits.events[1].Action != "runtime_target.delete" {
		t.Fatalf("audit events = %+v", audits.events)
	}
}

func TestDeleteRuntimeTargetRequiresLifecyclePermissionAndProject(t *testing.T) {
	store := &fakeStore{}
	audits := &fakeAudits{}
	newUseCase := func() *UseCase {
		return NewUseCase(
			store, store, store, store, transaction.Passthrough{}, audits, audits,
			func() (string, error) { return "id-1", nil }, time.Now,
		)
	}
	owner := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-1", Role: security.RoleOwner,
	}
	if _, err := newUseCase().DeleteRuntimeTarget(
		t.Context(), owner, "project-1", "target-1", "request-1",
	); err != ErrRuntimeTargetRetirementUnavailable {
		t.Fatalf("missing lifecycle error = %v", err)
	}
	if _, err := newUseCase().ContinueRuntimeTargetRetirements(
		t.Context(), 1,
	); err != ErrRuntimeTargetRetirementUnavailable {
		t.Fatalf("missing continuation lifecycle error = %v", err)
	}
	configured := newUseCase().WithRuntimeTargetRetirement(
		store, &runtimeTargetRetirerProbe{},
	)
	viewer := owner
	viewer.Role = security.RoleViewer
	if _, err := configured.DeleteRuntimeTarget(
		t.Context(), viewer, "project-1", "target-1", "request-1",
	); err != security.ErrForbidden {
		t.Fatalf("viewer error = %v", err)
	}
	if _, err := configured.DeleteRuntimeTarget(
		t.Context(), owner, "project-1", "target-1", "request-1",
	); err != ErrNotFound {
		t.Fatalf("missing project error = %v", err)
	}
}

func TestContinueRuntimeTargetRetirementsValidatesDurableMetadata(t *testing.T) {
	store := &fakeStore{targets: []RuntimeTarget{{
		ID: "target-1", ProjectID: "project-1",
		Status: RuntimeTargetStatusRetiring,
	}}}
	retirer := &runtimeTargetRetirerProbe{}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{},
		&fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-1", nil }, time.Now,
	).WithRuntimeTargetRetirement(store, retirer)
	if _, err := useCase.ContinueRuntimeTargetRetirements(
		t.Context(), 0,
	); err == nil {
		t.Fatal("invalid batch size was accepted")
	}
	processed, err := useCase.ContinueRuntimeTargetRetirements(t.Context(), 1)
	if !errors.Is(err, ErrRuntimeTargetRetirementUnavailable) ||
		processed != 0 || retirer.calls != 0 {
		t.Fatalf("continuation = %d/%v, retirer calls = %d", processed, err, retirer.calls)
	}
}

func TestContinueRuntimeTargetRetirementToleratesConcurrentCompletion(t *testing.T) {
	retirement := RuntimeTargetRetirement{
		OrganizationID: "organization-1", ActorID: "owner-1",
		RequestID: "request-1", StartedAt: time.Unix(100, 0),
	}
	store := &fakeStore{targets: []RuntimeTarget{{
		ID: "target-1", ProjectID: "project-1",
		Status: RuntimeTargetStatusRetiring, Retirement: &retirement,
	}}}
	retirer := &runtimeTargetRetirerProbe{
		onCall: func() { store.targets = nil },
	}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{},
		&fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-1", nil }, time.Now,
	).WithRuntimeTargetRetirement(store, retirer)
	processed, err := useCase.ContinueRuntimeTargetRetirements(t.Context(), 1)
	if err != nil || processed != 1 {
		t.Fatalf("continuation = %d/%v", processed, err)
	}
}

func TestRuntimeTargetRetirementWaitsForModuleDependencies(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		targets: []RuntimeTarget{{
			ID: "target-1", ProjectID: "project-1",
			Status: RuntimeTargetStatusReady,
		}},
	}
	dependency := &runtimeTargetDependencyProbe{pending: true}
	retirer := &runtimeTargetRetirerProbe{}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{},
		&fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-1", nil }, time.Now,
	).WithRuntimeTargetRetirement(
		store, retirer,
	).WithRuntimeTargetDependencies(dependency)
	principal := security.Principal{
		UserID: "owner-1", OrganizationID: "organization-1",
		SessionID: "session-1", Role: security.RoleOwner,
	}
	completed, err := useCase.DeleteRuntimeTarget(
		t.Context(), principal, "project-1", "target-1", "request-1",
	)
	if err != nil || completed || len(store.targets) != 1 || dependency.calls != 1 || retirer.calls != 0 {
		t.Fatalf("pending dependency delete = %t/%v, targets=%d dependency calls=%d retirer calls=%d",
			completed, err, len(store.targets), dependency.calls, retirer.calls)
	}
	dependency.pending = false
	processed, err := useCase.ContinueRuntimeTargetRetirements(t.Context(), 1)
	if err != nil || processed != 1 || len(store.targets) != 0 || dependency.calls != 2 {
		t.Fatalf("completed dependency delete = %d/%v, targets=%d calls=%d", processed, err, len(store.targets), dependency.calls)
	}
}

type templateCatalogStub struct {
	item Template
}

func (s templateCatalogStub) ListTemplates(context.Context, string) ([]Template, error) {
	return []Template{s.item}, nil
}

func (s templateCatalogStub) GetTemplate(
	_ context.Context,
	_ string,
	id string,
) (Template, error) {
	if id != s.item.ID {
		return Template{}, ErrNotFound
	}
	return s.item, nil
}

func (s templateCatalogStub) CreateTemplate(
	_ context.Context, _ string, item Template, _ string, _ time.Time,
) (Template, error) {
	return item, nil
}

func (s templateCatalogStub) UpdateTemplate(
	_ context.Context, _ string, item Template, _ uint64, _ string, _ time.Time,
) (Template, error) {
	return item, nil
}

type customTemplateCatalogProbe struct {
	items map[string]Template
}

func (s *customTemplateCatalogProbe) ListTemplates(context.Context, string) ([]Template, error) {
	items := make([]Template, 0, len(s.items))
	for _, item := range s.items {
		items = append(items, item)
	}
	return items, nil
}

func (s *customTemplateCatalogProbe) GetTemplate(_ context.Context, _ string, id string) (Template, error) {
	item, ok := s.items[id]
	if !ok {
		return Template{}, ErrNotFound
	}
	return item, nil
}

func (s *customTemplateCatalogProbe) CreateTemplate(
	_ context.Context, _ string, item Template, _ string, _ time.Time,
) (Template, error) {
	if _, exists := s.items[item.ID]; exists {
		return Template{}, ErrTemplateConflict
	}
	s.items[item.ID] = item
	return item, nil
}

func (s *customTemplateCatalogProbe) UpdateTemplate(
	_ context.Context, _ string, item Template, expectedVersion uint64, _ string, _ time.Time,
) (Template, error) {
	current, exists := s.items[item.ID]
	if !exists || current.Version != expectedVersion {
		return Template{}, ErrTemplateConflict
	}
	s.items[item.ID] = item
	return item, nil
}

func TestCreateApplicationFromTemplatePersistsAuditableSnapshot(t *testing.T) {
	store := &fakeStore{}
	audits := &fakeAudits{}
	sequence := 0
	template := Template{
		ID: "http-service", Version: 1,
		Name: LocalizedText{
			English: "HTTP service", SimplifiedChinese: "HTTP 服务",
		},
		Description: LocalizedText{
			English: "Web service", SimplifiedChinese: "Web 服务",
		},
		Preset: TemplatePreset{
			DockerfilePath: "Dockerfile", ContextPath: ".",
			RuntimeSpec: runtimespec.Spec{Ports: []runtimespec.Port{{
				Name: "http", ContainerPort: 8080,
			}}},
		},
	}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) {
			sequence++
			return fmt.Sprintf("id-%d", sequence), nil
		},
		func() time.Time { return time.Unix(100, 0) },
	).WithTemplates(templateCatalogStub{item: template})
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization",
		SessionID: "session", Role: security.RoleOwner,
	}
	project, err := useCase.CreateProject(
		t.Context(), owner, "Delivery", "request-project",
	)
	if err != nil {
		t.Fatal(err)
	}
	item, err := useCase.CreateApplicationFromTemplate(
		t.Context(), owner, project.ID, "API", template.ID, "request-app",
	)
	if err != nil {
		t.Fatal(err)
	}
	template.Preset.RuntimeSpec.Ports[0].ContainerPort = 9090
	if item.TemplateSnapshot == nil ||
		item.TemplateSnapshot.TemplateID != "http-service" ||
		item.TemplateSnapshot.RuntimeSpec.Ports[0].ContainerPort != 8080 ||
		len(audits.events) != 2 ||
		audits.events[1].Action != "application.create_from_template" {
		t.Fatalf("application = %+v, audits = %+v", item, audits.events)
	}
	if _, err := useCase.CreateApplicationFromTemplate(
		t.Context(), owner, project.ID, "Missing", "missing", "request-missing",
	); err != ErrNotFound {
		t.Fatalf("missing template error = %v", err)
	}
}

func TestTemplateCatalogRequiresIdentityAndConfiguredCatalog(t *testing.T) {
	template := Template{
		ID: "worker", Version: 1,
		Name: LocalizedText{English: "Worker", SimplifiedChinese: "任务"},
		Description: LocalizedText{
			English: "Background worker", SimplifiedChinese: "后台任务",
		},
		Preset: TemplatePreset{
			DockerfilePath: "Dockerfile", ContextPath: ".",
		},
	}
	store := &fakeStore{}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "id", nil }, time.Now,
	)
	viewer := security.Principal{
		UserID: "viewer", OrganizationID: "organization",
		SessionID: "session", Role: security.RoleViewer,
	}
	if _, err := useCase.ListTemplates(t.Context(), viewer); err != ErrInvalidTemplate {
		t.Fatalf("missing catalog error = %v", err)
	}
	useCase.WithTemplates(templateCatalogStub{item: template})
	items, err := useCase.ListTemplates(t.Context(), viewer)
	if err != nil || len(items) != 1 {
		t.Fatalf("templates = %+v, error = %v", items, err)
	}
	if _, err := useCase.GetTemplate(
		t.Context(), security.Principal{}, template.ID,
	); err != security.ErrUnauthenticated {
		t.Fatalf("unauthenticated template error = %v", err)
	}
}

func TestOwnerCreatesAndVersionsCustomTemplate(t *testing.T) {
	catalog := &customTemplateCatalogProbe{items: make(map[string]Template)}
	audits := &fakeAudits{}
	sequence := 0
	useCase := NewUseCase(
		&fakeStore{}, &fakeStore{}, &fakeStore{}, &fakeStore{},
		transaction.Passthrough{}, audits, audits,
		func() (string, error) {
			sequence++
			return fmt.Sprintf("id-%d", sequence), nil
		},
		func() time.Time { return time.Unix(100, 0).UTC() },
	).WithTemplates(catalog)
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner,
	}
	input := Template{
		ID: "go-service", Version: 99, BuiltIn: true,
		Name:        LocalizedText{English: "Go service", SimplifiedChinese: "Go 服务"},
		Description: LocalizedText{English: "Go HTTP defaults", SimplifiedChinese: "Go HTTP 默认配置"},
		Preset: TemplatePreset{
			DockerfilePath: "Dockerfile", ContextPath: ".",
			RuntimeSpec: runtimespec.Spec{
				Ports:     []runtimespec.Port{{Name: "http", ContainerPort: 8080}},
				Resources: runtimespec.Resources{CPUMilli: 500, MemoryBytes: 512 * 1024 * 1024},
			},
		},
	}
	created, err := useCase.CreateTemplate(t.Context(), owner, input, "request-create")
	if err != nil || created.Version != 1 || created.BuiltIn {
		t.Fatalf("CreateTemplate() = %+v, %v", created, err)
	}
	input.Name.English = "Go web service"
	updated, err := useCase.UpdateTemplate(
		t.Context(), owner, created.ID, input, created.Version, "request-update",
	)
	if err != nil || updated.Version != 2 || updated.Name.English != "Go web service" {
		t.Fatalf("UpdateTemplate() = %+v, %v", updated, err)
	}
	if len(audits.events) != 2 || audits.events[0].Action != "template.create" || audits.events[1].Action != "template.update" {
		t.Fatalf("audits = %+v", audits.events)
	}
	viewer := owner
	viewer.Role = security.RoleViewer
	if _, err := useCase.CreateTemplate(t.Context(), viewer, input, "request-denied"); err != security.ErrForbidden {
		t.Fatalf("viewer create error = %v, want forbidden", err)
	}
	if _, err := useCase.UpdateTemplate(t.Context(), owner, created.ID, input, 1, "request-stale"); err != ErrTemplateConflict {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
}

func TestBuiltInTemplateCannotBeUpdated(t *testing.T) {
	builtIn := Template{
		ID: "http-service", Version: 1, BuiltIn: true,
		Name:        LocalizedText{English: "HTTP service", SimplifiedChinese: "HTTP 服务"},
		Description: LocalizedText{English: "Web service", SimplifiedChinese: "Web 服务"},
		Preset:      TemplatePreset{DockerfilePath: "Dockerfile", ContextPath: "."},
	}
	store := &fakeStore{}
	useCase := NewUseCase(
		store, store, store, store, transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "audit-id", nil }, time.Now,
	).WithTemplates(templateCatalogStub{item: builtIn})
	owner := security.Principal{UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner}
	if _, err := useCase.UpdateTemplate(t.Context(), owner, builtIn.ID, builtIn, 1, "request"); err != ErrTemplateConflict {
		t.Fatalf("built-in update error = %v, want conflict", err)
	}
}

func TestRegistryCredentialMustMatchReleaseImage(t *testing.T) {
	store := &fakeStore{}
	audits := &fakeAudits{}
	sequence := 0
	useCase := NewUseCaseWithResources(
		store, store, store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) {
			sequence++
			return fmt.Sprintf("id-%d", sequence), nil
		},
		func() time.Time { return time.Unix(100, 0) },
	)
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization", SessionID: "session", Role: security.RoleOwner,
	}
	project, err := useCase.CreateProject(t.Context(), owner, "Delivery", "request-project")
	if err != nil {
		t.Fatal(err)
	}
	application, err := useCase.CreateApplication(t.Context(), owner, project.ID, "API", "request-application")
	if err != nil {
		t.Fatal(err)
	}
	credential, err := useCase.CreateRegistryCredential(
		t.Context(), owner, project.ID, "Registry", "registry.example.com",
		registryauth.ModeBasic, "robot", "secret://registry-password", "request-registry",
	)
	if err != nil {
		t.Fatal(err)
	}
	release, err := useCase.CreateReleaseWithRuntimeSpec(
		t.Context(), owner, project.ID, application.ID,
		"registry.example.com/team/api@sha256:"+strings.Repeat("c", 64),
		credential.ID,
		runtimespec.Spec{EnvironmentKeys: []string{"DATABASE_URL"}},
		"request-release",
	)
	if err != nil || release.RegistryCredentialID != credential.ID {
		t.Fatalf("release = %+v, error = %v", release, err)
	}
	if _, err := useCase.CreateReleaseWithRegistry(
		t.Context(), owner, project.ID, application.ID,
		"other.example.com/team/api@sha256:"+strings.Repeat("d", 64),
		credential.ID, "request-mismatch",
	); err != ErrInvalidRegistry {
		t.Fatalf("mismatched registry error = %v", err)
	}
}

func TestCreateReleaseFromArtifactIsIdempotent(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	store := &fakeStore{
		projects:     []Project{{ID: "project-1", OrganizationID: "organization-1"}},
		applications: []Application{{ID: "application-1", ProjectID: "project-1"}},
		registries: []RegistryCredential{{
			ID: "registry-1", ProjectID: "project-1", Server: "registry.example.com",
			AuthenticationMode: registryauth.ModeBasic,
		}},
	}
	audits := &fakeAudits{}
	sequence := 0
	useCase := NewUseCaseWithResources(
		store, store, store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) { sequence++; return fmt.Sprintf("id-%d", sequence), nil },
		func() time.Time { return now },
	).WithArtifactReleases(store)
	input := ArtifactReleaseInput{
		ArtifactID: "artifact-1", OrganizationID: "organization-1",
		ProjectID: "project-1", ApplicationID: "application-1",
		RegistryCredentialID: "registry-1",
		ImageDigest:          "registry.example.com/team/api@sha256:" + strings.Repeat("a", 64),
		ActorID:              "system:build-worker", RequestID: "request-1",
	}
	first, err := useCase.CreateReleaseFromArtifact(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := useCase.CreateReleaseFromArtifact(t.Context(), input)
	if err != nil || second.ID != first.ID || len(store.releases) != 1 ||
		first.SourceArtifactID != input.ArtifactID || len(audits.events) != 1 {
		t.Fatalf("first=%+v second=%+v releases=%d audits=%d err=%v", first, second, len(store.releases), len(audits.events), err)
	}
}

type runtimeTargetProberStub struct {
	status RuntimeTargetStatus
}

type managedHostLookupStub struct {
	mode  runtimeaccess.Mode
	found bool
}

func (s managedHostLookupStub) ConnectionMode(
	context.Context,
	string,
	string,
) (runtimeaccess.Mode, bool, error) {
	return s.mode, s.found, nil
}

func (p runtimeTargetProberStub) ProbeRuntimeTarget(
	context.Context,
	RuntimeTarget,
) (RuntimeTargetStatus, error) {
	return p.status, nil
}

func TestProbeRuntimeTargetPersistsSafeStatusAndAudit(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{
			ID: "project", OrganizationID: "organization", Name: "Delivery",
		}},
		targets: []RuntimeTarget{{
			ID: "target", ProjectID: "project", Name: "Production",
			ConnectionMode: runtimeaccess.ModeDirectDocker,
			Status:         RuntimeTargetStatusPending,
		}},
	}
	audits := &fakeAudits{}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) { return "audit", nil },
		func() time.Time { return time.Unix(100, 0) },
	).WithRuntimeTargetProbe(
		store,
		runtimeTargetProberStub{status: RuntimeTargetStatusReady},
	)
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization",
		SessionID: "session", Role: security.RoleOwner,
	}
	target, err := useCase.ProbeRuntimeTarget(
		t.Context(), owner, "project", "target", "request",
	)
	if err != nil {
		t.Fatal(err)
	}
	if target.Status != RuntimeTargetStatusReady || target.LastProbedAt.IsZero() ||
		len(audits.events) != 1 ||
		audits.events[0].Action != "runtime_target.probe.ready" {
		t.Fatalf("target = %+v, audits = %+v", target, audits.events)
	}
}

func TestCreateRuntimeTargetRequiresMatchingManagedHostMode(t *testing.T) {
	store := &fakeStore{projects: []Project{{
		ID: "project", OrganizationID: "organization",
	}}}
	audits := &fakeAudits{}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, audits, audits,
		func() (string, error) { return "id", nil },
		func() time.Time { return time.Unix(100, 0) },
	).WithManagedHosts(managedHostLookupStub{
		mode: runtimeaccess.ModeAgent, found: true,
	})
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization",
		SessionID: "session", Role: security.RoleOwner,
	}
	_, err := useCase.CreateRuntimeTarget(
		t.Context(), owner, "project", "Production", "host",
		runtimeaccess.ModeDirectDocker,
		"tcp://docker.example.com:2376", "docker.example.com", "secret://docker",
		"request",
	)
	if err != ErrRuntimeTargetHostMismatch {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentRuntimeTargetProbeUsesConfiguredProber(t *testing.T) {
	store := &fakeStore{
		projects: []Project{{
			ID: "project", OrganizationID: "organization",
		}},
		targets: []RuntimeTarget{{
			ID: "target", ProjectID: "project",
			ManagedHostID: "host", ConnectionMode: runtimeaccess.ModeAgent,
			Status: RuntimeTargetStatusPending,
		}},
	}
	useCase := NewUseCase(
		store, store, store, store,
		transaction.Passthrough{}, &fakeAudits{}, &fakeAudits{},
		func() (string, error) { return "id", nil }, time.Now,
	).WithRuntimeTargetProbe(
		store, runtimeTargetProberStub{status: RuntimeTargetStatusReady},
	)
	owner := security.Principal{
		UserID: "owner", OrganizationID: "organization",
		SessionID: "session", Role: security.RoleOwner,
	}
	target, err := useCase.ProbeRuntimeTarget(
		t.Context(), owner, "project", "target", "request",
	)
	if err != nil {
		t.Fatal(err)
	}
	if target.Status != RuntimeTargetStatusReady {
		t.Fatalf("status = %s", target.Status)
	}
}

type fakeStore struct {
	projects        []Project
	applications    []Application
	releases        []Release
	targets         []RuntimeTarget
	registries      []RegistryCredential
	environments    []Environment
	admissionActive *bool
	admissionErr    error
}

func (s *fakeStore) SearchProjectResources(
	_ context.Context, projectIDs []string, query string,
	types []SearchResourceType, limit int64,
) ([]SearchResource, error) {
	allowedProjects := make(map[string]struct{}, len(projectIDs))
	for _, projectID := range projectIDs {
		allowedProjects[projectID] = struct{}{}
	}
	requested := make(map[SearchResourceType]struct{}, len(types))
	for _, resourceType := range types {
		requested[resourceType] = struct{}{}
	}
	items := make([]SearchResource, 0)
	appendMatch := func(resourceType SearchResourceType, id, projectID, name, status string) {
		if int64(len(items)) >= limit {
			return
		}
		if _, ok := allowedProjects[projectID]; !ok || !strings.Contains(strings.ToLower(name), query) {
			return
		}
		if _, ok := requested[resourceType]; !ok {
			return
		}
		items = append(items, SearchResource{Type: resourceType, ID: id, ProjectID: projectID, Name: name, Status: status})
	}
	for _, item := range s.applications {
		appendMatch(SearchResourceApplication, item.ID, item.ProjectID, item.Name, string(item.Status))
	}
	for _, item := range s.environments {
		appendMatch(SearchResourceEnvironment, item.ID, item.ProjectID, item.Name, string(item.Status))
	}
	for _, item := range s.targets {
		appendMatch(SearchResourceRuntimeTarget, item.ID, item.ProjectID, item.Name, string(item.Status))
	}
	return items, nil
}

func (s *fakeStore) ListProjects(_ context.Context, organizationID string) ([]Project, error) {
	var result []Project
	for _, item := range s.projects {
		if item.OrganizationID == organizationID {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) CreateProject(_ context.Context, item Project) (Project, error) {
	s.projects = append(s.projects, item)
	return item, nil
}

func (s *fakeStore) ProjectExists(_ context.Context, organizationID, projectID string) (bool, error) {
	for _, item := range s.projects {
		if item.ID == projectID && item.OrganizationID == organizationID {
			return true, nil
		}
	}
	return false, nil
}

func (s *fakeStore) ListApplications(_ context.Context, projectID string) ([]Application, error) {
	var result []Application
	for _, item := range s.applications {
		if item.ProjectID == projectID &&
			(item.Status == "" || item.Status == ProductResourceStatusActive) {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) CreateApplication(_ context.Context, item Application) (Application, error) {
	s.applications = append(s.applications, item)
	return item, nil
}

func (s *fakeStore) ApplicationExists(_ context.Context, projectID, applicationID string) (bool, error) {
	for _, item := range s.applications {
		if item.ID == applicationID && item.ProjectID == projectID &&
			(item.Status == "" || item.Status == ProductResourceStatusActive) {
			return true, nil
		}
	}
	return false, nil
}

func (s *fakeStore) ApplicationExistsAnyStatus(
	_ context.Context, projectID, applicationID string,
) (bool, error) {
	for _, item := range s.applications {
		if item.ID == applicationID && item.ProjectID == projectID {
			return true, nil
		}
	}
	return false, nil
}

func (s *fakeStore) ListReleases(_ context.Context, projectID, applicationID string) ([]Release, error) {
	var result []Release
	for _, item := range s.releases {
		if item.ProjectID == projectID && item.ApplicationID == applicationID {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) CreateRelease(_ context.Context, item Release) (Release, error) {
	s.releases = append(s.releases, item)
	return item, nil
}

func (s *fakeStore) FenceProductResourceAdmission(
	_ context.Context, projectID, applicationID, environmentID string,
) (bool, error) {
	if s.admissionErr != nil {
		return false, s.admissionErr
	}
	if s.admissionActive != nil {
		return *s.admissionActive, nil
	}
	applicationActive := false
	for _, item := range s.applications {
		if item.ProjectID == projectID && item.ID == applicationID &&
			(item.Status == "" || item.Status == ProductResourceStatusActive) {
			applicationActive = true
			break
		}
	}
	if !applicationActive {
		return false, nil
	}
	if environmentID == "" {
		return true, nil
	}
	for _, item := range s.environments {
		if item.ProjectID == projectID && item.ID == environmentID &&
			(item.Status == "" || item.Status == ProductResourceStatusActive) {
			return true, nil
		}
	}
	return false, nil
}

func (s *fakeStore) GetReleaseByArtifact(_ context.Context, projectID, artifactID string) (Release, error) {
	for _, item := range s.releases {
		if item.ProjectID == projectID && item.SourceArtifactID == artifactID {
			return item, nil
		}
	}
	return Release{}, ErrNotFound
}

func (s *fakeStore) ListRuntimeTargets(_ context.Context, projectID string) ([]RuntimeTarget, error) {
	var result []RuntimeTarget
	for _, item := range s.targets {
		if item.ProjectID == projectID {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) CreateRuntimeTarget(_ context.Context, item RuntimeTarget) (RuntimeTarget, error) {
	s.targets = append(s.targets, item)
	return item, nil
}

func (s *fakeStore) ConnectionMode(
	_ context.Context,
	_, hostID string,
) (runtimeaccess.Mode, bool, error) {
	return runtimeaccess.ModeDirectDocker, hostID == "host-1", nil
}

func (s *fakeStore) GetRuntimeTarget(
	_ context.Context,
	projectID, targetID string,
) (RuntimeTarget, error) {
	for _, item := range s.targets {
		if item.ProjectID == projectID && item.ID == targetID {
			return item, nil
		}
	}
	return RuntimeTarget{}, ErrNotFound
}

func (s *fakeStore) UpdateRuntimeTargetProbe(
	_ context.Context,
	projectID, targetID string,
	status RuntimeTargetStatus,
	probedAt time.Time,
) (RuntimeTarget, error) {
	for i := range s.targets {
		if s.targets[i].ProjectID == projectID && s.targets[i].ID == targetID {
			s.targets[i].Status = status
			s.targets[i].LastProbedAt = probedAt
			return s.targets[i], nil
		}
	}
	return RuntimeTarget{}, ErrNotFound
}

func (s *fakeStore) BeginRuntimeTargetRetirement(
	_ context.Context,
	projectID, targetID string,
	retirement RuntimeTargetRetirement,
) (RuntimeTarget, bool, error) {
	for index := range s.targets {
		if s.targets[index].ProjectID == projectID && s.targets[index].ID == targetID {
			changed := s.targets[index].Status != RuntimeTargetStatusRetiring
			s.targets[index].Status = RuntimeTargetStatusRetiring
			if changed {
				s.targets[index].Retirement = &retirement
			}
			return s.targets[index], changed, nil
		}
	}
	return RuntimeTarget{}, false, ErrNotFound
}

func (s *fakeStore) ListRetiringRuntimeTargets(
	_ context.Context,
	limit int64,
) ([]RuntimeTarget, error) {
	result := make([]RuntimeTarget, 0, limit)
	for _, item := range s.targets {
		if item.Status == RuntimeTargetStatusRetiring {
			result = append(result, item)
			if int64(len(result)) == limit {
				break
			}
		}
	}
	return result, nil
}

func (s *fakeStore) DeleteRetiringRuntimeTarget(
	_ context.Context,
	projectID, targetID string,
) error {
	for index := range s.targets {
		if s.targets[index].ProjectID == projectID && s.targets[index].ID == targetID &&
			s.targets[index].Status == RuntimeTargetStatusRetiring {
			s.targets = append(s.targets[:index], s.targets[index+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (s *fakeStore) ListRegistryCredentials(_ context.Context, projectID string) ([]RegistryCredential, error) {
	var result []RegistryCredential
	for _, item := range s.registries {
		if item.ProjectID == projectID {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) CreateRegistryCredential(_ context.Context, item RegistryCredential) (RegistryCredential, error) {
	s.registries = append(s.registries, item)
	return item, nil
}

func (s *fakeStore) GetRegistryCredential(_ context.Context, projectID, credentialID string) (RegistryCredential, error) {
	for _, item := range s.registries {
		if item.ProjectID == projectID && item.ID == credentialID {
			return item, nil
		}
	}
	return RegistryCredential{}, ErrNotFound
}

func (s *fakeStore) ListEnvironments(_ context.Context, projectID string) ([]Environment, error) {
	var result []Environment
	for _, item := range s.environments {
		if item.ProjectID == projectID &&
			(item.Status == "" || item.Status == ProductResourceStatusActive) {
			result = append(result, item)
		}
	}
	return result, nil
}

func (s *fakeStore) BeginApplicationRetirement(
	_ context.Context, projectID, applicationID string, retirement ProductResourceRetirement,
) (Application, bool, error) {
	for index := range s.applications {
		item := &s.applications[index]
		if item.ProjectID != projectID || item.ID != applicationID {
			continue
		}
		if item.Status == ProductResourceStatusRetiring {
			return *item, false, nil
		}
		if item.Status == ProductResourceStatusRetired {
			return Application{}, false, ErrNotFound
		}
		item.Status = ProductResourceStatusRetiring
		item.Retirement = &retirement
		return *item, true, nil
	}
	return Application{}, false, ErrNotFound
}

func (s *fakeStore) ListRetiringApplications(_ context.Context, limit int64) ([]Application, error) {
	items := make([]Application, 0, limit)
	for _, item := range s.applications {
		if item.Status == ProductResourceStatusRetiring {
			items = append(items, item)
			if int64(len(items)) == limit {
				break
			}
		}
	}
	return items, nil
}

func (s *fakeStore) CompleteApplicationRetirement(
	_ context.Context, projectID, applicationID string, retiredAt time.Time,
) error {
	for index := range s.applications {
		item := &s.applications[index]
		if item.ProjectID == projectID && item.ID == applicationID && item.Status == ProductResourceStatusRetiring {
			item.Status, item.Retirement, item.RetiredAt = ProductResourceStatusRetired, nil, retiredAt
			return nil
		}
	}
	return ErrNotFound
}

func (s *fakeStore) BeginEnvironmentRetirement(
	_ context.Context, projectID, environmentID string, retirement ProductResourceRetirement,
) (Environment, bool, error) {
	for index := range s.environments {
		item := &s.environments[index]
		if item.ProjectID != projectID || item.ID != environmentID {
			continue
		}
		if item.Status == ProductResourceStatusRetiring {
			return *item, false, nil
		}
		if item.Status == ProductResourceStatusRetired {
			return Environment{}, false, ErrNotFound
		}
		item.Status = ProductResourceStatusRetiring
		item.Retirement = &retirement
		return *item, true, nil
	}
	return Environment{}, false, ErrNotFound
}

func (s *fakeStore) ListRetiringEnvironments(_ context.Context, limit int64) ([]Environment, error) {
	items := make([]Environment, 0, limit)
	for _, item := range s.environments {
		if item.Status == ProductResourceStatusRetiring {
			items = append(items, item)
			if int64(len(items)) == limit {
				break
			}
		}
	}
	return items, nil
}

func (s *fakeStore) CompleteEnvironmentRetirement(
	_ context.Context, projectID, environmentID string, retiredAt time.Time,
) error {
	for index := range s.environments {
		item := &s.environments[index]
		if item.ProjectID == projectID && item.ID == environmentID && item.Status == ProductResourceStatusRetiring {
			item.Status, item.Retirement, item.RetiredAt = ProductResourceStatusRetired, nil, retiredAt
			return nil
		}
	}
	return ErrNotFound
}

func (s *fakeStore) CreateEnvironment(_ context.Context, item Environment) (Environment, error) {
	s.environments = append(s.environments, item)
	return item, nil
}

type fakeAudits struct {
	events []sharedaudit.Event
}

func (a *fakeAudits) Record(_ context.Context, event sharedaudit.Event) error {
	a.events = append(a.events, event)
	return nil
}

func (a *fakeAudits) List(_ context.Context, organizationID string, query sharedaudit.Filter) ([]sharedaudit.Event, error) {
	var result []sharedaudit.Event
	for _, event := range a.events {
		if event.OrganizationID != organizationID || (query.ProjectID != "" && event.ProjectID != query.ProjectID) ||
			(query.ActorID != "" && event.ActorID != query.ActorID) || (query.Action != "" && event.Action != query.Action) ||
			(query.ResourceType != "" && event.ResourceType != query.ResourceType) || (query.ResourceID != "" && event.ResourceID != query.ResourceID) ||
			(query.RequestID != "" && event.RequestID != query.RequestID) || (query.From != nil && event.CreatedAt.Before(*query.From)) ||
			(query.To != nil && !event.CreatedAt.Before(*query.To)) {
			continue
		}
		result = append(result, event)
	}
	if int64(len(result)) > query.Limit {
		result = result[:query.Limit]
	}
	return result, nil
}
