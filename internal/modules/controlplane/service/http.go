package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/controlplane/biz"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	runtimeinventorybiz "github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/registryauth"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/security"
)

type HTTP struct {
	useCase             *biz.UseCase
	overviewDeployments organizationOverviewDeploymentRepository
	overviewHosts       organizationOverviewManagedHostRepository
	overviewContainers  organizationOverviewContainerRepository
	now                 func() time.Time
}

type organizationOverviewDeploymentRepository interface {
	List(context.Context, string, string, string) ([]deploymentbiz.Deployment, error)
}

type organizationOverviewManagedHostRepository interface {
	List(context.Context, string) ([]managedhostbiz.ManagedHost, error)
}

type organizationOverviewContainerRepository interface {
	SummarizeProjects(context.Context, string, []string) (runtimeinventorybiz.ContainerHealthSummary, error)
}

const (
	organizationOverviewProjectLimit          = 50
	organizationOverviewRecentDeploymentLimit = 20
)

type organizationProjectSummary struct {
	Project               biz.Project
	ApplicationCount      int
	RuntimeTargetCount    int
	DeploymentCount       int
	ActiveDeploymentCount int
	FailedDeploymentCount int
}

type organizationOverview struct {
	GeneratedAt               time.Time
	ProjectCount              int
	ProjectsIncluded          int
	Truncated                 bool
	ApplicationCount          int
	RuntimeTargetCount        int
	ReadyRuntimeTargetCount   int
	DeploymentCount           int
	ActiveDeploymentCount     int
	SuccessfulDeploymentCount int
	FailedDeploymentCount     int
	ManagedHostsAvailable     bool
	ManagedHostCount          int
	OnlineManagedHostCount    int
	OfflineManagedHostCount   int
	ContainersAvailable       bool
	ContainerSummary          runtimeinventorybiz.ContainerHealthSummary
	Projects                  []organizationProjectSummary
	RecentDeployments         []deploymentbiz.Deployment
}

func (s *HTTP) WithOrganizationContainerOverview(containers organizationOverviewContainerRepository) *HTTP {
	s.overviewContainers = containers
	return s
}

func NewHTTP(useCase *biz.UseCase) *HTTP {
	return &HTTP{useCase: useCase, now: time.Now}
}

func (s *HTTP) WithOrganizationOverview(
	deployments organizationOverviewDeploymentRepository,
	hosts organizationOverviewManagedHostRepository,
	now func() time.Time,
) *HTTP {
	s.overviewDeployments = deployments
	s.overviewHosts = hosts
	if now != nil {
		s.now = now
	}
	return s
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Handle(w, r)
}

func (s *HTTP) Handle(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, r, security.ErrUnauthenticated)
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "overview" {
		s.organizationOverview(w, r, principal)
		return
	}
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "search" {
		s.organizationSearch(w, r, principal)
		return
	}
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "projects" {
		s.projects(w, r, principal)
		return
	}
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "audit-events" {
		s.auditEvents(w, r, principal)
		return
	}
	if len(segments) == 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "audit-events" && segments[3] == "export" {
		s.auditEventsExport(w, r, principal)
		return
	}
	if len(segments) == 3 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "templates" {
		s.templates(w, r, principal)
		return
	}
	if len(segments) == 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "templates" {
		s.template(w, r, principal, segments[3])
		return
	}
	if len(segments) >= 5 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "projects" {
		projectID := segments[3]
		switch {
		case len(segments) == 5 && segments[4] == "members":
			s.projectMembers(w, r, principal, projectID)
			return
		case len(segments) == 6 && segments[4] == "members":
			s.projectMember(w, r, principal, projectID, segments[5])
			return
		case len(segments) == 5 && segments[4] == "applications":
			s.applications(w, r, principal, projectID)
			return
		case len(segments) == 6 && segments[4] == "applications":
			s.application(w, r, principal, projectID, segments[5])
			return
		case len(segments) == 7 && segments[4] == "applications" && segments[6] == "releases":
			s.releases(w, r, principal, projectID, segments[5])
			return
		case len(segments) == 5 && segments[4] == "runtime-targets":
			s.runtimeTargets(w, r, principal, projectID)
			return
		case len(segments) == 6 && segments[4] == "runtime-targets":
			s.runtimeTarget(w, r, principal, projectID, segments[5])
			return
		case len(segments) == 7 && segments[4] == "runtime-targets" && segments[6] == "probe":
			s.probeRuntimeTarget(w, r, principal, projectID, segments[5])
			return
		case len(segments) == 5 && segments[4] == "registry-credentials":
			s.registryCredentials(w, r, principal, projectID)
			return
		case len(segments) == 5 && segments[4] == "environments":
			s.environments(w, r, principal, projectID)
			return
		case len(segments) == 6 && segments[4] == "environments":
			s.environment(w, r, principal, projectID, segments[5])
			return
		}
	}
	httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
}

const (
	organizationSearchDefaultLimit = 20
	organizationSearchMaximumLimit = 50
	searchResourceManagedHost      = "managed_host"
)

func (s *HTTP) organizationSearch(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	allowedQuery := map[string]struct{}{"q": {}, "types": {}, "limit": {}}
	for key, values := range r.URL.Query() {
		if _, ok := allowedQuery[key]; !ok || len(values) != 1 {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
			return
		}
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if length := len([]rune(query)); length < 2 || length > 80 {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
		return
	}
	limit := organizationSearchDefaultLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > organizationSearchMaximumLimit {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
			return
		}
		limit = parsed
	}
	requested, projectTypes, hostsRequested, ok := parseSearchTypes(r.URL.Query().Get("types"))
	if !ok {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
		return
	}
	items := make([]organizationSearchItemResponse, 0, organizationSearchMaximumLimit+1)
	truncated := false
	if len(projectTypes) > 0 {
		projectItems, projectTruncated, err := s.useCase.SearchResources(
			r.Context(), principal, query, projectTypes, organizationSearchMaximumLimit,
		)
		if writeError(w, r, err) {
			return
		}
		truncated = projectTruncated
		for _, item := range projectItems {
			items = append(items, organizationSearchItemResponse{
				Type: string(item.Type), ID: item.ID, Name: item.Name,
				ProjectID: item.ProjectID, ProjectName: item.ProjectName, Status: item.Status,
			})
		}
	}
	if hostsRequested && principal.Require(security.PermissionManagedHostRead) == nil && s.overviewHosts != nil {
		hosts, err := s.overviewHosts.List(r.Context(), principal.OrganizationID)
		if writeError(w, r, err) {
			return
		}
		for _, host := range hosts {
			if strings.Contains(strings.ToLower(host.Name), query) {
				items = append(items, organizationSearchItemResponse{
					Type: searchResourceManagedHost, ID: host.ID, Name: host.Name, Status: string(host.Status),
				})
			}
		}
	}
	typeOrder := map[string]int{
		string(biz.SearchResourceProject): 0, string(biz.SearchResourceApplication): 1,
		string(biz.SearchResourceEnvironment): 2, string(biz.SearchResourceRuntimeTarget): 3,
		searchResourceManagedHost: 4,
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
	if len(items) > limit {
		items, truncated = items[:limit], true
	}
	httpx.JSON(w, http.StatusOK, organizationSearchResponse{
		Query: query, Types: requested, Items: items, Truncated: truncated,
	})
}

func parseSearchTypes(raw string) ([]string, []biz.SearchResourceType, bool, bool) {
	if strings.TrimSpace(raw) == "" {
		return []string{
				string(biz.SearchResourceProject), string(biz.SearchResourceApplication),
				string(biz.SearchResourceEnvironment), string(biz.SearchResourceRuntimeTarget),
				searchResourceManagedHost,
			}, []biz.SearchResourceType{
				biz.SearchResourceProject, biz.SearchResourceApplication,
				biz.SearchResourceEnvironment, biz.SearchResourceRuntimeTarget,
			}, true, true
	}
	requested := make([]string, 0, 5)
	projectTypes := make([]biz.SearchResourceType, 0, 4)
	seen := map[string]struct{}{}
	hostsRequested := false
	for _, value := range strings.Split(raw, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, nil, false, false
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		if value == searchResourceManagedHost {
			hostsRequested = true
			requested = append(requested, value)
			continue
		}
		resourceType := biz.SearchResourceType(value)
		if !resourceType.Valid() {
			return nil, nil, false, false
		}
		requested = append(requested, value)
		projectTypes = append(projectTypes, resourceType)
	}
	if len(requested) == 0 {
		return nil, nil, false, false
	}
	return requested, projectTypes, hostsRequested, true
}

func (s *HTTP) organizationOverview(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if s.overviewDeployments == nil {
		httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "overview_unavailable")
		return
	}
	projects, err := s.useCase.ListProjects(r.Context(), principal)
	if writeError(w, r, err) {
		return
	}
	sort.SliceStable(projects, func(left, right int) bool { return projects[left].CreatedAt.After(projects[right].CreatedAt) })
	overview := organizationOverview{GeneratedAt: s.now().UTC(), ProjectCount: len(projects), ProjectsIncluded: len(projects)}
	if len(projects) > organizationOverviewProjectLimit {
		overview.ProjectsIncluded, overview.Truncated = organizationOverviewProjectLimit, true
		projects = projects[:organizationOverviewProjectLimit]
	}
	for _, project := range projects {
		applications, listErr := s.useCase.ListApplications(r.Context(), principal, project.ID)
		if writeError(w, r, listErr) {
			return
		}
		targets, listErr := s.useCase.ListRuntimeTargets(r.Context(), principal, project.ID)
		if writeError(w, r, listErr) {
			return
		}
		deployments, listErr := s.overviewDeployments.List(r.Context(), project.ID, "", "")
		if writeError(w, r, listErr) {
			return
		}
		summary := organizationProjectSummary{Project: project, ApplicationCount: len(applications), RuntimeTargetCount: len(targets), DeploymentCount: len(deployments)}
		for _, target := range targets {
			if target.Status == biz.RuntimeTargetStatusReady {
				overview.ReadyRuntimeTargetCount++
			}
		}
		for _, deployment := range deployments {
			switch deployment.Status {
			case deploymentbiz.StatusQueued, deploymentbiz.StatusPreparing, deploymentbiz.StatusDeploying, deploymentbiz.StatusCommitting, deploymentbiz.StatusCanceling:
				summary.ActiveDeploymentCount++
			case deploymentbiz.StatusFailed:
				summary.FailedDeploymentCount++
			case deploymentbiz.StatusSucceeded:
				overview.SuccessfulDeploymentCount++
			}
		}
		overview.ApplicationCount += summary.ApplicationCount
		overview.RuntimeTargetCount += summary.RuntimeTargetCount
		overview.DeploymentCount += summary.DeploymentCount
		overview.ActiveDeploymentCount += summary.ActiveDeploymentCount
		overview.FailedDeploymentCount += summary.FailedDeploymentCount
		overview.Projects = append(overview.Projects, summary)
		overview.RecentDeployments = append(overview.RecentDeployments, deployments...)
	}
	sort.SliceStable(overview.RecentDeployments, func(left, right int) bool {
		return overview.RecentDeployments[left].UpdatedAt.After(overview.RecentDeployments[right].UpdatedAt)
	})
	if len(overview.RecentDeployments) > organizationOverviewRecentDeploymentLimit {
		overview.RecentDeployments = overview.RecentDeployments[:organizationOverviewRecentDeploymentLimit]
	}
	if principal.Require(security.PermissionManagedHostRead) == nil && s.overviewHosts != nil {
		hosts, listErr := s.overviewHosts.List(r.Context(), principal.OrganizationID)
		if writeError(w, r, listErr) {
			return
		}
		overview.ManagedHostsAvailable, overview.ManagedHostCount = true, len(hosts)
		for _, host := range hosts {
			if host.Status == managedhostbiz.StatusOnline {
				overview.OnlineManagedHostCount++
			}
			if host.Status == managedhostbiz.StatusOffline {
				overview.OfflineManagedHostCount++
			}
		}
	}
	if principal.Require(security.PermissionRuntimeInventoryRead) == nil && s.overviewContainers != nil {
		projectIDs := make([]string, len(projects))
		for index := range projects {
			projectIDs[index] = projects[index].ID
		}
		summary, listErr := s.overviewContainers.SummarizeProjects(r.Context(), principal.OrganizationID, projectIDs)
		if writeError(w, r, listErr) {
			return
		}
		overview.ContainersAvailable, overview.ContainerSummary = true, summary
	}
	httpx.JSON(w, http.StatusOK, organizationOverviewResponseFromDomain(overview))
}

func (s *HTTP) application(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID, applicationID string,
) {
	if r.Method != http.MethodDelete {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	completed, err := s.useCase.DeleteApplication(
		r.Context(), principal, projectID, applicationID,
		httpx.RequestIDFromContext(r.Context()),
	)
	writeRetirementResponse(w, r, completed, err)
}

func (s *HTTP) environment(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID, environmentID string,
) {
	if r.Method != http.MethodDelete {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	completed, err := s.useCase.DeleteEnvironment(
		r.Context(), principal, projectID, environmentID,
		httpx.RequestIDFromContext(r.Context()),
	)
	writeRetirementResponse(w, r, completed, err)
}

func writeRetirementResponse(
	w http.ResponseWriter,
	r *http.Request,
	completed bool,
	err error,
) {
	if writeError(w, r, err) {
		return
	}
	if !completed {
		httpx.JSON(w, http.StatusAccepted, map[string]string{"status": "retiring"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) runtimeTarget(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID, targetID string,
) {
	if r.Method != http.MethodDelete {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	completed, err := s.useCase.DeleteRuntimeTarget(
		r.Context(), principal, projectID, targetID,
		httpx.RequestIDFromContext(r.Context()),
	)
	if writeError(w, r, err) {
		return
	}
	writeRetirementResponse(w, r, completed, nil)
}

func (s *HTTP) projectMembers(
	w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string,
) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.useCase.ListProjectMembers(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]projectMemberResponse, len(items))
		for i, item := range items {
			responses[i] = projectMemberResponseFromDomain(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": responses})
	case http.MethodPost:
		var request struct {
			Email string        `json:"email"`
			Role  security.Role `json:"role"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateProjectMember(
			r.Context(), principal, projectID, request.Email, request.Role,
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, projectMemberResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) projectMember(
	w http.ResponseWriter, r *http.Request, principal security.Principal, projectID, userID string,
) {
	switch r.Method {
	case http.MethodPatch:
		var request struct {
			Role            security.Role `json:"role"`
			ExpectedVersion uint64        `json:"expected_version"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		if request.ExpectedVersion == 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_expected_version")
			return
		}
		item, err := s.useCase.UpdateProjectMember(
			r.Context(), principal, projectID, userID, request.Role,
			request.ExpectedVersion, httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, projectMemberResponseFromDomain(item))
	case http.MethodDelete:
		expectedVersion, err := strconv.ParseUint(r.URL.Query().Get("expected_version"), 10, 64)
		if err != nil || expectedVersion == 0 {
			httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_expected_version")
			return
		}
		if err := s.useCase.DeleteProjectMember(
			r.Context(), principal, projectID, userID, expectedVersion,
			httpx.RequestIDFromContext(r.Context()),
		); writeError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) probeRuntimeTarget(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID, targetID string,
) {
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	item, err := s.useCase.ProbeRuntimeTarget(
		r.Context(), principal, projectID, targetID,
		httpx.RequestIDFromContext(r.Context()),
	)
	if writeError(w, r, err) {
		return
	}
	httpx.JSON(w, http.StatusOK, runtimeTargetResponseFromDomain(item))
}

func (s *HTTP) projects(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "projects")
		if !ok {
			return
		}
		items, err := s.useCase.ListProjects(r.Context(), principal)
		if writeError(w, r, err) {
			return
		}
		responses := make([]projectResponse, len(items))
		for i, item := range items {
			responses[i] = projectResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, responses, func(item projectResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Name string `json:"name"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateProject(
			r.Context(), principal, request.Name, httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, projectResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) applications(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID string,
) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "product_applications")
		if !ok {
			return
		}
		items, err := s.useCase.ListApplications(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]applicationResponse, len(items))
		for i, item := range items {
			responses[i] = applicationResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, responses, func(item applicationResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Name       string `json:"name"`
			TemplateID string `json:"template_id"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateApplicationFromTemplate(
			r.Context(), principal, projectID, request.Name, request.TemplateID,
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, applicationResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) templates(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.useCase.ListTemplates(r.Context(), principal)
		if writeError(w, r, err) {
			return
		}
		responses := make([]templateResponse, len(items))
		for i, item := range items {
			responses[i] = templateResponseFromDomain(item)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"items": responses})
	case http.MethodPost:
		var request templateMutationRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateTemplate(
			r.Context(), principal, request.domain(request.ID),
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, templateResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) template(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	templateID string,
) {
	switch r.Method {
	case http.MethodGet:
		item, err := s.useCase.GetTemplate(r.Context(), principal, templateID)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, templateResponseFromDomain(item))
	case http.MethodPatch:
		var request templateMutationRequest
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.UpdateTemplate(
			r.Context(), principal, templateID, request.domain(templateID),
			request.ExpectedVersion, httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusOK, templateResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) releases(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID, applicationID string,
) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "releases")
		if !ok {
			return
		}
		items, err := s.useCase.ListReleases(r.Context(), principal, projectID, applicationID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]releaseResponse, len(items))
		for i, item := range items {
			responses[i] = releaseResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, responses, func(item releaseResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Image                string             `json:"image"`
			RegistryCredentialID string             `json:"registry_credential_id"`
			RuntimeSpec          runtimeSpecPayload `json:"runtime_spec"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateReleaseWithRuntimeSpec(
			r.Context(), principal, projectID, applicationID, request.Image,
			request.RegistryCredentialID,
			request.RuntimeSpec.domain(),
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, releaseResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) registryCredentials(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID string,
) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "registry_credentials")
		if !ok {
			return
		}
		items, err := s.useCase.ListRegistryCredentials(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]registryCredentialResponse, len(items))
		for i, item := range items {
			responses[i] = registryCredentialResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, responses, func(item registryCredentialResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Name               string            `json:"name"`
			Server             string            `json:"server"`
			AuthenticationMode registryauth.Mode `json:"authentication_mode"`
			Username           string            `json:"username"`
			PasswordRef        string            `json:"password_ref"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateRegistryCredential(
			r.Context(), principal, projectID,
			request.Name, request.Server, request.AuthenticationMode,
			request.Username, request.PasswordRef,
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, registryCredentialResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) runtimeTargets(
	w http.ResponseWriter,
	r *http.Request,
	principal security.Principal,
	projectID string,
) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "runtime_targets")
		if !ok {
			return
		}
		items, err := s.useCase.ListRuntimeTargets(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]runtimeTargetResponse, len(items))
		for i, item := range items {
			responses[i] = runtimeTargetResponseFromDomain(item)
		}
		httpx.WriteListPage(w, page, responses, func(item runtimeTargetResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Name           string             `json:"name"`
			ManagedHostID  string             `json:"managed_host_id"`
			ConnectionMode runtimeaccess.Mode `json:"connection_mode"`
			Endpoint       string             `json:"endpoint"`
			TLSServerName  string             `json:"tls_server_name"`
			CredentialRef  string             `json:"credential_ref"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateRuntimeTarget(
			r.Context(), principal, projectID,
			request.Name, request.ManagedHostID, request.ConnectionMode,
			request.Endpoint, request.TLSServerName, request.CredentialRef,
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, runtimeTargetResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) environments(w http.ResponseWriter, r *http.Request, principal security.Principal, projectID string) {
	switch r.Method {
	case http.MethodGet:
		r, page, ok := httpx.ReadListPage(w, r, "environments")
		if !ok {
			return
		}
		items, err := s.useCase.ListEnvironments(r.Context(), principal, projectID)
		if writeError(w, r, err) {
			return
		}
		responses := make([]environmentResponse, 0, len(items))
		app := r.URL.Query().Get("application_id")
		for _, item := range items {
			if app == "" || item.ApplicationID == app {
				responses = append(responses, environmentResponseFromDomain(item))
			}
		}
		httpx.WriteListPage(w, page, responses, func(item environmentResponse) string { return item.ID })
	case http.MethodPost:
		var request struct {
			Name          string            `json:"name"`
			ApplicationID string            `json:"application_id"`
			Stage         string            `json:"stage"`
			Variables     map[string]string `json:"variables"`
		}
		if !httpx.DecodeRequest(w, r, &request) {
			return
		}
		item, err := s.useCase.CreateEnvironmentWithVariables(
			r.Context(), principal, projectID, request.ApplicationID, request.Name, request.Stage, request.Variables,
			httpx.RequestIDFromContext(r.Context()),
		)
		if writeError(w, r, err) {
			return
		}
		httpx.JSON(w, http.StatusCreated, environmentResponseFromDomain(item))
	default:
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (s *HTTP) auditEvents(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	filter, limit, errorCode := parseAuditFilter(r, true)
	if errorCode != "" {
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, errorCode)
		return
	}
	items, err := s.useCase.ListAuditEvents(r.Context(), principal, filter)
	if writeError(w, r, err) {
		return
	}
	var nextCursor string
	if int64(len(items)) > limit {
		items = items[:limit]
		nextCursor, err = encodeAuditCursor(items[len(items)-1])
		if err != nil {
			httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
			return
		}
	}
	responses := make([]auditResponse, len(items))
	for i, item := range items {
		responses[i] = auditResponseFromDomain(item)
	}
	httpx.JSON(w, http.StatusOK, struct {
		Items      []auditResponse `json:"items"`
		NextCursor string          `json:"next_cursor,omitempty"`
	}{Items: responses, NextCursor: nextCursor})
}

func (s *HTTP) auditEventsExport(w http.ResponseWriter, r *http.Request, principal security.Principal) {
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	filter, _, errorCode := parseAuditFilter(r, false)
	if errorCode != "" {
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, errorCode)
		return
	}
	items, err := s.useCase.ExportAuditEvents(r.Context(), principal, filter, httpx.RequestIDFromContext(r.Context()))
	if errors.Is(err, biz.ErrAuditExportTooLarge) {
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "audit_export_too_large")
		return
	}
	if writeError(w, r, err) {
		return
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	for _, item := range items {
		if err := encoder.Encode(auditResponseFromDomain(item)); err != nil {
			httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="owndock-audit-events.ndjson"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(output.Bytes())
}

func parseAuditFilter(r *http.Request, paginated bool) (sharedaudit.Filter, int64, string) {
	query := r.URL.Query()
	allowed := map[string]struct{}{
		"project_id": {}, "actor_id": {}, "action": {}, "resource_type": {},
		"resource_id": {}, "request_id": {}, "from": {}, "to": {},
	}
	if paginated {
		allowed["cursor"] = struct{}{}
		allowed["limit"] = struct{}{}
	}
	for key, values := range query {
		if _, ok := allowed[key]; !ok || len(values) != 1 {
			return sharedaudit.Filter{}, 0, "invalid_audit_query"
		}
	}
	var limit int64 = 50
	if rawLimit := query.Get("limit"); rawLimit != "" {
		parsed, err := strconv.ParseInt(rawLimit, 10, 64)
		if err != nil || parsed < 1 || parsed > 100 {
			return sharedaudit.Filter{}, 0, "invalid_limit"
		}
		limit = parsed
	}
	filter := sharedaudit.Filter{
		ProjectID: strings.TrimSpace(query.Get("project_id")), ResourceID: strings.TrimSpace(query.Get("resource_id")),
		ActorID: strings.TrimSpace(query.Get("actor_id")), Action: strings.TrimSpace(query.Get("action")),
		ResourceType: strings.TrimSpace(query.Get("resource_type")), RequestID: strings.TrimSpace(query.Get("request_id")),
		Limit: limit + 1,
	}
	for _, value := range []string{filter.ProjectID, filter.ActorID, filter.Action, filter.ResourceType, filter.ResourceID, filter.RequestID} {
		if len(value) > 256 {
			return sharedaudit.Filter{}, 0, "invalid_audit_query"
		}
	}
	if rawFrom := strings.TrimSpace(query.Get("from")); rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return sharedaudit.Filter{}, 0, "invalid_audit_query"
		}
		parsed = parsed.UTC()
		filter.From = &parsed
	}
	if rawTo := strings.TrimSpace(query.Get("to")); rawTo != "" {
		parsed, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			return sharedaudit.Filter{}, 0, "invalid_audit_query"
		}
		parsed = parsed.UTC()
		filter.To = &parsed
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return sharedaudit.Filter{}, 0, "invalid_audit_query"
	}
	if rawCursor := strings.TrimSpace(query.Get("cursor")); rawCursor != "" {
		cursor, err := decodeAuditCursor(rawCursor)
		if err != nil {
			return sharedaudit.Filter{}, 0, "invalid_audit_cursor"
		}
		filter.Before = &cursor
	}
	return filter, limit, ""
}

type auditCursorPayload struct {
	Version   int       `json:"v"`
	CreatedAt time.Time `json:"created_at"`
	ID        string    `json:"id"`
}

func encodeAuditCursor(event sharedaudit.Event) (string, error) {
	payload, err := json.Marshal(auditCursorPayload{Version: 1, CreatedAt: event.CreatedAt.UTC(), ID: event.ID})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func decodeAuditCursor(raw string) (sharedaudit.Cursor, error) {
	if len(raw) > 1024 {
		return sharedaudit.Cursor{}, errors.New("audit cursor is too long")
	}
	payload, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return sharedaudit.Cursor{}, err
	}
	var decoded auditCursorPayload
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return sharedaudit.Cursor{}, err
	}
	if decoded.Version != 1 || decoded.CreatedAt.IsZero() || strings.TrimSpace(decoded.ID) == "" || len(decoded.ID) > 256 {
		return sharedaudit.Cursor{}, errors.New("invalid audit cursor payload")
	}
	return sharedaudit.Cursor{CreatedAt: decoded.CreatedAt.UTC(), ID: decoded.ID}, nil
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
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
	case errors.Is(err, biz.ErrSharedEnvironment):
		httpx.ErrorRequest(w, r, http.StatusConflict, "shared_environment")
	case errors.Is(err, biz.ErrDuplicateName):
		httpx.ErrorRequest(w, r, http.StatusConflict, "name_conflict")
	case errors.Is(err, biz.ErrDuplicateRelease):
		httpx.ErrorRequest(w, r, http.StatusConflict, "release_conflict")
	case errors.Is(err, biz.ErrProjectMemberConflict):
		httpx.ErrorRequest(w, r, http.StatusConflict, "project_member_conflict")
	case errors.Is(err, biz.ErrCannotModifySelf):
		httpx.ErrorRequest(w, r, http.StatusConflict, "cannot_modify_self")
	case errors.Is(err, biz.ErrInvalidProjectMember):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_project_member")
	case errors.Is(err, biz.ErrTemplateConflict):
		httpx.ErrorRequest(w, r, http.StatusConflict, "template_conflict")
	case errors.Is(err, biz.ErrInvalidTemplate):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_template")
	case errors.Is(err, biz.ErrInvalidImage):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_image")
	case errors.Is(err, biz.ErrInvalidRuntimeTarget):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_runtime_target")
	case errors.Is(err, biz.ErrManagedHostNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "managed_host_not_found")
	case errors.Is(err, biz.ErrRuntimeTargetHostMismatch):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "runtime_target_host_mismatch")
	case errors.Is(err, biz.ErrRuntimeTargetProbeUnavailable):
		httpx.ErrorRequest(w, r, http.StatusConflict, "runtime_target_probe_unavailable")
	case errors.Is(err, biz.ErrRuntimeTargetRetirementUnavailable):
		httpx.ErrorRequest(w, r, http.StatusConflict, "runtime_target_retirement_unavailable")
	case errors.Is(err, biz.ErrInvalidRegistry):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_registry_credential")
	case errors.Is(err, biz.ErrInvalidRuntimeSpec):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_runtime_spec")
	case errors.Is(err, biz.ErrInvalidName):
		httpx.ErrorRequest(w, r, http.StatusUnprocessableEntity, "invalid_name")
	case errors.Is(err, biz.ErrInvalidSearch):
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}

type projectResponse struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Name           string    `json:"name"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

type organizationOverviewTotalsResponse struct {
	Projects                int   `json:"projects"`
	Applications            int   `json:"applications"`
	RuntimeTargets          int   `json:"runtime_targets"`
	ReadyRuntimeTargets     int   `json:"ready_runtime_targets"`
	Deployments             int   `json:"deployments"`
	ActiveDeployments       int   `json:"active_deployments"`
	SuccessfulDeployments   int   `json:"successful_deployments"`
	FailedDeployments       int   `json:"failed_deployments"`
	ManagedHostsAvailable   bool  `json:"managed_hosts_available"`
	ManagedHosts            int   `json:"managed_hosts"`
	OnlineManagedHosts      int   `json:"online_managed_hosts"`
	OfflineManagedHosts     int   `json:"offline_managed_hosts"`
	ContainersAvailable     bool  `json:"containers_available"`
	Containers              int64 `json:"containers"`
	RunningContainers       int64 `json:"running_containers"`
	RestartingContainers    int64 `json:"restarting_containers"`
	ExitedContainers        int64 `json:"exited_containers"`
	HealthyContainers       int64 `json:"healthy_containers"`
	UnhealthyContainers     int64 `json:"unhealthy_containers"`
	StartingContainers      int64 `json:"starting_containers"`
	NoHealthcheckContainers int64 `json:"containers_without_healthcheck"`
}

type organizationOverviewProjectResponse struct {
	Project           projectResponse `json:"project"`
	Applications      int             `json:"applications"`
	RuntimeTargets    int             `json:"runtime_targets"`
	Deployments       int             `json:"deployments"`
	ActiveDeployments int             `json:"active_deployments"`
	FailedDeployments int             `json:"failed_deployments"`
}

type organizationOverviewDeploymentResponse struct {
	ID              string    `json:"id"`
	ProjectID       string    `json:"project_id"`
	ApplicationID   string    `json:"application_id"`
	EnvironmentID   string    `json:"environment_id"`
	RuntimeTargetID string    `json:"runtime_target_id"`
	ReleaseID       string    `json:"release_id"`
	Status          string    `json:"status"`
	Operation       string    `json:"operation"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type organizationOverviewResponse struct {
	GeneratedAt       time.Time                                `json:"generated_at"`
	ProjectsIncluded  int                                      `json:"projects_included"`
	Truncated         bool                                     `json:"truncated"`
	Totals            organizationOverviewTotalsResponse       `json:"totals"`
	Projects          []organizationOverviewProjectResponse    `json:"projects"`
	RecentDeployments []organizationOverviewDeploymentResponse `json:"recent_deployments"`
}

type organizationSearchItemResponse struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	ProjectID   string `json:"project_id,omitempty"`
	ProjectName string `json:"project_name,omitempty"`
	Status      string `json:"status,omitempty"`
}

type organizationSearchResponse struct {
	Query     string                           `json:"query"`
	Types     []string                         `json:"types"`
	Items     []organizationSearchItemResponse `json:"items"`
	Truncated bool                             `json:"truncated"`
}

func organizationOverviewResponseFromDomain(item organizationOverview) organizationOverviewResponse {
	response := organizationOverviewResponse{
		GeneratedAt: item.GeneratedAt, ProjectsIncluded: item.ProjectsIncluded,
		Truncated: item.Truncated,
		Totals: organizationOverviewTotalsResponse{
			Projects: item.ProjectCount, Applications: item.ApplicationCount,
			RuntimeTargets:          item.RuntimeTargetCount,
			ReadyRuntimeTargets:     item.ReadyRuntimeTargetCount,
			Deployments:             item.DeploymentCount,
			ActiveDeployments:       item.ActiveDeploymentCount,
			SuccessfulDeployments:   item.SuccessfulDeploymentCount,
			FailedDeployments:       item.FailedDeploymentCount,
			ManagedHostsAvailable:   item.ManagedHostsAvailable,
			ManagedHosts:            item.ManagedHostCount,
			OnlineManagedHosts:      item.OnlineManagedHostCount,
			OfflineManagedHosts:     item.OfflineManagedHostCount,
			ContainersAvailable:     item.ContainersAvailable,
			Containers:              item.ContainerSummary.Present,
			RunningContainers:       item.ContainerSummary.Running,
			RestartingContainers:    item.ContainerSummary.Restarting,
			ExitedContainers:        item.ContainerSummary.Exited,
			HealthyContainers:       item.ContainerSummary.Healthy,
			UnhealthyContainers:     item.ContainerSummary.Unhealthy,
			StartingContainers:      item.ContainerSummary.Starting,
			NoHealthcheckContainers: item.ContainerSummary.NoHealthcheck,
		},
		Projects:          make([]organizationOverviewProjectResponse, len(item.Projects)),
		RecentDeployments: make([]organizationOverviewDeploymentResponse, len(item.RecentDeployments)),
	}
	for index, summary := range item.Projects {
		response.Projects[index] = organizationOverviewProjectResponse{
			Project:           projectResponseFromDomain(summary.Project),
			Applications:      summary.ApplicationCount,
			RuntimeTargets:    summary.RuntimeTargetCount,
			Deployments:       summary.DeploymentCount,
			ActiveDeployments: summary.ActiveDeploymentCount,
			FailedDeployments: summary.FailedDeploymentCount,
		}
	}
	for index, deployment := range item.RecentDeployments {
		response.RecentDeployments[index] = organizationOverviewDeploymentResponse{
			ID: deployment.ID, ProjectID: deployment.ProjectID,
			ApplicationID:   deployment.ApplicationID,
			EnvironmentID:   deployment.EnvironmentID,
			RuntimeTargetID: deployment.RuntimeTargetID, ReleaseID: deployment.ReleaseID,
			Status: string(deployment.Status), Operation: string(deployment.Operation),
			CreatedAt: deployment.CreatedAt, UpdatedAt: deployment.UpdatedAt,
		}
	}
	return response
}

type projectMemberResponse struct {
	ProjectID string        `json:"project_id"`
	UserID    string        `json:"user_id"`
	Email     string        `json:"email"`
	Role      security.Role `json:"role"`
	Version   uint64        `json:"version"`
	CreatedBy string        `json:"created_by"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedBy string        `json:"updated_by"`
	UpdatedAt time.Time     `json:"updated_at"`
}

func projectMemberResponseFromDomain(item biz.ProjectMember) projectMemberResponse {
	return projectMemberResponse{
		ProjectID: item.ProjectID, UserID: item.UserID, Email: item.Email,
		Role: item.Role, Version: item.Version,
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt,
		UpdatedBy: item.UpdatedBy, UpdatedAt: item.UpdatedAt,
	}
}

func projectResponseFromDomain(item biz.Project) projectResponse {
	return projectResponse{
		ID: item.ID, OrganizationID: item.OrganizationID, Name: item.Name,
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type applicationResponse struct {
	ID               string                               `json:"id"`
	ProjectID        string                               `json:"project_id"`
	Name             string                               `json:"name"`
	TemplateSnapshot *applicationTemplateSnapshotResponse `json:"template_snapshot,omitempty"`
	CreatedBy        string                               `json:"created_by"`
	CreatedAt        time.Time                            `json:"created_at"`
}

func applicationResponseFromDomain(item biz.Application) applicationResponse {
	return applicationResponse{
		ID: item.ID, ProjectID: item.ProjectID, Name: item.Name,
		TemplateSnapshot: applicationTemplateSnapshotResponseFromDomain(
			item.TemplateSnapshot,
		),
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type localizedTextResponse struct {
	English           string `json:"en-US"`
	SimplifiedChinese string `json:"zh-CN"`
}

type templatePresetResponse struct {
	DockerfilePath string             `json:"dockerfile_path"`
	ContextPath    string             `json:"context_path"`
	RuntimeSpec    runtimeSpecPayload `json:"runtime_spec"`
}

type templateResponse struct {
	ID          string                 `json:"id"`
	Version     uint64                 `json:"version"`
	Source      string                 `json:"source"`
	Name        localizedTextResponse  `json:"name"`
	Description localizedTextResponse  `json:"description"`
	Preset      templatePresetResponse `json:"preset"`
}

func templateResponseFromDomain(item biz.Template) templateResponse {
	source := "custom"
	if item.BuiltIn {
		source = "built_in"
	}
	return templateResponse{
		ID: item.ID, Version: item.Version, Source: source,
		Name: localizedTextResponse{
			English:           item.Name.English,
			SimplifiedChinese: item.Name.SimplifiedChinese,
		},
		Description: localizedTextResponse{
			English:           item.Description.English,
			SimplifiedChinese: item.Description.SimplifiedChinese,
		},
		Preset: templatePresetResponse{
			DockerfilePath: item.Preset.DockerfilePath,
			ContextPath:    item.Preset.ContextPath,
			RuntimeSpec:    runtimeSpecPayloadFromDomain(item.Preset.RuntimeSpec),
		},
	}
}

type templateMutationRequest struct {
	ID              string                 `json:"id"`
	ExpectedVersion uint64                 `json:"expected_version"`
	Name            localizedTextResponse  `json:"name"`
	Description     localizedTextResponse  `json:"description"`
	Preset          templatePresetResponse `json:"preset"`
}

func (r templateMutationRequest) domain(id string) biz.Template {
	return biz.Template{
		ID: id,
		Name: biz.LocalizedText{
			English: r.Name.English, SimplifiedChinese: r.Name.SimplifiedChinese,
		},
		Description: biz.LocalizedText{
			English:           r.Description.English,
			SimplifiedChinese: r.Description.SimplifiedChinese,
		},
		Preset: biz.TemplatePreset{
			DockerfilePath: r.Preset.DockerfilePath,
			ContextPath:    r.Preset.ContextPath,
			RuntimeSpec:    r.Preset.RuntimeSpec.domain(),
		},
	}
}

type applicationTemplateSnapshotResponse struct {
	TemplateID      string             `json:"template_id"`
	TemplateVersion uint64             `json:"template_version"`
	DockerfilePath  string             `json:"dockerfile_path"`
	ContextPath     string             `json:"context_path"`
	RuntimeSpec     runtimeSpecPayload `json:"runtime_spec"`
}

func applicationTemplateSnapshotResponseFromDomain(
	item *biz.ApplicationTemplateSnapshot,
) *applicationTemplateSnapshotResponse {
	if item == nil {
		return nil
	}
	return &applicationTemplateSnapshotResponse{
		TemplateID: item.TemplateID, TemplateVersion: item.TemplateVersion,
		DockerfilePath: item.DockerfilePath, ContextPath: item.ContextPath,
		RuntimeSpec: runtimeSpecPayloadFromDomain(item.RuntimeSpec),
	}
}

type releaseResponse struct {
	ID                   string             `json:"id"`
	ProjectID            string             `json:"project_id"`
	ApplicationID        string             `json:"application_id"`
	ImageDigest          string             `json:"image_digest"`
	RegistryCredentialID string             `json:"registry_credential_id,omitempty"`
	SourceArtifactID     string             `json:"source_artifact_id,omitempty"`
	RuntimeSpec          runtimeSpecPayload `json:"runtime_spec"`
	CreatedBy            string             `json:"created_by"`
	CreatedAt            time.Time          `json:"created_at"`
}

func releaseResponseFromDomain(item biz.Release) releaseResponse {
	return releaseResponse{
		ID: item.ID, ProjectID: item.ProjectID, ApplicationID: item.ApplicationID,
		ImageDigest: item.ImageDigest, RegistryCredentialID: item.RegistryCredentialID,
		SourceArtifactID: item.SourceArtifactID,
		RuntimeSpec:      runtimeSpecPayloadFromDomain(item.RuntimeSpec),
		CreatedBy:        item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type registryCredentialResponse struct {
	ID                 string            `json:"id"`
	ProjectID          string            `json:"project_id"`
	Name               string            `json:"name"`
	Server             string            `json:"server"`
	AuthenticationMode registryauth.Mode `json:"authentication_mode"`
	Username           string            `json:"username,omitempty"`
	PasswordConfigured bool              `json:"password_configured"`
	CreatedBy          string            `json:"created_by"`
	CreatedAt          time.Time         `json:"created_at"`
}

func registryCredentialResponseFromDomain(item biz.RegistryCredential) registryCredentialResponse {
	return registryCredentialResponse{
		ID: item.ID, ProjectID: item.ProjectID, Name: item.Name,
		Server: item.Server, AuthenticationMode: item.AuthenticationMode,
		Username: item.Username, PasswordConfigured: item.PasswordRef != "",
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type runtimeTargetResponse struct {
	ID                   string                  `json:"id"`
	ProjectID            string                  `json:"project_id"`
	Name                 string                  `json:"name"`
	ManagedHostID        string                  `json:"managed_host_id"`
	ConnectionMode       runtimeaccess.Mode      `json:"connection_mode"`
	Endpoint             string                  `json:"endpoint,omitempty"`
	TLSServerName        string                  `json:"tls_server_name,omitempty"`
	CredentialConfigured bool                    `json:"credential_configured"`
	Status               biz.RuntimeTargetStatus `json:"status"`
	LastProbedAt         *time.Time              `json:"last_probed_at,omitempty"`
	CreatedBy            string                  `json:"created_by"`
	CreatedAt            time.Time               `json:"created_at"`
}

type environmentResponse struct {
	ApplicationID string    `json:"application_id"`
	LegacyShared  bool      `json:"legacy_shared,omitempty"`
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	Name          string    `json:"name"`
	Stage         string    `json:"stage"`
	VariableKeys  []string  `json:"variable_keys"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

func environmentResponseFromDomain(item biz.Environment) environmentResponse {
	variableKeys := make([]string, 0, len(item.Variables))
	for name := range item.Variables {
		variableKeys = append(variableKeys, name)
	}
	sort.Strings(variableKeys)
	return environmentResponse{ApplicationID: item.ApplicationID, LegacyShared: item.LegacyShared,
		ID: item.ID, ProjectID: item.ProjectID, Name: item.Name, Stage: item.Stage,
		VariableKeys: variableKeys,
		CreatedBy:    item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type runtimeSpecPayload struct {
	Ports           []runtimePortPayload `json:"ports"`
	EnvironmentKeys []string             `json:"environment_keys"`
	Resources       resourcePayload      `json:"resources"`
	HealthCheck     *healthCheckPayload  `json:"health_check,omitempty"`
}

type runtimePortPayload struct {
	Name          string `json:"name"`
	ContainerPort uint16 `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type resourcePayload struct {
	CPUMilli    int64 `json:"cpu_milli"`
	MemoryBytes int64 `json:"memory_bytes"`
}

type healthCheckPayload struct {
	Command            []string `json:"command"`
	IntervalSeconds    int      `json:"interval_seconds"`
	TimeoutSeconds     int      `json:"timeout_seconds"`
	Retries            int      `json:"retries"`
	StartPeriodSeconds int      `json:"start_period_seconds"`
}

func (p runtimeSpecPayload) domain() runtimespec.Spec {
	ports := make([]runtimespec.Port, len(p.Ports))
	for i, port := range p.Ports {
		ports[i] = runtimespec.Port{
			Name: port.Name, ContainerPort: port.ContainerPort, Protocol: port.Protocol,
		}
	}
	spec := runtimespec.Spec{
		Ports: ports, EnvironmentKeys: p.EnvironmentKeys,
		Resources: runtimespec.Resources{
			CPUMilli: p.Resources.CPUMilli, MemoryBytes: p.Resources.MemoryBytes,
		},
	}
	if p.HealthCheck != nil {
		spec.HealthCheck = &runtimespec.HealthCheck{
			Command:            p.HealthCheck.Command,
			IntervalSeconds:    p.HealthCheck.IntervalSeconds,
			TimeoutSeconds:     p.HealthCheck.TimeoutSeconds,
			Retries:            p.HealthCheck.Retries,
			StartPeriodSeconds: p.HealthCheck.StartPeriodSeconds,
		}
	}
	return spec
}

func runtimeSpecPayloadFromDomain(spec runtimespec.Spec) runtimeSpecPayload {
	ports := make([]runtimePortPayload, len(spec.Ports))
	for i, port := range spec.Ports {
		ports[i] = runtimePortPayload{
			Name: port.Name, ContainerPort: port.ContainerPort, Protocol: port.Protocol,
		}
	}
	payload := runtimeSpecPayload{
		Ports: ports, EnvironmentKeys: append([]string{}, spec.EnvironmentKeys...),
		Resources: resourcePayload{
			CPUMilli: spec.Resources.CPUMilli, MemoryBytes: spec.Resources.MemoryBytes,
		},
	}
	if spec.HealthCheck != nil {
		payload.HealthCheck = &healthCheckPayload{
			Command:            spec.HealthCheck.Command,
			IntervalSeconds:    spec.HealthCheck.IntervalSeconds,
			TimeoutSeconds:     spec.HealthCheck.TimeoutSeconds,
			Retries:            spec.HealthCheck.Retries,
			StartPeriodSeconds: spec.HealthCheck.StartPeriodSeconds,
		}
	}
	return payload
}

func runtimeTargetResponseFromDomain(item biz.RuntimeTarget) runtimeTargetResponse {
	var lastProbedAt *time.Time
	if !item.LastProbedAt.IsZero() {
		value := item.LastProbedAt
		lastProbedAt = &value
	}
	return runtimeTargetResponse{
		ID: item.ID, ProjectID: item.ProjectID, Name: item.Name,
		ManagedHostID: item.ManagedHostID, ConnectionMode: item.ConnectionMode,
		Endpoint: item.Endpoint, TLSServerName: item.TLSServerName,
		CredentialConfigured: item.CredentialRef != "",
		Status:               item.Status, LastProbedAt: lastProbedAt,
		CreatedBy: item.CreatedBy, CreatedAt: item.CreatedAt,
	}
}

type auditResponse struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id,omitempty"`
	ActorID        string    `json:"actor_id"`
	Action         string    `json:"action"`
	ResourceType   string    `json:"resource_type"`
	ResourceID     string    `json:"resource_id"`
	RequestID      string    `json:"request_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

func auditResponseFromDomain(item sharedaudit.Event) auditResponse {
	return auditResponse{
		ID: item.ID, OrganizationID: item.OrganizationID, ProjectID: item.ProjectID,
		ActorID: item.ActorID, Action: item.Action, ResourceType: item.ResourceType,
		ResourceID: item.ResourceID, RequestID: item.RequestID, CreatedAt: item.CreatedAt,
	}
}
