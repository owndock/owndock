package service

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	applicationroutebiz "github.com/owndock/owndock/internal/modules/applicationroute/biz"
	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	logsbiz "github.com/owndock/owndock/internal/modules/logs/biz"
	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	runtimeinventorybiz "github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
)

const (
	correlatedLogLimit        = 20
	maximumServiceReleases    = 100
	maximumServiceDeployments = 100
	maximumRelatedResources   = 100
)

type ControlPlane interface {
	ListApplications(context.Context, security.Principal, string) ([]controlplanebiz.Application, error)
	ListReleases(context.Context, security.Principal, string, string) ([]controlplanebiz.Release, error)
	ListEnvironments(context.Context, security.Principal, string) ([]controlplanebiz.Environment, error)
	ListRuntimeTargets(context.Context, security.Principal, string) ([]controlplanebiz.RuntimeTarget, error)
}

type Deployments interface {
	ListFormal(context.Context, security.Principal, string, string, string) ([]deploymentbiz.Deployment, error)
}

type Routes interface {
	List(context.Context, security.Principal, string) ([]applicationroutebiz.ApplicationRoute, error)
}

type Inventory interface {
	ListProject(context.Context, security.Principal, string, runtimeinventorybiz.ViewQuery, string) (runtimeinventorybiz.StatePage, error)
}

type Metrics interface {
	Query(context.Context, security.Principal, []string, monitoringbiz.Query) (monitoringbiz.Result, error)
}

type Logs interface {
	Query(context.Context, security.Principal, []string, logsbiz.Query) (logsbiz.Result, error)
}

type HTTP struct {
	control         ControlPlane
	deployments     Deployments
	routes          Routes
	inventory       Inventory
	metrics         Metrics
	logs            Logs
	metricRetention time.Duration
	logRetention    time.Duration
	now             func() time.Time
}

func NewHTTP(control ControlPlane, deployments Deployments, routes Routes, inventory Inventory, metrics Metrics, logs Logs, metricRetention, logRetention time.Duration, now func() time.Time) (*HTTP, error) {
	if control == nil || deployments == nil || routes == nil || inventory == nil || metrics == nil || logs == nil || metricRetention <= 0 || logRetention <= 0 {
		return nil, errors.New("service overview is unavailable")
	}
	if now == nil {
		now = time.Now
	}
	return &HTTP{control: control, deployments: deployments, routes: routes, inventory: inventory, metrics: metrics, logs: logs, metricRetention: metricRetention, logRetention: logRetention, now: now}, nil
}

func (s *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := security.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, r, security.ErrUnauthenticated)
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) != 6 || segments[0] != "api" || segments[1] != "v1" || segments[2] != "projects" ||
		segments[3] == "" || segments[4] != "services" || segments[5] == "" {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	projectID, applicationID := segments[3], segments[5]
	query, err := parseQuery(r, projectID, applicationID, s.metricRetention, s.logRetention, s.now().UTC())
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_service_overview_query")
		return
	}
	item, err := s.aggregate(r.Context(), principal, projectID, applicationID, query, httpx.RequestIDFromContext(r.Context()))
	if writeError(w, r, err) {
		return
	}
	httpx.JSON(w, http.StatusOK, item)
}

type aggregateQuery struct {
	metrics monitoringbiz.Query
	logs    logsbiz.Query
}

func parseQuery(r *http.Request, projectID, applicationID string, metricRetention, logRetention time.Duration, now time.Time) (aggregateQuery, error) {
	values := r.URL.Query()
	for key := range values {
		if key != "from" && key != "to" && key != "step" && key != "environment_id" {
			return aggregateQuery{}, errors.New("unknown query")
		}
	}
	from, err := time.Parse(time.RFC3339, values.Get("from"))
	if err != nil {
		return aggregateQuery{}, err
	}
	to, err := time.Parse(time.RFC3339, values.Get("to"))
	if err != nil {
		return aggregateQuery{}, err
	}
	step, err := time.ParseDuration(values.Get("step"))
	if err != nil {
		return aggregateQuery{}, err
	}
	metrics := monitoringbiz.Query{From: from.UTC(), To: to.UTC(), Step: step, ProjectID: projectID, ApplicationID: applicationID, EnvironmentID: values.Get("environment_id")}
	logFrom := from.UTC()
	if minimum := to.UTC().Add(-logsbiz.MaximumRange); logFrom.Before(minimum) {
		logFrom = minimum
	}
	if minimum := now.Add(-logRetention); logFrom.Before(minimum) {
		logFrom = minimum
	}
	logs := logsbiz.Query{From: logFrom, To: to.UTC(), Limit: correlatedLogLimit, ProjectID: projectID, ApplicationID: applicationID, EnvironmentID: values.Get("environment_id")}
	if metrics.Validate(now, metricRetention) != nil || logs.Validate(now, logRetention) != nil {
		return aggregateQuery{}, errors.New("invalid query")
	}
	return aggregateQuery{metrics: metrics, logs: logs}, nil
}

func (s *HTTP) aggregate(ctx context.Context, principal security.Principal, projectID, applicationID string, query aggregateQuery, requestID string) (overviewResponse, error) {
	applications, err := s.control.ListApplications(ctx, principal, projectID)
	if err != nil {
		return overviewResponse{}, err
	}
	var application controlplanebiz.Application
	found := false
	for _, candidate := range applications {
		if candidate.ID == applicationID {
			application, found = candidate, true
			break
		}
	}
	if !found {
		return overviewResponse{}, controlplanebiz.ErrNotFound
	}
	releases, err := s.control.ListReleases(ctx, principal, projectID, applicationID)
	if err != nil {
		return overviewResponse{}, err
	}
	environments, err := s.control.ListEnvironments(ctx, principal, projectID)
	if err != nil {
		return overviewResponse{}, err
	}
	targets, err := s.control.ListRuntimeTargets(ctx, principal, projectID)
	if err != nil {
		return overviewResponse{}, err
	}
	deployments, err := s.deployments.ListFormal(ctx, principal, projectID, applicationID, query.metrics.EnvironmentID)
	if err != nil {
		return overviewResponse{}, err
	}
	routes, err := s.routes.List(ctx, principal, projectID)
	if err != nil {
		return overviewResponse{}, err
	}
	inventory, err := s.inventory.ListProject(ctx, principal, projectID, runtimeinventorybiz.ViewQuery{Kind: runtimeinventorybiz.KindContainer, Limit: runtimeinventorybiz.MaximumPageSize}, requestID)
	if err != nil {
		return overviewResponse{}, err
	}
	metrics, err := s.metrics.Query(ctx, principal, []string{projectID}, query.metrics)
	if err != nil {
		return overviewResponse{}, err
	}
	logs, err := s.logs.Query(ctx, principal, []string{projectID}, query.logs)
	if err != nil {
		return overviewResponse{}, err
	}
	return responseFromDomain(application, releases, environments, targets, deployments, routes, inventory, metrics, logs, query, s.now().UTC()), nil
}

type applicationResponse struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}
type releaseResponse struct {
	ID          string    `json:"id"`
	ImageDigest string    `json:"image_digest"`
	CreatedAt   time.Time `json:"created_at"`
}
type environmentResponse struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Stage  string `json:"stage"`
	Status string `json:"status"`
}
type targetResponse struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	ManagedHostID string     `json:"managed_host_id"`
	Status        string     `json:"status"`
	LastProbedAt  *time.Time `json:"last_probed_at,omitempty"`
}
type deploymentResponse struct {
	ID              string    `json:"id"`
	ReleaseID       string    `json:"release_id"`
	EnvironmentID   string    `json:"environment_id"`
	RuntimeTargetID string    `json:"runtime_target_id"`
	Operation       string    `json:"operation"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}
type routeResponse struct {
	ID              string     `json:"id"`
	EnvironmentID   string     `json:"environment_id"`
	RuntimeTargetID string     `json:"runtime_target_id"`
	Hostname        string     `json:"hostname"`
	TLSMode         string     `json:"tls_mode"`
	Status          string     `json:"status"`
	FailureCode     string     `json:"failure_code,omitempty"`
	DeploymentID    string     `json:"deployment_id,omitempty"`
	ObservedAt      *time.Time `json:"observed_at,omitempty"`
}
type instanceResponse struct {
	RuntimeID       string    `json:"runtime_id"`
	Name            string    `json:"name"`
	DeploymentID    string    `json:"deployment_id"`
	RuntimeTargetID string    `json:"runtime_target_id"`
	ManagedHostID   string    `json:"managed_host_id"`
	State           string    `json:"state"`
	Health          string    `json:"health,omitempty"`
	ImageDigest     string    `json:"image_digest,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}
type pointResponse struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}
type seriesResponse struct {
	Metric          string          `json:"metric"`
	Unit            string          `json:"unit"`
	EnvironmentID   string          `json:"environment_id,omitempty"`
	ReleaseID       string          `json:"release_id,omitempty"`
	RuntimeTargetID string          `json:"runtime_target_id,omitempty"`
	InstanceID      string          `json:"instance_id,omitempty"`
	Points          []pointResponse `json:"points"`
}
type metricsResponse struct {
	Status             string           `json:"status"`
	AvailabilityReason string           `json:"availability_reason,omitempty"`
	Truncated          bool             `json:"truncated"`
	Series             []seriesResponse `json:"series"`
}
type logResponse struct {
	ID              string            `json:"id"`
	Timestamp       time.Time         `json:"timestamp"`
	Level           string            `json:"level,omitempty"`
	Message         string            `json:"message"`
	EnvironmentID   string            `json:"environment_id,omitempty"`
	RuntimeTargetID string            `json:"runtime_target_id,omitempty"`
	InstanceID      string            `json:"instance_id,omitempty"`
	DeploymentID    string            `json:"deployment_id,omitempty"`
	TraceID         string            `json:"trace_id,omitempty"`
	Fields          map[string]string `json:"fields"`
}
type logsResponse struct {
	Status             string        `json:"status"`
	AvailabilityReason string        `json:"availability_reason,omitempty"`
	From               time.Time     `json:"from"`
	To                 time.Time     `json:"to"`
	Truncated          bool          `json:"truncated"`
	Events             []logResponse `json:"events"`
}
type overviewResponse struct {
	GeneratedAt  time.Time             `json:"generated_at"`
	From         time.Time             `json:"from"`
	To           time.Time             `json:"to"`
	StepSeconds  int64                 `json:"step_seconds"`
	Application  applicationResponse   `json:"application"`
	Releases     []releaseResponse     `json:"releases"`
	Environments []environmentResponse `json:"environments"`
	Targets      []targetResponse      `json:"runtime_targets"`
	Deployments  []deploymentResponse  `json:"deployments"`
	Routes       []routeResponse       `json:"endpoints"`
	Instances    []instanceResponse    `json:"instances"`
	Metrics      metricsResponse       `json:"metrics"`
	Logs         logsResponse          `json:"logs"`
	Truncated    bool                  `json:"truncated"`
}

func responseFromDomain(application controlplanebiz.Application, releases []controlplanebiz.Release, environments []controlplanebiz.Environment, targets []controlplanebiz.RuntimeTarget, deployments []deploymentbiz.Deployment, routes []applicationroutebiz.ApplicationRoute, inventory runtimeinventorybiz.StatePage, metrics monitoringbiz.Result, logs logsbiz.Result, query aggregateQuery, generatedAt time.Time) overviewResponse {
	truncated := inventory.NextCursor != ""
	releaseOutput := make([]releaseResponse, len(releases))
	for index, item := range releases {
		releaseOutput[index] = releaseResponse{ID: item.ID, ImageDigest: item.ImageDigest, CreatedAt: item.CreatedAt}
	}
	sort.Slice(releaseOutput, func(i, j int) bool { return releaseOutput[i].CreatedAt.After(releaseOutput[j].CreatedAt) })
	if len(releaseOutput) > maximumServiceReleases {
		releaseOutput, truncated = releaseOutput[:maximumServiceReleases], true
	}
	environmentIDs, targetIDs := make(map[string]struct{}), make(map[string]struct{})
	for _, item := range deployments {
		environmentIDs[item.EnvironmentID] = struct{}{}
		targetIDs[item.RuntimeTargetID] = struct{}{}
	}
	for _, item := range routes {
		if item.ApplicationID == application.ID && (query.metrics.EnvironmentID == "" || item.EnvironmentID == query.metrics.EnvironmentID) {
			environmentIDs[item.EnvironmentID] = struct{}{}
			targetIDs[item.RuntimeTargetID] = struct{}{}
		}
	}
	environmentOutput := make([]environmentResponse, 0, len(environments))
	for _, item := range environments {
		if _, related := environmentIDs[item.ID]; item.ApplicationID != application.ID && !(item.ApplicationID == "" && related) {
			continue
		}
		environmentOutput = append(environmentOutput, environmentResponse{ID: item.ID, Name: item.Name, Stage: item.Stage, Status: string(item.Status)})
	}
	if len(environmentOutput) > maximumRelatedResources {
		environmentOutput, truncated = environmentOutput[:maximumRelatedResources], true
	}
	targetOutput := make([]targetResponse, 0, len(targets))
	for _, item := range targets {
		if _, related := targetIDs[item.ID]; !related {
			continue
		}
		var probed *time.Time
		if !item.LastProbedAt.IsZero() {
			value := item.LastProbedAt
			probed = &value
		}
		targetOutput = append(targetOutput, targetResponse{ID: item.ID, Name: item.Name, ManagedHostID: item.ManagedHostID, Status: string(item.Status), LastProbedAt: probed})
	}
	if len(targetOutput) > maximumRelatedResources {
		targetOutput, truncated = targetOutput[:maximumRelatedResources], true
	}
	deploymentOutput := make([]deploymentResponse, len(deployments))
	deploymentIDs := make(map[string]struct{}, len(deployments))
	for index, item := range deployments {
		deploymentIDs[item.ID] = struct{}{}
		deploymentOutput[index] = deploymentResponse{ID: item.ID, ReleaseID: item.ReleaseID, EnvironmentID: item.EnvironmentID, RuntimeTargetID: item.RuntimeTargetID, Operation: string(item.Operation), Status: string(item.Status), CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
	}
	sort.Slice(deploymentOutput, func(i, j int) bool { return deploymentOutput[i].CreatedAt.After(deploymentOutput[j].CreatedAt) })
	if len(deploymentOutput) > maximumServiceDeployments {
		deploymentOutput, truncated = deploymentOutput[:maximumServiceDeployments], true
		deploymentIDs = make(map[string]struct{}, len(deploymentOutput))
		for _, item := range deploymentOutput {
			deploymentIDs[item.ID] = struct{}{}
		}
	}
	routeOutput := make([]routeResponse, 0, len(routes))
	for _, item := range routes {
		if item.ApplicationID != application.ID || (query.metrics.EnvironmentID != "" && item.EnvironmentID != query.metrics.EnvironmentID) {
			continue
		}
		response := routeResponse{ID: item.ID, EnvironmentID: item.EnvironmentID, RuntimeTargetID: item.RuntimeTargetID, Hostname: item.Hostname, TLSMode: string(item.TLSMode), Status: string(item.Status), FailureCode: string(item.FailureCode)}
		if item.Observation != nil {
			response.DeploymentID = item.Observation.DeploymentID
			value := item.Observation.ObservedAt
			response.ObservedAt = &value
		}
		routeOutput = append(routeOutput, response)
	}
	instanceOutput := make([]instanceResponse, 0)
	for _, item := range inventory.Items {
		if item.Resource.Kind != runtimeinventorybiz.KindContainer || item.Resource.Container == nil {
			continue
		}
		if _, ok := deploymentIDs[item.Resource.DeploymentID]; !ok {
			continue
		}
		instanceOutput = append(instanceOutput, instanceResponse{RuntimeID: item.Resource.RuntimeID, Name: item.Resource.Name, DeploymentID: item.Resource.DeploymentID, RuntimeTargetID: item.Resource.RuntimeTargetID, ManagedHostID: item.Resource.ManagedHostID, State: item.Resource.Container.State, Health: item.Resource.Container.Health, ImageDigest: item.Resource.Container.ImageDigest, ObservedAt: item.Resource.ObservedAt})
	}
	seriesOutput := make([]seriesResponse, len(metrics.Series))
	for index, item := range metrics.Series {
		points := make([]pointResponse, len(item.Points))
		for pointIndex, point := range item.Points {
			points[pointIndex] = pointResponse{Timestamp: point.Timestamp, Value: point.Value}
		}
		seriesOutput[index] = seriesResponse{Metric: item.Metric, Unit: item.Unit, EnvironmentID: item.EnvironmentID, ReleaseID: item.ReleaseID, RuntimeTargetID: item.RuntimeTargetID, InstanceID: item.InstanceID, Points: points}
	}
	logOutput := make([]logResponse, len(logs.Events))
	for index, item := range logs.Events {
		fields := item.Fields
		if fields == nil {
			fields = map[string]string{}
		}
		logOutput[index] = logResponse{ID: item.ID, Timestamp: item.Timestamp, Level: item.Level, Message: item.Message, EnvironmentID: item.EnvironmentID, RuntimeTargetID: item.RuntimeTargetID, InstanceID: item.InstanceID, DeploymentID: item.DeploymentID, TraceID: item.TraceID, Fields: fields}
	}
	return overviewResponse{GeneratedAt: generatedAt, From: query.metrics.From, To: query.metrics.To, StepSeconds: int64(query.metrics.Step / time.Second), Application: applicationResponse{ID: application.ID, ProjectID: application.ProjectID, Name: application.Name, Status: string(application.Status), CreatedAt: application.CreatedAt}, Releases: releaseOutput, Environments: environmentOutput, Targets: targetOutput, Deployments: deploymentOutput, Routes: routeOutput, Instances: instanceOutput, Metrics: metricsResponse{Status: string(metrics.Status), AvailabilityReason: metrics.AvailabilityReason, Truncated: metrics.Truncated, Series: seriesOutput}, Logs: logsResponse{Status: string(logs.Status), AvailabilityReason: logs.AvailabilityReason, From: query.logs.From, To: query.logs.To, Truncated: logs.Truncated, Events: logOutput}, Truncated: truncated}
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
	case errors.Is(err, controlplanebiz.ErrNotFound):
		httpx.ErrorRequest(w, r, http.StatusNotFound, "service_not_found")
	default:
		httpx.ErrorRequest(w, r, http.StatusInternalServerError, "internal_error")
	}
	return true
}

var _ http.Handler = (*HTTP)(nil)
