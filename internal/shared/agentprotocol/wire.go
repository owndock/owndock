package agentprotocol

import (
	"github.com/owndock/owndock/internal/shared/rollout"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"time"

	"github.com/owndock/owndock/internal/shared/runtimespec"
)

// CommandDocument is the canonical v1 JSON representation shared by the
// Server and Agent transports. It remains separate from AgentCommand so JSON
// evolution cannot silently change the domain/idempotency representation.
type CommandDocument struct {
	Control      *ContainerControl         `json:"container_control,omitempty"`
	CommandID    string                    `json:"command_id"`
	Kind         AgentCommandKind          `json:"kind"`
	Deadline     time.Time                 `json:"deadline"`
	RuntimeProbe *RuntimeProbeDocument     `json:"runtime_probe,omitempty"`
	Deployment   *DeploymentDocument       `json:"deployment,omitempty"`
	Cutover      *CutoverDocument          `json:"cutover,omitempty"`
	Inventory    *RuntimeInventoryDocument `json:"runtime_inventory,omitempty"`
	Ingress      *IngressDocument          `json:"ingress,omitempty"`
	Diagnostic   *RouteDiagnosticDocument  `json:"route_diagnostic,omitempty"`
}

type RuntimeProbeDocument struct {
	RuntimeTargetID string `json:"runtime_target_id"`
}

type RouteDiagnosticDocument struct {
	RouteID  string `json:"route_id"`
	Hostname string `json:"hostname"`
	Port     uint16 `json:"port"`
	UseTLS   bool   `json:"use_tls"`
}

type IngressDocument struct {
	Stage         int                    `json:"stage,omitempty"`
	Strategy      string                 `json:"strategy,omitempty"`
	Rollout       rollout.Policy         `json:"rollout,omitzero"`
	HostRevision  uint64                 `json:"host_revision"`
	ConfigDigest  string                 `json:"config_digest"`
	Routes        []IngressRouteDocument `json:"routes"`
	ProbeRouteIDs []string               `json:"probe_route_ids,omitempty"`
}

type IngressRouteDocument struct {
	RouteID         string         `json:"route_id"`
	Revision        uint64         `json:"revision"`
	DeploymentID    string         `json:"deployment_id"`
	CutoverSequence uint64         `json:"cutover_sequence"`
	RuntimeTargetID string         `json:"runtime_target_id"`
	Hostname        string         `json:"hostname"`
	BackendAlias    string         `json:"backend_alias"`
	BackendPort     uint16         `json:"backend_port"`
	TLSMode         IngressTLSMode `json:"tls_mode"`
}

type CutoverDocument struct {
	DeploymentID    string `json:"deployment_id"`
	CutoverSequence uint64 `json:"cutover_sequence"`
	RuntimeTargetID string `json:"runtime_target_id"`
	ContainerName   string `json:"container_name"`
}

type RuntimeInventoryDocument struct {
	RuntimeTargetID  string    `json:"runtime_target_id"`
	ObservationID    string    `json:"observation_id,omitempty"`
	MaxChunkBytes    int       `json:"max_chunk_bytes,omitempty"`
	ChunkIndex       int       `json:"chunk_index,omitempty"`
	EventSince       time.Time `json:"event_since,omitzero"`
	EventWaitSeconds int       `json:"event_wait_seconds,omitempty"`
}

type DeploymentDocument struct {
	Bindings        runtimeidentity.Bindings `json:"bindings,omitzero"`
	DeploymentID    string                   `json:"deployment_id"`
	WorkerID        string                   `json:"worker_id"`
	FencingToken    uint64                   `json:"fencing_token"`
	CutoverSequence uint64                   `json:"cutover_sequence"`
	RuntimeTargetID string                   `json:"runtime_target_id"`
	ContainerName   string                   `json:"container_name"`

	OrganizationID string `json:"organization_id,omitempty"`
	ProjectID      string `json:"project_id,omitempty"`
	ReleaseID      string `json:"release_id,omitempty"`
	ApplicationID  string `json:"application_id,omitempty"`
	EnvironmentID  string `json:"environment_id,omitempty"`
	ManagedHostID  string `json:"managed_host_id,omitempty"`
	ImageDigest    string `json:"image_digest,omitempty"`

	RegistryAuthorization []byte              `json:"registry_authorization,omitempty"`
	RuntimeSpec           RuntimeSpecDocument `json:"runtime_spec,omitzero"`
	Environment           []string            `json:"environment,omitempty"`
	ManagedIngress        bool                `json:"managed_ingress,omitempty"`
}

type RuntimeSpecDocument struct {
	Ports           []RuntimePortDocument   `json:"ports,omitempty"`
	EnvironmentKeys []string                `json:"environment_keys,omitempty"`
	Resources       RuntimeResourceDocument `json:"resources,omitzero"`
	HealthCheck     *RuntimeHealthDocument  `json:"health_check,omitempty"`
}

type RuntimePortDocument struct {
	Name          string `json:"name"`
	ContainerPort uint16 `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type RuntimeResourceDocument struct {
	CPUMilli    int64 `json:"cpu_milli,omitempty"`
	MemoryBytes int64 `json:"memory_bytes,omitempty"`
}

type RuntimeHealthDocument struct {
	Command            []string `json:"command"`
	IntervalSeconds    int      `json:"interval_seconds"`
	TimeoutSeconds     int      `json:"timeout_seconds"`
	Retries            int      `json:"retries"`
	StartPeriodSeconds int      `json:"start_period_seconds"`
}

func NewCommandDocument(command AgentCommand) *CommandDocument {
	document := &CommandDocument{
		CommandID: command.ID,
		Kind:      command.Kind,
		Deadline:  command.Deadline.UTC(),
	}
	if command.RuntimeProbe != nil {
		document.RuntimeProbe = &RuntimeProbeDocument{
			RuntimeTargetID: command.RuntimeProbe.RuntimeTargetID,
		}
	}
	if command.Deployment != nil {
		document.Deployment = newDeploymentDocument(*command.Deployment)
	}
	if command.Cutover != nil {
		document.Cutover = &CutoverDocument{
			DeploymentID:    command.Cutover.DeploymentID,
			CutoverSequence: command.Cutover.CutoverSequence,
			RuntimeTargetID: command.Cutover.RuntimeTargetID,
			ContainerName:   command.Cutover.ContainerName,
		}
	}
	if command.Inventory != nil {
		document.Inventory = &RuntimeInventoryDocument{
			RuntimeTargetID:  command.Inventory.RuntimeTargetID,
			ObservationID:    command.Inventory.ObservationID,
			MaxChunkBytes:    command.Inventory.MaxChunkBytes,
			ChunkIndex:       command.Inventory.ChunkIndex,
			EventSince:       command.Inventory.EventSince.UTC(),
			EventWaitSeconds: command.Inventory.EventWaitSeconds,
		}
	}
	if command.Ingress != nil {
		document.Ingress = &IngressDocument{HostRevision: command.Ingress.HostRevision,
			ConfigDigest: command.Ingress.ConfigDigest,
			Routes:       make([]IngressRouteDocument, len(command.Ingress.Routes)),
			Stage:        command.Ingress.Stage, Strategy: command.Ingress.Strategy, Rollout: command.Ingress.Rollout,
			ProbeRouteIDs: append([]string(nil), command.Ingress.ProbeRouteIDs...)}
		for index, route := range command.Ingress.Routes {
			document.Ingress.Routes[index] = ingressRouteDocumentFromDomain(route)
		}
	}
	if command.Control != nil {
		v := *command.Control
		document.Control = &v
	}
	if command.Diagnostic != nil {
		document.Diagnostic = &RouteDiagnosticDocument{
			RouteID: command.Diagnostic.RouteID, Hostname: command.Diagnostic.Hostname,
			Port: command.Diagnostic.Port, UseTLS: command.Diagnostic.UseTLS,
		}
	}
	return document
}

func (d CommandDocument) Domain() AgentCommand {
	command := AgentCommand{
		ID:       d.CommandID,
		Kind:     d.Kind,
		Deadline: d.Deadline.UTC(),
	}
	if d.RuntimeProbe != nil {
		command.RuntimeProbe = &RuntimeProbeCommand{
			RuntimeTargetID: d.RuntimeProbe.RuntimeTargetID,
		}
	}
	if d.Deployment != nil {
		command.Deployment = d.Deployment.domain()
	}
	if d.Cutover != nil {
		command.Cutover = &CutoverCommand{
			DeploymentID:    d.Cutover.DeploymentID,
			CutoverSequence: d.Cutover.CutoverSequence,
			RuntimeTargetID: d.Cutover.RuntimeTargetID,
			ContainerName:   d.Cutover.ContainerName,
		}
	}
	if d.Inventory != nil {
		command.Inventory = &RuntimeInventoryCommand{
			RuntimeTargetID:  d.Inventory.RuntimeTargetID,
			ObservationID:    d.Inventory.ObservationID,
			MaxChunkBytes:    d.Inventory.MaxChunkBytes,
			ChunkIndex:       d.Inventory.ChunkIndex,
			EventSince:       d.Inventory.EventSince.UTC(),
			EventWaitSeconds: d.Inventory.EventWaitSeconds,
		}
	}
	if d.Ingress != nil {
		command.Ingress = &IngressCommand{HostRevision: d.Ingress.HostRevision,
			ConfigDigest: d.Ingress.ConfigDigest,
			Routes:       make([]IngressRoute, len(d.Ingress.Routes)),
			Stage:        d.Ingress.Stage, Strategy: d.Ingress.Strategy, Rollout: d.Ingress.Rollout,
			ProbeRouteIDs: append([]string(nil), d.Ingress.ProbeRouteIDs...)}
		for index, route := range d.Ingress.Routes {
			command.Ingress.Routes[index] = route.domain()
		}
	}
	if d.Control != nil {
		v := *d.Control
		command.Control = &v
	}
	if d.Diagnostic != nil {
		command.Diagnostic = &RouteDiagnosticCommand{
			RouteID: d.Diagnostic.RouteID, Hostname: d.Diagnostic.Hostname,
			Port: d.Diagnostic.Port, UseTLS: d.Diagnostic.UseTLS,
		}
	}
	return command
}

func ingressRouteDocumentFromDomain(route IngressRoute) IngressRouteDocument {
	return IngressRouteDocument{RouteID: route.RouteID, Revision: route.Revision,
		DeploymentID: route.DeploymentID, CutoverSequence: route.CutoverSequence,
		RuntimeTargetID: route.RuntimeTargetID, Hostname: route.Hostname,
		BackendAlias: route.BackendAlias, BackendPort: route.BackendPort, TLSMode: route.TLSMode}
}

func (d IngressRouteDocument) domain() IngressRoute {
	return IngressRoute{RouteID: d.RouteID, Revision: d.Revision,
		DeploymentID: d.DeploymentID, CutoverSequence: d.CutoverSequence,
		RuntimeTargetID: d.RuntimeTargetID, Hostname: d.Hostname,
		BackendAlias: d.BackendAlias, BackendPort: d.BackendPort, TLSMode: d.TLSMode}
}

func newDeploymentDocument(
	command DeploymentCommand,
) *DeploymentDocument {
	return &DeploymentDocument{
		DeploymentID:    command.DeploymentID,
		WorkerID:        command.WorkerID,
		FencingToken:    command.FencingToken,
		CutoverSequence: command.CutoverSequence,
		RuntimeTargetID: command.RuntimeTargetID,
		ContainerName:   command.ContainerName,
		OrganizationID:  command.OrganizationID,
		ProjectID:       command.ProjectID,
		ReleaseID:       command.ReleaseID,
		ApplicationID:   command.ApplicationID,
		EnvironmentID:   command.EnvironmentID,
		ManagedHostID:   command.ManagedHostID,
		ImageDigest:     command.ImageDigest,
		RegistryAuthorization: append(
			[]byte(nil),
			command.RegistryAuthorization...,
		),
		RuntimeSpec: newRuntimeSpecDocument(command.RuntimeSpec),
		Environment: append([]string(nil), command.Environment...),
		Bindings:    command.Bindings, ManagedIngress: command.ManagedIngress,
	}
}

func (d DeploymentDocument) domain() *DeploymentCommand {
	return &DeploymentCommand{
		DeploymentID:    d.DeploymentID,
		WorkerID:        d.WorkerID,
		FencingToken:    d.FencingToken,
		CutoverSequence: d.CutoverSequence,
		RuntimeTargetID: d.RuntimeTargetID,
		ContainerName:   d.ContainerName,
		OrganizationID:  d.OrganizationID,
		ProjectID:       d.ProjectID,
		ReleaseID:       d.ReleaseID,
		ApplicationID:   d.ApplicationID,
		EnvironmentID:   d.EnvironmentID,
		ManagedHostID:   d.ManagedHostID,
		ImageDigest:     d.ImageDigest,
		RegistryAuthorization: append(
			[]byte(nil),
			d.RegistryAuthorization...,
		),
		RuntimeSpec: d.RuntimeSpec.domain(),
		Environment: append([]string(nil), d.Environment...),
		Bindings:    d.Bindings, ManagedIngress: d.ManagedIngress,
	}
}

func newRuntimeSpecDocument(spec runtimespec.Spec) RuntimeSpecDocument {
	document := RuntimeSpecDocument{
		Ports: make([]RuntimePortDocument, 0, len(spec.Ports)),
		EnvironmentKeys: append(
			[]string(nil),
			spec.EnvironmentKeys...,
		),
		Resources: RuntimeResourceDocument{
			CPUMilli:    spec.Resources.CPUMilli,
			MemoryBytes: spec.Resources.MemoryBytes,
		},
	}
	for _, port := range spec.Ports {
		document.Ports = append(document.Ports, RuntimePortDocument{
			Name:          port.Name,
			ContainerPort: port.ContainerPort,
			Protocol:      port.Protocol,
		})
	}
	if spec.HealthCheck != nil {
		document.HealthCheck = &RuntimeHealthDocument{
			Command: append(
				[]string(nil),
				spec.HealthCheck.Command...,
			),
			IntervalSeconds:    spec.HealthCheck.IntervalSeconds,
			TimeoutSeconds:     spec.HealthCheck.TimeoutSeconds,
			Retries:            spec.HealthCheck.Retries,
			StartPeriodSeconds: spec.HealthCheck.StartPeriodSeconds,
		}
	}
	return document
}

func (d RuntimeSpecDocument) domain() runtimespec.Spec {
	spec := runtimespec.Spec{
		EnvironmentKeys: append(
			[]string(nil),
			d.EnvironmentKeys...,
		),
		Resources: runtimespec.Resources{
			CPUMilli:    d.Resources.CPUMilli,
			MemoryBytes: d.Resources.MemoryBytes,
		},
	}
	for _, port := range d.Ports {
		spec.Ports = append(spec.Ports, runtimespec.Port{
			Name:          port.Name,
			ContainerPort: port.ContainerPort,
			Protocol:      port.Protocol,
		})
	}
	if d.HealthCheck != nil {
		spec.HealthCheck = &runtimespec.HealthCheck{
			Command:            append([]string(nil), d.HealthCheck.Command...),
			IntervalSeconds:    d.HealthCheck.IntervalSeconds,
			TimeoutSeconds:     d.HealthCheck.TimeoutSeconds,
			Retries:            d.HealthCheck.Retries,
			StartPeriodSeconds: d.HealthCheck.StartPeriodSeconds,
		}
	}
	return spec
}
