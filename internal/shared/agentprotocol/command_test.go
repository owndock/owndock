package agentprotocol

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/runtimeinventory"
	"github.com/owndock/owndock/internal/shared/runtimespec"
)

func TestAgentRuntimeProbeCommandAndResultValidation(t *testing.T) {
	command := AgentCommand{
		ID: "command-1", Kind: AgentCommandRuntimeProbe,
		Deadline:     time.Unix(1000, 0).UTC(),
		RuntimeProbe: &RuntimeProbeCommand{RuntimeTargetID: "target-1"},
	}
	if err := command.Validate(); err != nil {
		t.Fatalf("valid command error = %v", err)
	}
	result := AgentCommandResult{
		CommandID: command.ID, Status: AgentCommandSucceeded,
		RuntimeProbe: &RuntimeProbeResult{Status: RuntimeProbeReady},
	}
	if err := result.Validate(command); err != nil {
		t.Fatalf("valid result error = %v", err)
	}
	if !command.Equivalent(command) || !result.Equivalent(result) {
		t.Fatal("values must be equivalent to themselves")
	}
}

func TestRouteDiagnosticCommandAndResultAreBounded(t *testing.T) {
	command := AgentCommand{
		ID: "diagnostic-1", Kind: AgentCommandDiagnosticRoute,
		Deadline: time.Unix(1000, 0).UTC(),
		Diagnostic: &RouteDiagnosticCommand{
			RouteID: "route-1", Hostname: "app.example.com", Port: 443, UseTLS: true,
		},
	}
	if err := command.Validate(); err != nil || command.Kind.DurableResult() {
		t.Fatalf("diagnostic validation/durability = %v/%t", err, command.Kind.DurableResult())
	}
	if !command.Equivalent(NewCommandDocument(command).Domain()) {
		t.Fatal("diagnostic command did not survive wire round trip")
	}
	result := AgentCommandResult{CommandID: command.ID, Status: AgentCommandSucceeded,
		Diagnostic: &RouteDiagnosticResult{
			ResolvedAddresses: []string{"192.0.2.10"},
			Steps: []DiagnosticStep{
				{Name: "dns", Status: DiagnosticStepSucceeded, DurationMilliseconds: 2},
				{Name: "tcp", Status: DiagnosticStepSucceeded, DurationMilliseconds: 3},
				{Name: "tls", Status: DiagnosticStepSucceeded, DurationMilliseconds: 4, TLSVersion: "TLS 1.3", CertificateNotAfter: time.Unix(2000, 0).UTC()},
				{Name: "http", Status: DiagnosticStepSucceeded, DurationMilliseconds: 5, HTTPStatus: 200},
			},
		}}
	if err := result.Validate(command); err != nil {
		t.Fatalf("diagnostic result error = %v", err)
	}
	unsafe := command
	unsafe.Diagnostic = &RouteDiagnosticCommand{RouteID: "route-1", Hostname: "127.0.0.1", Port: 443, UseTLS: true}
	if !errors.Is(unsafe.Validate(), ErrCommandInvalid) {
		t.Fatal("diagnostic accepted an IP literal target")
	}
	oversized := result
	oversized.Diagnostic = &RouteDiagnosticResult{ResolvedAddresses: make([]string, 9), Steps: result.Diagnostic.Steps}
	if !errors.Is(oversized.Validate(command), ErrResultInvalid) {
		t.Fatal("diagnostic accepted too many addresses")
	}
}

func TestDeploymentCommandsAreStrictAndFingerprintSecrets(t *testing.T) {
	prepare := deploymentCommand(AgentCommandDeploymentPrepare)
	prepare.Deployment.ImageDigest =
		"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)
	prepare.Deployment.RegistryAuthorization =
		[]byte("registry-secret")
	if err := prepare.Validate(); err != nil {
		t.Fatalf("prepare error = %v", err)
	}
	prepareFingerprint, err := prepare.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	changed := prepare
	deployment := *prepare.Deployment
	deployment.RegistryAuthorization = []byte("different-secret")
	changed.Deployment = &deployment
	changedFingerprint, err := changed.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if prepareFingerprint == changedFingerprint ||
		prepare.Equivalent(changed) {
		t.Fatal("secret change must alter command identity")
	}

	stage := deploymentCommand(AgentCommandDeploymentStage)
	stage.Deployment.OrganizationID = "organization-1"
	stage.Deployment.ProjectID = "project-1"
	stage.Deployment.ReleaseID = "release-1"
	stage.Deployment.ApplicationID = "application-1"
	stage.Deployment.EnvironmentID = "environment-1"
	stage.Deployment.ManagedHostID = "host-1"
	stage.Deployment.ImageDigest =
		"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)
	stage.Deployment.RuntimeSpec = runtimespec.Spec{
		EnvironmentKeys: []string{"DATABASE_URL"},
		Resources: runtimespec.Resources{
			CPUMilli: 500, MemoryBytes: 256 * 1024 * 1024,
		},
	}
	stage.Deployment.Environment = []string{
		"DATABASE_URL=mongodb://secret",
	}
	if err := stage.Validate(); err != nil {
		t.Fatalf("stage error = %v", err)
	}
	managed := stage
	managedDeployment := *stage.Deployment
	managedDeployment.ManagedIngress = true
	managed.Deployment = &managedDeployment
	if err := managed.Validate(); err != nil || managed.Equivalent(stage) {
		t.Fatalf("managed stage validation/equivalence = %v/%t", err, managed.Equivalent(stage))
	}
	for _, kind := range []AgentCommandKind{
		AgentCommandDeploymentActivate,
		AgentCommandDeploymentRetire,
		AgentCommandDeploymentCancel,
	} {
		command := deploymentCommand(kind)
		if err := command.Validate(); err != nil {
			t.Fatalf("%s error = %v", kind, err)
		}
		result := AgentCommandResult{
			CommandID: command.ID,
			Status:    AgentCommandSucceeded,
		}
		if err := result.Validate(command); err != nil {
			t.Fatalf("%s result error = %v", kind, err)
		}
	}
	retire := deploymentCommand(AgentCommandDeploymentRetire)
	retire.Deployment.ManagedIngress = true
	if !errors.Is(retire.Validate(), ErrCommandInvalid) {
		t.Fatal("retire accepted a stage-only managed ingress marker")
	}
}

func TestDeploymentBackendAliasIsDeterministicAndBounded(t *testing.T) {
	first, err := DeploymentBackendAlias("deployment-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := DeploymentBackendAlias("deployment-1")
	if err != nil || first != second || !ingressBackendAlias.MatchString(first) {
		t.Fatalf("aliases = %q/%q, error = %v", first, second, err)
	}
	other, err := DeploymentBackendAlias("deployment-2")
	if err != nil || other == first {
		t.Fatalf("other alias = %q, error = %v", other, err)
	}
	if _, err := DeploymentBackendAlias("unsafe deployment"); !errors.Is(err, ErrCommandInvalid) {
		t.Fatalf("unsafe identifier error = %v", err)
	}
}

func TestDeploymentCommandRejectsUnexpectedSecretFields(t *testing.T) {
	activate := deploymentCommand(AgentCommandDeploymentActivate)
	activate.Deployment.RegistryAuthorization = []byte("must-not-travel")
	if !errors.Is(activate.Validate(), ErrCommandInvalid) {
		t.Fatal("activate accepted registry authorization")
	}
	stage := deploymentCommand(AgentCommandDeploymentStage)
	stage.Deployment.ProjectID = "project-1"
	stage.Deployment.ApplicationID = "application-1"
	stage.Deployment.EnvironmentID = "environment-1"
	stage.Deployment.ImageDigest =
		"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)
	stage.Deployment.RuntimeSpec = runtimespec.Spec{
		EnvironmentKeys: []string{"EXPECTED"},
		Resources: runtimespec.Resources{
			CPUMilli: 500, MemoryBytes: 256 * 1024 * 1024,
		},
	}
	stage.Deployment.Environment = []string{"EXTRA=value"}
	if !errors.Is(stage.Validate(), ErrCommandInvalid) {
		t.Fatal("stage accepted environment outside RuntimeSpec")
	}
}

func TestDeploymentCommandRequiresCutoverSequence(t *testing.T) {
	command := deploymentCommand(AgentCommandDeploymentActivate)
	command.Deployment.CutoverSequence = 0
	if !errors.Is(command.Validate(), ErrCommandInvalid) {
		t.Fatal("deployment command accepted a zero cutover sequence")
	}
}

func TestCutoverReleaseCommandIsNarrowAndRoundTrips(t *testing.T) {
	command := AgentCommand{
		ID:       "release-command-1",
		Kind:     AgentCommandCutoverRelease,
		Deadline: time.Unix(1000, 0).UTC(),
		Cutover: &CutoverCommand{
			DeploymentID:    "deployment-1",
			CutoverSequence: 7,
			RuntimeTargetID: "target-1",
			ContainerName:   "owndock-container",
		},
	}
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	document := NewCommandDocument(command)
	if roundTrip := document.Domain(); !command.Equivalent(roundTrip) {
		t.Fatalf("round trip = %+v", roundTrip)
	}
	result := AgentCommandResult{
		CommandID: command.ID,
		Status:    AgentCommandSucceeded,
	}
	if err := result.Validate(command); err != nil {
		t.Fatal(err)
	}

	unsafe := command
	cutover := *command.Cutover
	cutover.ContainerName = "/var/run/docker.sock"
	unsafe.Cutover = &cutover
	if !errors.Is(unsafe.Validate(), ErrCommandInvalid) {
		t.Fatal("cutover release accepted an arbitrary Docker target")
	}
	unsafe = command
	unsafe.Deployment = &DeploymentCommand{}
	if !errors.Is(unsafe.Validate(), ErrCommandInvalid) {
		t.Fatal("cutover release accepted a mixed deployment payload")
	}
}

func TestIngressTransactionCommandsAreTypedBoundedAndRoundTrip(t *testing.T) {
	backendAlias, err := DeploymentBackendAlias("deployment-2")
	if err != nil {
		t.Fatal(err)
	}
	routes := []IngressRoute{{RouteID: "route-1", Revision: 2,
		DeploymentID: "deployment-2", CutoverSequence: 7, RuntimeTargetID: "target-1",
		Hostname: "api.example.com", BackendAlias: backendAlias, BackendPort: 8080,
		TLSMode: IngressTLSAutomatic}}
	digest, err := IngressConfigDigest(9, routes)
	if err != nil {
		t.Fatal(err)
	}
	command := AgentCommand{ID: "ingress-command-1", Kind: AgentCommandIngressPrepare,
		Deadline: time.Unix(1000, 0).UTC(), Ingress: &IngressCommand{
			HostRevision: 9, ConfigDigest: digest, Routes: routes, ProbeRouteIDs: []string{"route-1"}}}
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	if command.Kind.DurableResult() {
		t.Fatal("ingress transaction must reach persistent state and actual Gateway on replay")
	}
	roundTrip := NewCommandDocument(command).Domain()
	if !command.Equivalent(roundTrip) {
		t.Fatalf("round trip = %+v", roundTrip)
	}
	result := AgentCommandResult{CommandID: command.ID, Status: AgentCommandSucceeded,
		Ingress: &IngressResult{HostRevision: 9, ConfigDigest: digest}}
	if err := result.Validate(command); err != nil {
		t.Fatal(err)
	}
	wrong := result
	wrong.Ingress = &IngressResult{HostRevision: 8, ConfigDigest: digest}
	if !errors.Is(wrong.Validate(command), ErrResultInvalid) {
		t.Fatal("result accepted a different Host revision")
	}
	for _, kind := range []AgentCommandKind{AgentCommandIngressCommit, AgentCommandIngressAbort} {
		transaction := command
		transaction.Kind = kind
		transaction.ID = "command-" + string(kind)
		if err := transaction.Validate(); err != nil || transaction.Kind.DurableResult() {
			t.Fatalf("%s validation/durability = %v/%t", kind, err, transaction.Kind.DurableResult())
		}
	}

	unsafe := command
	ingress := *command.Ingress
	ingress.Routes = append([]IngressRoute(nil), routes...)
	ingress.Routes[0].BackendAlias = "http://arbitrary-upstream"
	unsafe.Ingress = &ingress
	if !errors.Is(unsafe.Validate(), ErrCommandInvalid) {
		t.Fatal("ingress accepted an arbitrary upstream")
	}
	otherAlias, err := DeploymentBackendAlias("deployment-other")
	if err != nil {
		t.Fatal(err)
	}
	ingress.Routes[0].BackendAlias = otherAlias
	unsafe.Ingress = &ingress
	if !errors.Is(unsafe.Validate(), ErrCommandInvalid) {
		t.Fatal("ingress accepted an alias owned by a different Deployment")
	}
	duplicate := append([]IngressRoute(nil), routes...)
	second := duplicate[0]
	second.RouteID, second.DeploymentID = "route-2", "deployment-3"
	second.BackendAlias, err = DeploymentBackendAlias(second.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	duplicate = append(duplicate, second)
	digest, err = IngressConfigDigest(10, duplicate)
	if err != nil {
		t.Fatal(err)
	}
	ingress = IngressCommand{HostRevision: 10, ConfigDigest: digest, Routes: duplicate}
	if !errors.Is(ingress.Validate(), ErrCommandInvalid) {
		t.Fatal("ingress accepted duplicate hostname")
	}
	badProbe := command
	probeIngress := *command.Ingress
	probeIngress.ProbeRouteIDs = []string{"missing-route"}
	badProbe.Ingress = &probeIngress
	if !errors.Is(badProbe.Validate(), ErrCommandInvalid) {
		t.Fatal("ingress command accepted a probe outside the complete config")
	}
}

func TestCommandDocumentRoundTripsDeploymentWithoutAliasingSecrets(t *testing.T) {
	command := deploymentCommand(AgentCommandDeploymentPrepare)
	command.Deployment.ImageDigest =
		"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)
	command.Deployment.RegistryAuthorization = []byte("registry-secret")
	document := NewCommandDocument(command)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "RegistryAuthorization") ||
		!strings.Contains(string(encoded), `"registry_authorization"`) {
		t.Fatalf("wire document = %s", encoded)
	}
	var decoded CommandDocument
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	document = &decoded
	roundTrip := document.Domain()
	if !command.Equivalent(roundTrip) {
		t.Fatalf("round trip = %+v", roundTrip)
	}
	document.Deployment.RegistryAuthorization[0] = 'X'
	if string(command.Deployment.RegistryAuthorization) != "registry-secret" {
		t.Fatal("wire document aliases command secret bytes")
	}
}

func TestCommandDocumentRoundTripsStageWithoutPorts(t *testing.T) {
	command := deploymentCommand(AgentCommandDeploymentStage)
	command.Deployment.OrganizationID = "organization-1"
	command.Deployment.ProjectID = "project-1"
	command.Deployment.ReleaseID = "release-1"
	command.Deployment.ApplicationID = "application-1"
	command.Deployment.EnvironmentID = "environment-1"
	command.Deployment.ManagedHostID = "host-1"
	command.Deployment.ImageDigest =
		"registry.example.com/team/app@sha256:" + strings.Repeat("a", 64)
	command.Deployment.RuntimeSpec = runtimespec.Spec{
		Resources: runtimespec.Resources{
			CPUMilli: 100, MemoryBytes: 64 * 1024 * 1024,
		},
	}
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(NewCommandDocument(command))
	if err != nil {
		t.Fatal(err)
	}
	var decoded CommandDocument
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	roundTrip := decoded.Domain()
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("wire round trip rejected a valid portless stage command: %v", err)
	}
	if !command.Equivalent(roundTrip) {
		t.Fatalf("round trip = %+v", roundTrip)
	}
}

func TestAgentCommandRejectsUntypedOrUnsafePayload(t *testing.T) {
	deadline := time.Unix(1000, 0).UTC()
	tests := []AgentCommand{
		{ID: "command-1", Kind: AgentCommandRuntimeProbe, Deadline: deadline},
		{
			ID: "command-1", Kind: AgentCommandRuntimeProbe, Deadline: deadline,
			RuntimeProbe: &RuntimeProbeCommand{
				RuntimeTargetID: "unix:///var/run/docker.sock",
			},
		},
		{
			ID: "command-1", Kind: "shell.exec", Deadline: deadline,
			RuntimeProbe: &RuntimeProbeCommand{RuntimeTargetID: "target-1"},
		},
	}
	for _, command := range tests {
		if !errors.Is(command.Validate(), ErrCommandInvalid) {
			t.Fatalf("unsafe command accepted: %+v", command)
		}
	}
}

func TestRuntimeInventoryCommandsAndResultsAreBoundedAndNonDurable(t *testing.T) {
	prepare := runtimeInventoryCommand(AgentCommandInventoryPrepare, 0)
	if err := prepare.Validate(); err != nil {
		t.Fatal(err)
	}
	if prepare.Kind.DurableResult() {
		t.Fatal("inventory result must not enter the durable command cache")
	}
	manifest := AgentCommandResult{
		CommandID: prepare.ID,
		Status:    AgentCommandSucceeded,
		Inventory: &RuntimeInventoryResult{
			Manifest: &RuntimeInventoryManifest{
				ObservationID:     prepare.Inventory.ObservationID,
				SchemaVersion:     runtimeinventory.SchemaVersion,
				ExpectedChunks:    1,
				ExpectedResources: 1,
				RetentionSeconds:  600,
				Events: []runtimeinventory.Event{{
					Kind: runtimeinventory.KindContainer, RuntimeID: "container-removed",
					Action:     runtimeinventory.EventActionDestroy,
					OccurredAt: time.Unix(1001, 0).UTC(),
				}},
			},
		},
	}
	if err := manifest.Validate(prepare); err != nil {
		t.Fatal(err)
	}
	invalidManifest := manifest
	invalidInventory := *manifest.Inventory
	invalidValue := *manifest.Inventory.Manifest
	invalidValue.EventsTruncated = true
	invalidInventory.Manifest = &invalidValue
	invalidManifest.Inventory = &invalidInventory
	if !errors.Is(invalidManifest.Validate(prepare), ErrResultInvalid) {
		t.Fatal("short event list accepted as a truncated manifest")
	}

	chunkCommand := runtimeInventoryCommand(AgentCommandInventoryChunk, 0)
	chunk := runtimeinventory.Chunk{
		SchemaVersion: runtimeinventory.SchemaVersion,
		Index:         0,
		Resources: []runtimeinventory.Resource{{
			Kind:          runtimeinventory.KindContainer,
			RuntimeID:     "container-1",
			Name:          "api",
			Container:     &runtimeinventory.ContainerSummary{State: "running"},
			ObservedAt:    time.Unix(1000, 0).UTC(),
			SchemaVersion: runtimeinventory.SchemaVersion,
		}},
	}
	chunkResult := AgentCommandResult{
		CommandID: chunkCommand.ID,
		Status:    AgentCommandSucceeded,
		Inventory: &RuntimeInventoryResult{Chunk: &chunk},
	}
	if err := chunkResult.Validate(chunkCommand); err != nil {
		t.Fatal(err)
	}
	changed := chunkCommand
	inventoryCommand := *changed.Inventory
	inventoryCommand.ChunkIndex = 1
	changed.Inventory = &inventoryCommand
	if !errors.Is(chunkResult.Validate(changed), ErrResultInvalid) {
		t.Fatal("chunk result accepted a different requested index")
	}

	release := runtimeInventoryCommand(AgentCommandInventoryRelease, 0)
	if err := (AgentCommandResult{
		CommandID: release.ID,
		Status:    AgentCommandSucceeded,
	}).Validate(release); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeInventoryCommandDocumentRoundTrip(t *testing.T) {
	command := runtimeInventoryCommand(AgentCommandInventoryChunk, 7)
	document := NewCommandDocument(command)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CommandDocument
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !command.Equivalent(decoded.Domain()) {
		t.Fatalf("round trip = %+v", decoded.Domain())
	}
}

func TestRuntimeInventoryEventPollIsTypedBoundedAndNonDurable(t *testing.T) {
	command := AgentCommand{
		ID:       "inventory-event-command-1",
		Kind:     AgentCommandInventoryEvents,
		Deadline: time.Unix(1500, 0).UTC(),
		Inventory: &RuntimeInventoryCommand{
			RuntimeTargetID:  "target-1",
			EventSince:       time.Unix(1400, 0).UTC(),
			EventWaitSeconds: 2,
		},
	}
	if err := command.Validate(); err != nil || command.Kind.DurableResult() {
		t.Fatalf("event command validation/durability = %v/%v", err, command.Kind.DurableResult())
	}
	document := NewCommandDocument(command)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "observation_id") {
		t.Fatalf("event command leaked unrelated observation field: %s", encoded)
	}
	var decoded CommandDocument
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !command.Equivalent(decoded.Domain()) {
		t.Fatalf("event command round trip = %+v", decoded.Domain())
	}
	batch := runtimeinventory.EventBatch{Events: []runtimeinventory.Event{{
		Kind: runtimeinventory.KindContainer, RuntimeID: "container-1",
		Action:     runtimeinventory.EventActionStart,
		OccurredAt: time.Unix(1401, 0).UTC(),
	}}}
	result := AgentCommandResult{
		CommandID: command.ID, Status: AgentCommandSucceeded,
		Inventory: &RuntimeInventoryResult{Events: &batch},
	}
	if err := result.Validate(command); err != nil {
		t.Fatal(err)
	}
	command.Inventory.EventWaitSeconds = 11
	if !errors.Is(command.Validate(), ErrCommandInvalid) {
		t.Fatal("event command accepted an unbounded wait")
	}
}

func deploymentCommand(kind AgentCommandKind) AgentCommand {
	command := AgentCommand{
		ID:       "command-1",
		Kind:     kind,
		Deadline: time.Unix(1000, 0).UTC(),
		Deployment: &DeploymentCommand{
			DeploymentID:    "deployment-1",
			WorkerID:        "worker-1",
			FencingToken:    1,
			CutoverSequence: 1,
			RuntimeTargetID: "target-1",
			ContainerName:   "owndock-container",
		},
	}
	if kind == AgentCommandDeploymentStage {
		command.Deployment.OrganizationID = "organization-1"
		command.Deployment.ProjectID = "project-1"
		command.Deployment.ReleaseID = "release-1"
		command.Deployment.ApplicationID = "application-1"
		command.Deployment.EnvironmentID = "environment-1"
		command.Deployment.ManagedHostID = "host-1"
	}
	return command
}

func runtimeInventoryCommand(
	kind AgentCommandKind,
	index int,
) AgentCommand {
	command := &RuntimeInventoryCommand{
		RuntimeTargetID: "target-1",
		ObservationID:   "observation-1",
	}
	switch kind {
	case AgentCommandInventoryPrepare, AgentCommandInventoryChunk:
		command.MaxChunkBytes = runtimeinventory.DefaultChunkBytes
		command.ChunkIndex = index
	}
	return AgentCommand{
		ID:        "inventory-command-1",
		Kind:      kind,
		Deadline:  time.Unix(1500, 0).UTC(),
		Inventory: command,
	}
}

func TestAgentResultRejectsMismatchedAndFreeFormValues(t *testing.T) {
	command := AgentCommand{
		ID: "command-1", Kind: AgentCommandRuntimeProbe,
		Deadline:     time.Unix(1000, 0).UTC(),
		RuntimeProbe: &RuntimeProbeCommand{RuntimeTargetID: "target-1"},
	}
	tests := []AgentCommandResult{
		{
			CommandID: "different", Status: AgentCommandSucceeded,
			RuntimeProbe: &RuntimeProbeResult{Status: RuntimeProbeReady},
		},
		{
			CommandID: command.ID, Status: AgentCommandSucceeded,
			ErrorCode:    "unexpected",
			RuntimeProbe: &RuntimeProbeResult{Status: RuntimeProbeReady},
		},
		{
			CommandID: command.ID, Status: AgentCommandFailed,
			ErrorCode: "unsafe error message",
		},
	}
	for _, result := range tests {
		if !errors.Is(result.Validate(command), ErrResultInvalid) {
			t.Fatalf("invalid result accepted: %+v", result)
		}
	}
}

func TestContainerControlWireAndReplay(t *testing.T) {
	c := AgentCommand{ID: "op", Deadline: time.Now().UTC(), Kind: AgentCommandContainerControl, Control: &ContainerControl{OrganizationID: "org", ProjectID: "project", ManagedHostID: "host", RuntimeTargetID: "target", DeploymentID: "deployment", RuntimeID: strings.Repeat("b", 64), Action: "stop"}}
	raw, err := json.Marshal(NewCommandDocument(c))
	if err != nil {
		t.Fatal(err)
	}
	var d CommandDocument
	if json.Unmarshal(raw, &d) != nil || !d.Domain().Equivalent(c) || !c.Kind.DurableResult() {
		t.Fatal("wire or replay mismatch")
	}
	v := d.Domain()
	v.Control.Action = "restart"
	if v.Validate() != nil || v.Equivalent(c) {
		t.Fatal("different actions share identity")
	}
	v.Control.Action = "remove"
	if v.Validate() == nil {
		t.Fatal("unexpected action accepted")
	}
	v = d.Domain()
	v.Control.RuntimeID = "abc"
	if v.Validate() == nil {
		t.Fatal("prefix accepted")
	}
	v = d.Domain()
	v.RuntimeProbe = &RuntimeProbeCommand{RuntimeTargetID: "target"}
	if v.Validate() == nil {
		t.Fatal("mixed payload accepted")
	}
}

func TestResourceCommandReplay(t *testing.T) {
	c := AgentCommand{Kind: AgentCommandContainerControl, ID: "id", Deadline: time.Now().Add(time.Minute), Control: &ContainerControl{OrganizationID: "org", ProjectID: "project", RuntimeTargetID: "target", ManagedHostID: "host", Action: "network_create", Name: "private"}}
	if c.Validate() != nil {
		t.Fatal(c.Validate())
	}
	other := NewCommandDocument(c).Domain()
	if !other.Equivalent(c) {
		t.Fatal("wire mismatch")
	}
	other.Control.Name = "another"
	if other.Equivalent(c) {
		t.Fatal("resource name missing from fingerprint")
	}
	other.Control.Action = "network_connect"
	if other.Validate() == nil {
		t.Fatal("missing container")
	}
}
