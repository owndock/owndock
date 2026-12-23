package agentruntime

import (
	"context"
	"io"
	"iter"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

type agentImagePullStub struct{}

func (agentImagePullStub) Read([]byte) (int, error) { return 0, io.EOF }
func (agentImagePullStub) Close() error             { return nil }
func (agentImagePullStub) JSONMessages(
	context.Context,
) iter.Seq2[jsonstream.Message, error] {
	return func(func(jsonstream.Message, error) bool) {}
}
func (agentImagePullStub) Wait(context.Context) error { return nil }

type agentDockerEngineStub struct {
	containers        map[string]mobyclient.ContainerInspectResult
	names             map[string]string
	nextID            int
	imageExists       bool
	pullAuth          string
	pullCount         int
	unhealthy         bool
	ingressNetwork    bool
	createdNetworking *network.NetworkingConfig
}

func newAgentDockerEngineStub() *agentDockerEngineStub {
	return &agentDockerEngineStub{
		containers:     make(map[string]mobyclient.ContainerInspectResult),
		names:          make(map[string]string),
		ingressNetwork: true,
	}
}

func (e *agentDockerEngineStub) Ping(
	context.Context,
	mobyclient.PingOptions,
) (mobyclient.PingResult, error) {
	return mobyclient.PingResult{}, nil
}

func (e *agentDockerEngineStub) ImageInspect(
	context.Context,
	string,
	...mobyclient.ImageInspectOption,
) (mobyclient.ImageInspectResult, error) {
	if !e.imageExists {
		return mobyclient.ImageInspectResult{}, cerrdefs.ErrNotFound
	}
	return mobyclient.ImageInspectResult{}, nil
}

func (e *agentDockerEngineStub) ImagePull(
	_ context.Context,
	_ string,
	options mobyclient.ImagePullOptions,
) (mobyclient.ImagePullResponse, error) {
	e.pullCount++
	e.pullAuth = options.RegistryAuth
	e.imageExists = true
	return agentImagePullStub{}, nil
}

func (e *agentDockerEngineStub) ContainerInspect(
	_ context.Context,
	name string,
	_ mobyclient.ContainerInspectOptions,
) (mobyclient.ContainerInspectResult, error) {
	id := name
	if namedID := e.names[name]; namedID != "" {
		id = namedID
	}
	result, exists := e.containers[id]
	if !exists {
		return mobyclient.ContainerInspectResult{}, cerrdefs.ErrNotFound
	}
	return result, nil
}

func (e *agentDockerEngineStub) ContainerCreate(
	_ context.Context,
	options mobyclient.ContainerCreateOptions,
) (mobyclient.ContainerCreateResult, error) {
	e.createdNetworking = options.NetworkingConfig
	e.nextID++
	id := "container-" + strconv.Itoa(e.nextID)
	e.containers[id] = mobyclient.ContainerInspectResult{
		Container: container.InspectResponse{
			ID:     id,
			Config: options.Config,
			State: &container.State{
				Status: container.StateCreated,
			},
		},
	}
	e.names[options.Name] = id
	return mobyclient.ContainerCreateResult{ID: id}, nil
}

func (e *agentDockerEngineStub) NetworkInspect(
	_ context.Context,
	name string,
	_ mobyclient.NetworkInspectOptions,
) (mobyclient.NetworkInspectResult, error) {
	if !e.ingressNetwork || name != agentprotocol.ManagedIngressNetwork {
		return mobyclient.NetworkInspectResult{}, cerrdefs.ErrNotFound
	}
	return mobyclient.NetworkInspectResult{Network: network.Inspect{Network: network.Network{
		Name: name, Driver: "bridge", Scope: "local",
	}}}, nil
}

func (e *agentDockerEngineStub) ContainerStart(
	_ context.Context,
	id string,
	_ mobyclient.ContainerStartOptions,
) (mobyclient.ContainerStartResult, error) {
	result := e.containers[id]
	result.Container.State = &container.State{
		Status:  container.StateRunning,
		Running: true,
	}
	if result.Container.Config.Healthcheck != nil {
		status := container.Healthy
		if e.unhealthy {
			status = container.Unhealthy
		}
		result.Container.State.Health = &container.Health{Status: status}
	}
	e.containers[id] = result
	return mobyclient.ContainerStartResult{}, nil
}

func (e *agentDockerEngineStub) ContainerRemove(
	_ context.Context,
	id string,
	_ mobyclient.ContainerRemoveOptions,
) (mobyclient.ContainerRemoveResult, error) {
	if namedID := e.names[id]; namedID != "" {
		id = namedID
	}
	if _, exists := e.containers[id]; !exists {
		return mobyclient.ContainerRemoveResult{}, cerrdefs.ErrNotFound
	}
	delete(e.containers, id)
	for name, namedID := range e.names {
		if namedID == id {
			delete(e.names, name)
		}
	}
	return mobyclient.ContainerRemoveResult{}, nil
}

func (e *agentDockerEngineStub) ContainerRename(
	_ context.Context,
	id string,
	options mobyclient.ContainerRenameOptions,
) (mobyclient.ContainerRenameResult, error) {
	if _, exists := e.containers[id]; !exists {
		return mobyclient.ContainerRenameResult{}, cerrdefs.ErrNotFound
	}
	if occupied := e.names[options.NewName]; occupied != "" &&
		occupied != id {
		return mobyclient.ContainerRenameResult{},
			cerrdefs.ErrAlreadyExists
	}
	for name, namedID := range e.names {
		if namedID == id {
			delete(e.names, name)
		}
	}
	e.names[options.NewName] = id
	return mobyclient.ContainerRenameResult{}, nil
}

func (*agentDockerEngineStub) Close() error { return nil }

func TestAgentDockerDeploymentPrepareIsIdempotentAndForwardsAuth(
	t *testing.T,
) {
	executor, engine := newDeploymentExecutor(t)
	command := deploymentCommand(
		"prepare-1",
		agentprotocol.AgentCommandDeploymentPrepare,
	)
	command.Deployment.RegistryAuthorization = []byte("encoded-auth")
	first, err := executor.Execute(t.Context(), command)
	if err != nil || first.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("first result = %+v, error = %v", first, err)
	}
	second, err := executor.Execute(t.Context(), command)
	if err != nil || !first.Equivalent(second) {
		t.Fatalf("second result = %+v, error = %v", second, err)
	}
	if engine.pullCount != 1 || engine.pullAuth != "encoded-auth" {
		t.Fatalf(
			"pull count = %d, auth = %q",
			engine.pullCount,
			engine.pullAuth,
		)
	}
}

func TestAgentCutoverReleaseIsExactDurableAndReclaimsCapacity(t *testing.T) {
	stateDirectory := filepath.Join(t.TempDir(), "state")
	cache, err := NewFileResultCache(stateDirectory, 16)
	if err != nil {
		t.Fatal(err)
	}
	cutovers, err := NewFileCutoverStore(stateDirectory, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cutovers.Observe(
		"owndock-project-1-app-1", "deployment-2", 2,
	); err != nil {
		t.Fatal(err)
	}
	executor, err := NewDockerExecutor(
		"/var/run/docker.sock", cache, cutovers,
	)
	if err != nil {
		t.Fatal(err)
	}
	command := cutoverReleaseCommand("release-1", "deployment-1", 2)
	result, err := executor.Execute(t.Context(), command)
	if err != nil || result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "cutover_conflict" {
		t.Fatalf("mismatched release = %+v, %v", result, err)
	}
	if _, err := cutovers.Observe(
		"owndock-project-2-app-2", "deployment-1", 1,
	); err == nil {
		t.Fatal("mismatched release reclaimed capacity")
	}

	command = cutoverReleaseCommand("release-2", "deployment-2", 2)
	first, err := executor.Execute(t.Context(), command)
	if err != nil || first.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("exact release = %+v, %v", first, err)
	}
	second, err := executor.Execute(t.Context(), command)
	if err != nil || !first.Equivalent(second) {
		t.Fatalf("release replay = %+v, %v", second, err)
	}
	if _, err := cutovers.Observe(
		"owndock-project-2-app-2", "deployment-1", 1,
	); err != nil {
		t.Fatalf("released capacity = %v", err)
	}
}

func TestAgentRuntimeRemovalRequiresExactWatermarkAndKeepsIt(t *testing.T) {
	executor, engine := newDeploymentExecutor(t)
	const containerName = "owndock-project-1-app-1"
	if _, err := executor.cutovers.Observe(containerName, "deployment-2", 2); err != nil {
		t.Fatal(err)
	}
	addManagedContainer(
		engine, containerName, containerName, "deployment-2", 7, 2, true,
	)

	mismatch := cutoverCommand(
		"remove-mismatch", agentprotocol.AgentCommandRuntimeRemove,
		"deployment-1", 2,
	)
	result, err := executor.Execute(t.Context(), mismatch)
	if err != nil || result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "cutover_conflict" {
		t.Fatalf("mismatched removal = %+v, %v", result, err)
	}
	if _, err := engine.ContainerInspect(
		t.Context(), containerName, mobyclient.ContainerInspectOptions{},
	); err != nil {
		t.Fatalf("mismatched removal touched container: %v", err)
	}

	remove := cutoverCommand(
		"remove-exact", agentprotocol.AgentCommandRuntimeRemove,
		"deployment-2", 2,
	)
	result, err = executor.Execute(t.Context(), remove)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("exact removal = %+v, %v", result, err)
	}
	if _, err := engine.ContainerInspect(
		t.Context(), containerName, mobyclient.ContainerInspectOptions{},
	); !cerrdefs.IsNotFound(err) {
		t.Fatalf("runtime container still exists: %v", err)
	}
	if err := executor.cutovers.ProtectsRemoval(containerName, "deployment-2", 2); err != nil {
		t.Fatalf("removal released watermark early: %v", err)
	}

	release := cutoverCommand(
		"release-after-remove", agentprotocol.AgentCommandCutoverRelease,
		"deployment-2", 2,
	)
	result, err = executor.Execute(t.Context(), release)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("release after removal = %+v, %v", result, err)
	}
}

func TestAgentDockerDeploymentStagesAndActivatesCandidate(t *testing.T) {
	executor, engine := newDeploymentExecutor(t)
	stage := deploymentCommand(
		"stage-1",
		agentprotocol.AgentCommandDeploymentStage,
	)
	addManagedContainer(
		engine,
		stage.Deployment.ContainerName,
		"old-container",
		"old-deployment",
		1,
		0,
		true,
	)
	result, err := executor.Execute(t.Context(), stage)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("stage result = %+v, error = %v", result, err)
	}
	candidateName := candidateContainerName(*stage.Deployment)
	candidate, err := engine.ContainerInspect(
		t.Context(),
		candidateName,
		mobyclient.ContainerInspectOptions{},
	)
	if err != nil ||
		candidate.Container.Config.Labels[organizationLabel] != "organization-1" ||
		candidate.Container.Config.Labels[projectLabel] != "project-1" ||
		candidate.Container.Config.Labels[releaseLabel] != "release-1" ||
		candidate.Container.Config.Labels[runtimeTargetLabel] != "target-1" ||
		candidate.Container.Config.Labels[managedHostLabel] != "host-1" ||
		candidate.Container.Config.Env[0] != "MODE=production" ||
		!candidate.Container.State.Running {
		t.Fatalf("candidate = %+v, error = %v", candidate, err)
	}

	activate := deploymentCommand(
		"activate-1",
		agentprotocol.AgentCommandDeploymentActivate,
	)
	result, err = executor.Execute(t.Context(), activate)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("activate result = %+v, error = %v", result, err)
	}
	current, err := engine.ContainerInspect(
		t.Context(),
		activate.Deployment.ContainerName,
		mobyclient.ContainerInspectOptions{},
	)
	if err != nil || !ownsExecution(current, *activate.Deployment) {
		t.Fatalf("current = %+v, error = %v", current, err)
	}
	if _, exists := engine.containers["old-container"]; !exists {
		t.Fatal("previous managed container was removed before drain")
	}
	retire := deploymentCommand(
		"retire-1",
		agentprotocol.AgentCommandDeploymentRetire,
	)
	result, err = executor.Execute(t.Context(), retire)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("retire result = %+v, error = %v", result, err)
	}
	if _, exists := engine.containers["old-container"]; exists {
		t.Fatal("previous managed container was not retired after drain")
	}
}

func TestAgentDockerDeploymentManagedIngressUsesFixedNetworkAndAlias(t *testing.T) {
	executor, engine := newDeploymentExecutor(t)
	stage := deploymentCommand("stage-ingress", agentprotocol.AgentCommandDeploymentStage)
	stage.Deployment.ManagedIngress = true
	result, err := executor.Execute(t.Context(), stage)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("stage result = %+v, error = %v", result, err)
	}
	alias, err := agentprotocol.DeploymentBackendAlias(stage.Deployment.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := engine.createdNetworking.EndpointsConfig[agentprotocol.ManagedIngressNetwork]
	if endpoint == nil || len(endpoint.Aliases) != 1 || endpoint.Aliases[0] != alias {
		t.Fatalf("managed ingress endpoint = %#v", endpoint)
	}

	executor, engine = newDeploymentExecutor(t)
	engine.ingressNetwork = false
	stage = deploymentCommand("stage-no-ingress", agentprotocol.AgentCommandDeploymentStage)
	stage.Deployment.ManagedIngress = true
	result, err = executor.Execute(t.Context(), stage)
	if err != nil || result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "ingress_unavailable" {
		t.Fatalf("missing network result = %+v, error = %v", result, err)
	}
}

func TestAgentDockerDeploymentRejectsDelayedOlderActivation(t *testing.T) {
	executor, engine := newDeploymentExecutor(t)
	olderStage := deploymentCommand(
		"stage-older",
		agentprotocol.AgentCommandDeploymentStage,
	)
	olderStage.Deployment.DeploymentID = "deployment-older"
	olderStage.Deployment.CutoverSequence = 10
	newerStage := deploymentCommand(
		"stage-newer",
		agentprotocol.AgentCommandDeploymentStage,
	)
	newerStage.Deployment.DeploymentID = "deployment-newer"
	newerStage.Deployment.CutoverSequence = 11

	for _, command := range []agentprotocol.AgentCommand{
		olderStage,
		newerStage,
	} {
		result, err := executor.Execute(t.Context(), command)
		if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
			t.Fatalf(
				"%s result = %+v, error = %v",
				command.ID,
				result,
				err,
			)
		}
	}

	newerActivate := deploymentCommand(
		"activate-newer",
		agentprotocol.AgentCommandDeploymentActivate,
	)
	newerActivate.Deployment.DeploymentID = newerStage.Deployment.DeploymentID
	newerActivate.Deployment.CutoverSequence =
		newerStage.Deployment.CutoverSequence
	result, err := executor.Execute(t.Context(), newerActivate)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("newer activate result = %+v, error = %v", result, err)
	}

	olderActivate := deploymentCommand(
		"activate-older-delayed",
		agentprotocol.AgentCommandDeploymentActivate,
	)
	olderActivate.Deployment.DeploymentID = olderStage.Deployment.DeploymentID
	olderActivate.Deployment.CutoverSequence =
		olderStage.Deployment.CutoverSequence
	result, err = executor.Execute(t.Context(), olderActivate)
	if err != nil ||
		result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "stale_execution" {
		t.Fatalf("older activate result = %+v, error = %v", result, err)
	}

	current, err := engine.ContainerInspect(
		t.Context(),
		newerActivate.Deployment.ContainerName,
		mobyclient.ContainerInspectOptions{},
	)
	if err != nil || !ownsExecution(current, *newerActivate.Deployment) {
		t.Fatalf("stable container = %+v, error = %v", current, err)
	}
	if _, err := engine.ContainerInspect(
		t.Context(),
		candidateContainerName(*olderStage.Deployment),
		mobyclient.ContainerInspectOptions{},
	); !cerrdefs.IsNotFound(err) {
		t.Fatalf("delayed older candidate was not cleaned up: %v", err)
	}
}

func TestAgentDockerDeploymentRejectsOlderCommandAfterRestartWithoutStableContainer(
	t *testing.T,
) {
	stateDirectory := filepath.Join(t.TempDir(), "state")
	firstExecutor, _ := newDeploymentExecutorAt(t, stateDirectory)
	newer := deploymentCommand(
		"prepare-newer",
		agentprotocol.AgentCommandDeploymentPrepare,
	)
	newer.Deployment.DeploymentID = "deployment-newer"
	newer.Deployment.CutoverSequence = 20
	result, err := firstExecutor.Execute(t.Context(), newer)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("newer prepare result = %+v, error = %v", result, err)
	}

	restartedExecutor, restartedEngine := newDeploymentExecutorAt(
		t,
		stateDirectory,
	)
	older := deploymentCommand(
		"stage-older-after-restart",
		agentprotocol.AgentCommandDeploymentStage,
	)
	older.Deployment.DeploymentID = "deployment-older"
	older.Deployment.CutoverSequence = 19
	result, err = restartedExecutor.Execute(t.Context(), older)
	if err != nil ||
		result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "stale_execution" {
		t.Fatalf("older stage result = %+v, error = %v", result, err)
	}
	if len(restartedEngine.containers) != 0 {
		t.Fatalf(
			"older command created containers after restart: %+v",
			restartedEngine.containers,
		)
	}
	addManagedContainer(
		restartedEngine,
		candidateContainerName(*older.Deployment),
		"older-candidate",
		older.Deployment.DeploymentID,
		older.Deployment.FencingToken,
		older.Deployment.CutoverSequence,
		true,
	)
	cancelOlder := deploymentCommand(
		"cancel-older-after-restart",
		agentprotocol.AgentCommandDeploymentCancel,
	)
	cancelOlder.Deployment.DeploymentID = older.Deployment.DeploymentID
	cancelOlder.Deployment.CutoverSequence =
		older.Deployment.CutoverSequence
	result, err = restartedExecutor.Execute(t.Context(), cancelOlder)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("older cancel result = %+v, error = %v", result, err)
	}
	if _, err := restartedEngine.ContainerInspect(
		t.Context(),
		candidateContainerName(*older.Deployment),
		mobyclient.ContainerInspectOptions{},
	); !cerrdefs.IsNotFound(err) {
		t.Fatalf("older candidate was not cleaned after restart: %v", err)
	}
	older.ID = "stage-older-after-cancel"
	result, err = restartedExecutor.Execute(t.Context(), older)
	if err != nil || result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "stale_execution" {
		t.Fatalf("older stage after cancel = %+v, error = %v", result, err)
	}
}

func TestAgentDockerDeploymentRejectsUnsafeCutoverAndStaleFence(
	t *testing.T,
) {
	t.Run("unmanaged stable name", func(t *testing.T) {
		executor, engine := newDeploymentExecutor(t)
		stage := deploymentCommand(
			"stage-1",
			agentprotocol.AgentCommandDeploymentStage,
		)
		addUnmanagedContainer(
			engine,
			stage.Deployment.ContainerName,
			"user-container",
		)
		result, err := executor.Execute(t.Context(), stage)
		if err != nil ||
			result.Status != agentprotocol.AgentCommandSucceeded {
			t.Fatalf("stage result = %+v, error = %v", result, err)
		}
		activate := deploymentCommand(
			"activate-1",
			agentprotocol.AgentCommandDeploymentActivate,
		)
		result, err = executor.Execute(t.Context(), activate)
		if err != nil ||
			result.Status != agentprotocol.AgentCommandFailed ||
			result.ErrorCode != "runtime_conflict" {
			t.Fatalf("activate result = %+v, error = %v", result, err)
		}
		if engine.names[activate.Deployment.ContainerName] !=
			"user-container" {
			t.Fatal("unmanaged container was replaced")
		}
	})

	t.Run("newer fence", func(t *testing.T) {
		executor, engine := newDeploymentExecutor(t)
		stage := deploymentCommand(
			"stage-1",
			agentprotocol.AgentCommandDeploymentStage,
		)
		addManagedContainer(
			engine,
			stage.Deployment.ContainerName,
			"newer",
			stage.Deployment.DeploymentID,
			stage.Deployment.FencingToken+1,
			stage.Deployment.CutoverSequence,
			true,
		)
		result, err := executor.Execute(t.Context(), stage)
		if err != nil ||
			result.Status != agentprotocol.AgentCommandFailed ||
			result.ErrorCode != "stale_execution" {
			t.Fatalf("stage result = %+v, error = %v", result, err)
		}
	})
}

func TestAgentDockerDeploymentCleansUnhealthyCandidateAndSafeCancel(
	t *testing.T,
) {
	executor, engine := newDeploymentExecutor(t)
	engine.unhealthy = true
	stage := deploymentCommand(
		"stage-1",
		agentprotocol.AgentCommandDeploymentStage,
	)
	stage.Deployment.RuntimeSpec.HealthCheck = &runtimespec.HealthCheck{
		Command:         []string{"/health"},
		IntervalSeconds: 1,
		TimeoutSeconds:  1,
		Retries:         1,
	}
	result, err := executor.Execute(t.Context(), stage)
	if err != nil ||
		result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "runtime_error" {
		t.Fatalf("stage result = %+v, error = %v", result, err)
	}
	if _, err := engine.ContainerInspect(
		t.Context(),
		candidateContainerName(*stage.Deployment),
		mobyclient.ContainerInspectOptions{},
	); !cerrdefs.IsNotFound(err) {
		t.Fatalf("unhealthy candidate error = %v", err)
	}

	engine.unhealthy = false
	cancel := deploymentCommand(
		"cancel-1",
		agentprotocol.AgentCommandDeploymentCancel,
	)
	addManagedContainer(
		engine,
		cancel.Deployment.ContainerName,
		"newer-deployment",
		"other-deployment",
		1,
		cancel.Deployment.CutoverSequence+1,
		true,
	)
	result, err = executor.Execute(t.Context(), cancel)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("cancel result = %+v, error = %v", result, err)
	}
	if _, exists := engine.containers["newer-deployment"]; !exists {
		t.Fatal("cancel removed a different deployment")
	}
}

func TestAgentDockerDeploymentCancelRestoresPreviousAndTombstonesExecution(t *testing.T) {
	executor, engine := newDeploymentExecutor(t)
	cancel := deploymentCommand(
		"cancel-activated",
		agentprotocol.AgentCommandDeploymentCancel,
	)
	deployment := *cancel.Deployment
	addManagedContainer(
		engine,
		deployment.ContainerName,
		"current-container",
		deployment.DeploymentID,
		deployment.FencingToken,
		deployment.CutoverSequence,
		true,
	)
	addManagedContainer(
		engine,
		previousContainerName(deployment),
		"previous-container",
		"previous-deployment",
		1,
		deployment.CutoverSequence-1,
		true,
	)
	result, err := executor.Execute(t.Context(), cancel)
	if err != nil || result.Status != agentprotocol.AgentCommandSucceeded {
		t.Fatalf("cancel result = %+v, error = %v", result, err)
	}
	restored, err := engine.ContainerInspect(
		t.Context(), deployment.ContainerName, mobyclient.ContainerInspectOptions{},
	)
	if err != nil || restored.Container.ID != "previous-container" {
		t.Fatalf("restored = %+v, error = %v", restored.Container, err)
	}
	delayed := deploymentCommand(
		"delayed-stage-after-cancel",
		agentprotocol.AgentCommandDeploymentStage,
	)
	result, err = executor.Execute(t.Context(), delayed)
	if err != nil || result.Status != agentprotocol.AgentCommandFailed ||
		result.ErrorCode != "stale_execution" {
		t.Fatalf("delayed stage = %+v, error = %v", result, err)
	}
}

func newDeploymentExecutor(
	t *testing.T,
) (*DockerExecutor, *agentDockerEngineStub) {
	t.Helper()
	return newDeploymentExecutorAt(
		t,
		filepath.Join(t.TempDir(), "state"),
	)
}

func newDeploymentExecutorAt(
	t *testing.T,
	stateDirectory string,
) (*DockerExecutor, *agentDockerEngineStub) {
	t.Helper()
	cache, err := NewFileResultCache(stateDirectory, 16)
	if err != nil {
		t.Fatal(err)
	}
	cutovers, err := NewFileCutoverStore(stateDirectory, 16)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewDockerExecutor(
		"/var/run/docker.sock",
		cache,
		cutovers,
	)
	if err != nil {
		t.Fatal(err)
	}
	engine := newAgentDockerEngineStub()
	executor.newDeploymentEngine = func(
		string,
	) (dockerDeploymentEngine, error) {
		return engine, nil
	}
	executor.pollInterval = time.Millisecond
	return executor, engine
}

func deploymentCommand(
	commandID string,
	kind agentprotocol.AgentCommandKind,
) agentprotocol.AgentCommand {
	deployment := &agentprotocol.DeploymentCommand{
		DeploymentID:    "deployment-1",
		WorkerID:        "worker-1",
		FencingToken:    2,
		CutoverSequence: 1,
		RuntimeTargetID: "target-1",
		ContainerName:   "owndock-project-1-app-1",
	}
	switch kind {
	case agentprotocol.AgentCommandDeploymentPrepare:
		deployment.ImageDigest = testImageDigest()
	case agentprotocol.AgentCommandDeploymentStage:
		deployment.OrganizationID = "organization-1"
		deployment.ProjectID = "project-1"
		deployment.ReleaseID = "release-1"
		deployment.ApplicationID = "application-1"
		deployment.EnvironmentID = "environment-1"
		deployment.ManagedHostID = "host-1"
		deployment.ImageDigest = testImageDigest()
		deployment.RuntimeSpec = runtimespec.Spec{
			EnvironmentKeys: []string{"MODE", telemetryidentity.EnvironmentVariable},
			Resources: runtimespec.Resources{
				CPUMilli:    runtimespec.DefaultCPUMilli,
				MemoryBytes: runtimespec.DefaultMemoryBytes,
			},
		}
		deployment.Environment = []string{"MODE=production", telemetryidentity.EnvironmentVariable + "=" + strings.Repeat("A", 43)}
	}
	return agentprotocol.AgentCommand{
		ID:         commandID,
		Kind:       kind,
		Deadline:   time.Now().Add(time.Minute),
		Deployment: deployment,
	}
}

func TestTraceEnvironmentReplacesUntrustedResourceIdentity(t *testing.T) {
	command := deploymentCommand("stage-trace", agentprotocol.AgentCommandDeploymentStage)
	command.Deployment.Environment = append(command.Deployment.Environment, "OTEL_RESOURCE_ATTRIBUTES=owndock.project.id=spoofed,secret=value")
	environment := traceEnvironment(*command.Deployment)
	if len(environment) != 2 || environment[0] != "MODE=production" ||
		!strings.Contains(environment[1], "owndock.project.id=project-1") || strings.Contains(environment[1], "spoofed") ||
		!strings.Contains(environment[1], "owndock.managed_host.id=host-1") {
		t.Fatalf("trace environment = %#v", environment)
	}
	if !strings.Contains(environment[1], "owndock.telemetry.proof="+strings.Repeat("A", 43)) {
		t.Fatalf("trace proof missing from environment = %#v", environment)
	}
}

func TestTelemetryEnvironmentAddsCollectorDefaultsForManagedIngress(t *testing.T) {
	command := deploymentCommand("stage-telemetry", agentprotocol.AgentCommandDeploymentStage)
	command.Deployment.ManagedIngress = true
	environment := traceEnvironment(*command.Deployment)
	joined := strings.Join(environment, "\n")
	if !strings.Contains(joined, "OTEL_EXPORTER_OTLP_ENDPOINT=http://owndock-collector:4318") ||
		!strings.Contains(joined, "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf") {
		t.Fatalf("managed telemetry defaults missing: %#v", environment)
	}
	command.Deployment.Environment = append(command.Deployment.Environment,
		"OTEL_EXPORTER_OTLP_ENDPOINT=http://custom-collector:4318", "OTEL_EXPORTER_OTLP_PROTOCOL=grpc")
	environment = traceEnvironment(*command.Deployment)
	joined = strings.Join(environment, "\n")
	if strings.Count(joined, "OTEL_EXPORTER_OTLP_ENDPOINT=") != 1 || strings.Count(joined, "OTEL_EXPORTER_OTLP_PROTOCOL=") != 1 ||
		!strings.Contains(joined, "OTEL_EXPORTER_OTLP_ENDPOINT=http://custom-collector:4318") || !strings.Contains(joined, "OTEL_EXPORTER_OTLP_PROTOCOL=grpc") {
		t.Fatalf("explicit telemetry settings were not preserved: %#v", environment)
	}
}

func cutoverReleaseCommand(
	commandID, deploymentID string,
	sequence uint64,
) agentprotocol.AgentCommand {
	return cutoverCommand(
		commandID, agentprotocol.AgentCommandCutoverRelease,
		deploymentID, sequence,
	)
}

func cutoverCommand(
	commandID string,
	kind agentprotocol.AgentCommandKind,
	deploymentID string,
	sequence uint64,
) agentprotocol.AgentCommand {
	return agentprotocol.AgentCommand{
		ID:       commandID,
		Kind:     kind,
		Deadline: time.Now().Add(time.Minute),
		Cutover: &agentprotocol.CutoverCommand{
			DeploymentID:    deploymentID,
			CutoverSequence: sequence,
			RuntimeTargetID: "target-1",
			ContainerName:   "owndock-project-1-app-1",
		},
	}
}

func testImageDigest() string {
	return "registry.example/team/api@sha256:" +
		strings.Repeat("a", 64)
}

func addManagedContainer(
	engine *agentDockerEngineStub,
	name string,
	id string,
	deploymentID string,
	fencingToken uint64,
	cutoverSequence uint64,
	running bool,
) {
	engine.containers[id] = mobyclient.ContainerInspectResult{
		Container: container.InspectResponse{
			ID: id,
			Config: &container.Config{Labels: map[string]string{
				deploymentLabel: deploymentID,
				fencingLabel:    strconv.FormatUint(fencingToken, 10),
				cutoverSequenceLabel: strconv.FormatUint(
					cutoverSequence,
					10,
				),
			}},
			State: &container.State{
				Status:  container.StateRunning,
				Running: running,
			},
		},
	}
	engine.names[name] = id
}

func addUnmanagedContainer(
	engine *agentDockerEngineStub,
	name string,
	id string,
) {
	engine.containers[id] = mobyclient.ContainerInspectResult{
		Container: container.InspectResponse{
			ID:     id,
			Config: &container.Config{},
			State: &container.State{
				Status:  container.StateRunning,
				Running: true,
			},
		},
	}
	engine.names[name] = id
}
