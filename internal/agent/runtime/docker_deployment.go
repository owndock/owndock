package agentruntime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

const (
	deploymentLabel      = runtimeidentity.DeploymentIDLabel
	fencingLabel         = runtimeidentity.FencingTokenLabel
	cutoverSequenceLabel = runtimeidentity.CutoverSequenceLabel
	organizationLabel    = runtimeidentity.OrganizationIDLabel
	projectLabel         = runtimeidentity.ProjectIDLabel
	applicationLabel     = runtimeidentity.ApplicationIDLabel
	environmentLabel     = runtimeidentity.EnvironmentIDLabel
	releaseLabel         = runtimeidentity.ReleaseIDLabel
	runtimeTargetLabel   = runtimeidentity.RuntimeTargetIDLabel
	managedHostLabel     = runtimeidentity.ManagedHostIDLabel
)

type dockerDeploymentEngine interface {
	Ping(context.Context, mobyclient.PingOptions) (mobyclient.PingResult, error)
	ImageInspect(
		context.Context,
		string,
		...mobyclient.ImageInspectOption,
	) (mobyclient.ImageInspectResult, error)
	ImagePull(
		context.Context,
		string,
		mobyclient.ImagePullOptions,
	) (mobyclient.ImagePullResponse, error)
	ContainerInspect(
		context.Context,
		string,
		mobyclient.ContainerInspectOptions,
	) (mobyclient.ContainerInspectResult, error)
	ContainerCreate(
		context.Context,
		mobyclient.ContainerCreateOptions,
	) (mobyclient.ContainerCreateResult, error)
	ContainerStart(
		context.Context,
		string,
		mobyclient.ContainerStartOptions,
	) (mobyclient.ContainerStartResult, error)
	ContainerRemove(
		context.Context,
		string,
		mobyclient.ContainerRemoveOptions,
	) (mobyclient.ContainerRemoveResult, error)
	ContainerRename(
		context.Context,
		string,
		mobyclient.ContainerRenameOptions,
	) (mobyclient.ContainerRenameResult, error)
	NetworkInspect(
		context.Context,
		string,
		mobyclient.NetworkInspectOptions,
	) (mobyclient.NetworkInspectResult, error)
	Close() error
}

type dockerDeploymentEngineFactory func(string) (dockerDeploymentEngine, error)

type deploymentExecutionError struct {
	code  string
	cause error
}

func (e *deploymentExecutionError) Error() string {
	return e.code
}

func (e *deploymentExecutionError) Unwrap() error {
	return e.cause
}

func (e *DockerExecutor) executeDeployment(
	ctx context.Context,
	command agentprotocol.AgentCommand,
) (agentprotocol.AgentCommandResult, error) {
	stale := false
	if command.Kind == agentprotocol.AgentCommandDeploymentCancel {
		if err := e.cutovers.Cancel(
			command.Deployment.ContainerName,
			command.Deployment.DeploymentID,
			command.Deployment.CutoverSequence,
		); err != nil {
			code := "runtime_configuration"
			if errors.Is(err, ErrCutoverConflict) {
				code = "stale_execution"
			}
			return deploymentResult(command.ID, code), nil
		}
	} else {
		var watermarkError error
		stale, watermarkError = e.cutovers.Observe(
			command.Deployment.ContainerName,
			command.Deployment.DeploymentID,
			command.Deployment.CutoverSequence,
		)
		if watermarkError != nil {
			return deploymentResult(
				command.ID,
				"runtime_configuration",
			), nil
		}
		if stale &&
			command.Kind ==
				agentprotocol.AgentCommandDeploymentPrepare {
			return deploymentResult(command.ID, "stale_execution"), nil
		}
	}
	engine, err := e.newDeploymentEngine(e.socketPath)
	if err != nil {
		return deploymentResult(command.ID, "runtime_configuration"), nil
	}
	defer func() { _ = engine.Close() }()
	if stale {
		removeNamedOwnedCandidate(*command.Deployment, engine)
		return deploymentResult(command.ID, "stale_execution"), nil
	}

	switch command.Kind {
	case agentprotocol.AgentCommandDeploymentPrepare:
		err = prepareDeployment(ctx, engine, *command.Deployment)
	case agentprotocol.AgentCommandDeploymentStage:
		err = e.stageDeployment(ctx, engine, *command.Deployment)
	case agentprotocol.AgentCommandDeploymentActivate:
		err = activateDeployment(ctx, engine, *command.Deployment)
	case agentprotocol.AgentCommandDeploymentRetire:
		err = retirePreviousDeployment(ctx, engine, *command.Deployment)
	case agentprotocol.AgentCommandDeploymentCancel:
		err = cancelDeployment(ctx, engine, *command.Deployment)
	default:
		return agentprotocol.AgentCommandResult{}, agentprotocol.ErrCommandInvalid
	}
	if err == nil {
		return deploymentResult(command.ID, ""), nil
	}
	if contextError := ctx.Err(); contextError != nil {
		return agentprotocol.AgentCommandResult{}, contextError
	}
	var executionError *deploymentExecutionError
	if errors.As(err, &executionError) {
		return deploymentResult(command.ID, executionError.code), nil
	}
	return deploymentResult(command.ID, "runtime_error"), nil
}

func prepareDeployment(
	ctx context.Context,
	engine dockerDeploymentEngine,
	deployment agentprotocol.DeploymentCommand,
) error {
	if _, err := engine.Ping(ctx, mobyclient.PingOptions{}); err != nil {
		return deploymentError("target_unreachable", err)
	}
	if _, err := engine.ImageInspect(ctx, deployment.ImageDigest); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return deploymentError("runtime_error", err)
	}
	pull, err := engine.ImagePull(
		ctx,
		deployment.ImageDigest,
		mobyclient.ImagePullOptions{
			RegistryAuth: string(deployment.RegistryAuthorization),
		},
	)
	if err != nil {
		return deploymentError("image_pull", err)
	}
	if err := pull.Wait(ctx); err != nil {
		return deploymentError("image_pull", err)
	}
	return nil
}

func (e *DockerExecutor) stageDeployment(
	ctx context.Context,
	engine dockerDeploymentEngine,
	deployment agentprotocol.DeploymentCommand,
) error {
	if deployment.ManagedIngress {
		managedNetwork, err := engine.NetworkInspect(
			ctx,
			agentprotocol.ManagedIngressNetwork,
			mobyclient.NetworkInspectOptions{},
		)
		if err != nil || managedNetwork.Network.Name != agentprotocol.ManagedIngressNetwork ||
			managedNetwork.Network.Driver != "bridge" || managedNetwork.Network.Scope != "local" ||
			managedNetwork.Network.Ingress || managedNetwork.Network.ConfigOnly {
			return deploymentError("ingress_unavailable", err)
		}
	}
	current, err := inspectContainer(ctx, engine, deployment.ContainerName)
	switch {
	case err == nil && hasNewerFence(current, deployment):
		removeNamedOwnedCandidate(deployment, engine)
		return deploymentError("stale_execution", nil)
	case err == nil && ownsExecution(current, deployment):
		return e.waitUntilReady(
			ctx,
			engine,
			current.Container.ID,
			deployment,
		)
	case err != nil && !cerrdefs.IsNotFound(err):
		return deploymentError("runtime_error", err)
	}

	candidateName := candidateContainerName(deployment)
	candidate, err := inspectContainer(ctx, engine, candidateName)
	var candidateID string
	switch {
	case err == nil && hasNewerFence(candidate, deployment):
		return deploymentError("stale_execution", nil)
	case err == nil && ownsExecution(candidate, deployment):
		candidateID = candidate.Container.ID
	case err == nil:
		return deploymentError("runtime_conflict", nil)
	case !cerrdefs.IsNotFound(err):
		return deploymentError("runtime_error", err)
	}
	if candidateID == "" {
		opts := dockerCreateOptions(deployment, candidateName)
		if !attachResources(ctx, engine, deployment, &opts) {
			return deploymentError("runtime_conflict", nil)
		}
		created, createError := engine.ContainerCreate(ctx, opts)
		if createError != nil {
			return deploymentError("runtime_error", createError)
		}
		candidateID = created.ID
	}

	candidate, err = inspectContainer(ctx, engine, candidateID)
	if err != nil {
		removeOwnedContainer(candidateID, deployment, engine)
		return deploymentError("runtime_error", err)
	}
	if candidate.Container.State == nil || !candidate.Container.State.Running {
		if _, err := engine.ContainerStart(
			ctx,
			candidateID,
			mobyclient.ContainerStartOptions{},
		); err != nil {
			removeOwnedContainer(candidateID, deployment, engine)
			return deploymentError("runtime_error", err)
		}
	}
	if err := e.waitUntilReady(ctx, engine, candidateID, deployment); err != nil {
		removeOwnedContainer(candidateID, deployment, engine)
		return deploymentError("runtime_error", err)
	}
	return nil
}

func activateDeployment(
	ctx context.Context,
	engine dockerDeploymentEngine,
	deployment agentprotocol.DeploymentCommand,
) error {
	current, currentError := inspectContainer(
		ctx,
		engine,
		deployment.ContainerName,
	)
	switch {
	case currentError == nil && hasNewerFence(current, deployment):
		removeNamedOwnedCandidate(deployment, engine)
		return deploymentError("stale_execution", nil)
	case currentError == nil && ownsExecution(current, deployment):
		removeNamedOwnedCandidate(deployment, engine)
		return nil
	case currentError != nil && !cerrdefs.IsNotFound(currentError):
		return deploymentError("runtime_error", currentError)
	}

	candidateName := candidateContainerName(deployment)
	candidate, err := inspectContainer(ctx, engine, candidateName)
	switch {
	case cerrdefs.IsNotFound(err):
		return deploymentError("candidate_missing", nil)
	case err != nil:
		return deploymentError("runtime_error", err)
	case hasNewerFence(candidate, deployment):
		return deploymentError("stale_execution", nil)
	case !ownsExecution(candidate, deployment):
		return deploymentError("runtime_conflict", nil)
	}
	if candidate.Container.State == nil || !candidate.Container.State.Running {
		return deploymentError("candidate_not_ready", nil)
	}
	if candidate.Container.State.Health != nil &&
		candidate.Container.State.Health.Status != container.Healthy {
		return deploymentError("candidate_not_ready", nil)
	}

	previousName := previousContainerName(deployment)
	var previousID string
	if currentError == nil {
		if !managedContainer(current) {
			return deploymentError("runtime_conflict", nil)
		}
		if err := removeManagedContainerStrict(
			ctx,
			previousName,
			engine,
		); err != nil {
			return err
		}
		if _, err := engine.ContainerRename(
			ctx,
			current.Container.ID,
			mobyclient.ContainerRenameOptions{NewName: previousName},
		); err != nil {
			return deploymentError("runtime_error", err)
		}
		previousID = current.Container.ID
	} else {
		previous, previousError := inspectContainer(ctx, engine, previousName)
		switch {
		case previousError == nil && managedContainer(previous):
			previousID = previous.Container.ID
		case previousError == nil:
			return deploymentError("runtime_conflict", nil)
		case !cerrdefs.IsNotFound(previousError):
			return deploymentError("runtime_error", previousError)
		}
	}

	if _, err := engine.ContainerRename(
		ctx,
		candidate.Container.ID,
		mobyclient.ContainerRenameOptions{NewName: deployment.ContainerName},
	); err != nil {
		restorePrevious(previousID, deployment, engine)
		removeOwnedContainer(candidate.Container.ID, deployment, engine)
		return deploymentError("runtime_error", err)
	}
	return nil
}

func retirePreviousDeployment(
	ctx context.Context,
	engine dockerDeploymentEngine,
	deployment agentprotocol.DeploymentCommand,
) error {
	current, err := inspectContainer(ctx, engine, deployment.ContainerName)
	switch {
	case cerrdefs.IsNotFound(err):
		return deploymentError("candidate_missing", nil)
	case err != nil:
		return deploymentError("runtime_error", err)
	case hasNewerFence(current, deployment):
		return deploymentError("stale_execution", nil)
	case !ownsExecution(current, deployment):
		return deploymentError("runtime_conflict", nil)
	}
	previous, err := inspectContainer(ctx, engine, previousContainerName(deployment))
	if cerrdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return deploymentError("runtime_error", err)
	}
	if !managedContainer(previous) {
		return deploymentError("runtime_conflict", nil)
	}
	if _, err := engine.ContainerRemove(
		ctx,
		previous.Container.ID,
		mobyclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	); err != nil && !cerrdefs.IsNotFound(err) {
		return deploymentError("runtime_error", err)
	}
	return nil
}

func cancelDeployment(
	ctx context.Context,
	engine dockerDeploymentEngine,
	deployment agentprotocol.DeploymentCommand,
) error {
	candidate, candidateErr := inspectContainer(ctx, engine, candidateContainerName(deployment))
	if candidateErr == nil && ownsExecution(candidate, deployment) {
		if err := removeOwnedContainerStrict(ctx, candidate, deployment, engine); err != nil {
			return err
		}
	} else if candidateErr != nil && !cerrdefs.IsNotFound(candidateErr) {
		return deploymentError("runtime_error", candidateErr)
	}

	current, currentErr := inspectContainer(ctx, engine, deployment.ContainerName)
	if currentErr != nil && !cerrdefs.IsNotFound(currentErr) {
		return deploymentError("runtime_error", currentErr)
	}
	currentMissing := cerrdefs.IsNotFound(currentErr)
	previousName := previousContainerName(deployment)
	previous, previousErr := inspectContainer(ctx, engine, previousName)
	if previousErr != nil && !cerrdefs.IsNotFound(previousErr) {
		return deploymentError("runtime_error", previousErr)
	}

	currentOwned := currentErr == nil && ownsExecution(current, deployment)
	previousOwned := previousErr == nil && ownsExecution(previous, deployment)
	previousRestorable := previousErr == nil && managedContainer(previous) &&
		!previousOwned && cutoverSequence(previous) < deployment.CutoverSequence

	if currentOwned {
		if previousErr == nil && !previousOwned && !previousRestorable {
			return deploymentError("runtime_conflict", nil)
		}
		if err := removeOwnedContainerStrict(ctx, current, deployment, engine); err != nil {
			return err
		}
		currentMissing = true
	}
	if currentMissing && previousRestorable {
		if _, err := engine.ContainerRename(
			ctx,
			previous.Container.ID,
			mobyclient.ContainerRenameOptions{NewName: deployment.ContainerName},
		); err != nil {
			return deploymentError("runtime_error", err)
		}
		return nil
	}
	if previousOwned {
		if err := removeOwnedContainerStrict(ctx, previous, deployment, engine); err != nil {
			return err
		}
	}
	return nil
}

func removeOwnedContainerStrict(
	ctx context.Context,
	current mobyclient.ContainerInspectResult,
	deployment agentprotocol.DeploymentCommand,
	engine dockerDeploymentEngine,
) error {
	if !ownsExecution(current, deployment) {
		return deploymentError("runtime_conflict", nil)
	}
	if _, err := engine.ContainerRemove(
		ctx,
		current.Container.ID,
		mobyclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	); err != nil && !cerrdefs.IsNotFound(err) {
		return deploymentError("runtime_error", err)
	}
	return nil
}

func (e *DockerExecutor) removeRuntime(
	ctx context.Context,
	command agentprotocol.AgentCommand,
) (agentprotocol.AgentCommandResult, error) {
	cutover := command.Cutover
	if err := e.cutovers.ProtectsRemoval(
		cutover.ContainerName,
		cutover.DeploymentID,
		cutover.CutoverSequence,
	); err != nil {
		code := "runtime_configuration"
		if errors.Is(err, ErrCutoverConflict) {
			code = "cutover_conflict"
		}
		return deploymentResult(command.ID, code), nil
	}
	engine, err := e.newDeploymentEngine(e.socketPath)
	if err != nil {
		return deploymentResult(command.ID, "runtime_configuration"), nil
	}
	defer func() { _ = engine.Close() }()
	current, err := inspectContainer(ctx, engine, cutover.ContainerName)
	if cerrdefs.IsNotFound(err) {
		return deploymentResult(command.ID, ""), nil
	}
	if err != nil {
		return deploymentResult(command.ID, "runtime_error"), nil
	}
	if !managedContainer(current) ||
		current.Container.Config.Labels[deploymentLabel] != cutover.DeploymentID ||
		cutoverSequence(current) != cutover.CutoverSequence {
		return deploymentResult(command.ID, "cutover_conflict"), nil
	}
	if _, err := engine.ContainerRemove(
		ctx,
		current.Container.ID,
		mobyclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	); err != nil && !cerrdefs.IsNotFound(err) {
		return deploymentResult(command.ID, "runtime_error"), nil
	}
	return deploymentResult(command.ID, ""), nil
}

func inspectContainer(
	ctx context.Context,
	engine dockerDeploymentEngine,
	name string,
) (mobyclient.ContainerInspectResult, error) {
	return engine.ContainerInspect(
		ctx,
		name,
		mobyclient.ContainerInspectOptions{},
	)
}

func ownsExecution(
	result mobyclient.ContainerInspectResult,
	deployment agentprotocol.DeploymentCommand,
) bool {
	return managedContainer(result) &&
		result.Container.Config.Labels[deploymentLabel] ==
			deployment.DeploymentID &&
		fencingToken(result) == deployment.FencingToken &&
		cutoverSequence(result) == deployment.CutoverSequence
}

func hasNewerFence(
	result mobyclient.ContainerInspectResult,
	deployment agentprotocol.DeploymentCommand,
) bool {
	if !managedContainer(result) {
		return false
	}
	currentCutover := cutoverSequence(result)
	if currentCutover > deployment.CutoverSequence {
		return true
	}
	if currentCutover == deployment.CutoverSequence &&
		result.Container.Config.Labels[deploymentLabel] !=
			deployment.DeploymentID {
		return true
	}
	return currentCutover == deployment.CutoverSequence &&
		result.Container.Config.Labels[deploymentLabel] ==
			deployment.DeploymentID &&
		fencingToken(result) > deployment.FencingToken
}

func managedContainer(result mobyclient.ContainerInspectResult) bool {
	return result.Container.Config != nil &&
		result.Container.Config.Labels[deploymentLabel] != ""
}

func fencingToken(result mobyclient.ContainerInspectResult) uint64 {
	if result.Container.Config == nil {
		return 0
	}
	token, _ := strconv.ParseUint(
		result.Container.Config.Labels[fencingLabel],
		10,
		64,
	)
	return token
}

func cutoverSequence(result mobyclient.ContainerInspectResult) uint64 {
	if result.Container.Config == nil {
		return 0
	}
	sequence, _ := strconv.ParseUint(
		result.Container.Config.Labels[cutoverSequenceLabel],
		10,
		64,
	)
	return sequence
}

func candidateContainerName(
	deployment agentprotocol.DeploymentCommand,
) string {
	return fmt.Sprintf(
		"%s-candidate-%s-%d",
		deployment.ContainerName,
		executionNamePart(deployment.DeploymentID),
		deployment.FencingToken,
	)
}

func previousContainerName(
	deployment agentprotocol.DeploymentCommand,
) string {
	return fmt.Sprintf(
		"%s-previous-%s-%d",
		deployment.ContainerName,
		executionNamePart(deployment.DeploymentID),
		deployment.FencingToken,
	)
}

func executionNamePart(deploymentID string) string {
	sum := sha256.Sum256([]byte(deploymentID))
	return fmt.Sprintf("%x", sum[:6])
}

func dockerCreateOptions(
	deployment agentprotocol.DeploymentCommand,
	name string,
) mobyclient.ContainerCreateOptions {
	exposedPorts := make(
		network.PortSet,
		len(deployment.RuntimeSpec.Ports),
	)
	for _, port := range deployment.RuntimeSpec.Ports {
		exposedPorts[network.MustParsePort(
			fmt.Sprintf("%d/%s", port.ContainerPort, port.Protocol),
		)] = struct{}{}
	}
	config := &container.Config{
		Env:          traceEnvironment(deployment),
		ExposedPorts: exposedPorts,
		Labels: map[string]string{
			deploymentLabel: deployment.DeploymentID,
			fencingLabel:    strconv.FormatUint(deployment.FencingToken, 10),
			cutoverSequenceLabel: strconv.FormatUint(
				deployment.CutoverSequence,
				10,
			),
			organizationLabel:  deployment.OrganizationID,
			projectLabel:       deployment.ProjectID,
			releaseLabel:       deployment.ReleaseID,
			applicationLabel:   deployment.ApplicationID,
			environmentLabel:   deployment.EnvironmentID,
			runtimeTargetLabel: deployment.RuntimeTargetID,
			managedHostLabel:   deployment.ManagedHostID,
		},
	}
	if health := deployment.RuntimeSpec.HealthCheck; health != nil {
		config.Healthcheck = &container.HealthConfig{
			Test: append(
				[]string{"CMD"},
				health.Command...,
			),
			Interval: time.Duration(health.IntervalSeconds) *
				time.Second,
			Timeout: time.Duration(health.TimeoutSeconds) *
				time.Second,
			Retries: health.Retries,
			StartPeriod: time.Duration(
				health.StartPeriodSeconds,
			) * time.Second,
		}
	}
	options := mobyclient.ContainerCreateOptions{
		Name:   name,
		Image:  deployment.ImageDigest,
		Config: config,
		HostConfig: &container.HostConfig{
			Resources: container.Resources{
				NanoCPUs: deployment.RuntimeSpec.Resources.CPUMilli *
					1_000_000,
				Memory: deployment.RuntimeSpec.Resources.MemoryBytes,
			},
		},
	}
	if deployment.ManagedIngress {
		alias, _ := agentprotocol.DeploymentBackendAlias(deployment.DeploymentID)
		options.NetworkingConfig = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			agentprotocol.ManagedIngressNetwork: {Aliases: []string{alias}},
		}}
	}
	return options
}

func traceEnvironment(deployment agentprotocol.DeploymentCommand) []string {
	environment := make([]string, 0, len(deployment.Environment)+3)
	telemetryProof := ""
	hasOTLPEndpoint := false
	hasOTLPProtocol := false
	for _, value := range deployment.Environment {
		if strings.HasPrefix(value, telemetryidentity.EnvironmentVariable+"=") {
			telemetryProof = strings.TrimPrefix(value, telemetryidentity.EnvironmentVariable+"=")
		} else if !strings.HasPrefix(value, "OTEL_RESOURCE_ATTRIBUTES=") {
			environment = append(environment, value)
			hasOTLPEndpoint = hasOTLPEndpoint || strings.HasPrefix(value, "OTEL_EXPORTER_OTLP_ENDPOINT=")
			hasOTLPProtocol = hasOTLPProtocol || strings.HasPrefix(value, "OTEL_EXPORTER_OTLP_PROTOCOL=")
		}
	}
	attributes := []string{
		"owndock.organization.id=" + deployment.OrganizationID,
		"owndock.project.id=" + deployment.ProjectID,
		"service.name=" + deployment.ApplicationID,
		"deployment.environment.name=" + deployment.EnvironmentID,
		"owndock.release.id=" + deployment.ReleaseID,
		"owndock.deployment.id=" + deployment.DeploymentID,
		"owndock.runtime_target.id=" + deployment.RuntimeTargetID,
		"owndock.managed_host.id=" + deployment.ManagedHostID,
	}
	if telemetryProof != "" {
		attributes = append(attributes, "owndock.telemetry.proof="+telemetryProof)
	}
	if deployment.ManagedIngress && !hasOTLPEndpoint {
		environment = append(environment, "OTEL_EXPORTER_OTLP_ENDPOINT=http://owndock-collector:4318")
	}
	if deployment.ManagedIngress && !hasOTLPProtocol {
		environment = append(environment, "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf")
	}
	return append(environment, "OTEL_RESOURCE_ATTRIBUTES="+strings.Join(attributes, ","))
}

func (e *DockerExecutor) waitUntilReady(
	ctx context.Context,
	engine dockerDeploymentEngine,
	containerID string,
	deployment agentprotocol.DeploymentCommand,
) error {
	for {
		current, err := inspectContainer(ctx, engine, containerID)
		if err != nil {
			return err
		}
		state := current.Container.State
		if state == nil || state.Dead ||
			(!state.Running && state.Status != container.StateCreated) {
			return errors.New(
				"candidate container stopped before becoming ready",
			)
		}
		if state.Running {
			if deployment.RuntimeSpec.HealthCheck == nil {
				return nil
			}
			if state.Health != nil {
				switch state.Health.Status {
				case container.Healthy:
					return nil
				case container.Unhealthy:
					return errors.New("candidate container is unhealthy")
				}
			}
		}
		timer := time.NewTimer(e.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func removeNamedOwnedCandidate(
	deployment agentprotocol.DeploymentCommand,
	engine dockerDeploymentEngine,
) {
	candidate, err := inspectContainer(
		context.Background(),
		engine,
		candidateContainerName(deployment),
	)
	if err == nil && ownsExecution(candidate, deployment) {
		removeOwnedContainer(candidate.Container.ID, deployment, engine)
	}
}

func removeOwnedContainer(
	containerID string,
	deployment agentprotocol.DeploymentCommand,
	engine dockerDeploymentEngine,
) {
	cleanupContext, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()
	current, err := inspectContainer(cleanupContext, engine, containerID)
	if err != nil || !ownsExecution(current, deployment) {
		return
	}
	_, _ = engine.ContainerRemove(
		cleanupContext,
		containerID,
		mobyclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	)
}

func removeManagedContainerStrict(
	ctx context.Context,
	containerName string,
	engine dockerDeploymentEngine,
) error {
	current, err := inspectContainer(ctx, engine, containerName)
	if cerrdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return deploymentError("runtime_error", err)
	}
	if !managedContainer(current) {
		return deploymentError("runtime_conflict", nil)
	}
	if _, err := engine.ContainerRemove(
		ctx,
		current.Container.ID,
		mobyclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	); err != nil && !cerrdefs.IsNotFound(err) {
		return deploymentError("runtime_error", err)
	}
	return nil
}

func restorePrevious(
	previousID string,
	deployment agentprotocol.DeploymentCommand,
	engine dockerDeploymentEngine,
) {
	if previousID == "" {
		return
	}
	cleanupContext, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()
	_, _ = engine.ContainerRename(
		cleanupContext,
		previousID,
		mobyclient.ContainerRenameOptions{
			NewName: deployment.ContainerName,
		},
	)
}

func deploymentResult(
	commandID string,
	errorCode string,
) agentprotocol.AgentCommandResult {
	result := agentprotocol.AgentCommandResult{
		CommandID: commandID,
		Status:    agentprotocol.AgentCommandSucceeded,
	}
	if errorCode != "" {
		result.Status = agentprotocol.AgentCommandFailed
		result.ErrorCode = errorCode
	}
	return result
}

func deploymentError(code string, cause error) error {
	return &deploymentExecutionError{code: code, cause: cause}
}

func newLocalDockerDeploymentEngine(
	socketPath string,
) (dockerDeploymentEngine, error) {
	return mobyclient.New(
		mobyclient.WithHost("unix://" + socketPath),
	)
}
