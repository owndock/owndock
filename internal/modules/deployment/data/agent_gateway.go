package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/owndock/owndock/internal/modules/deployment/biz"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

var ErrAgentDockerGatewayUnavailable = errors.New(
	"Agent Docker gateway is unavailable",
)

// AgentDockerGateway preserves the Deployment RuntimeGateway contract while
// splitting remote cutover around the authoritative MongoDB lease fence.
type AgentDockerGateway struct {
	dispatcher           managedhostbiz.AgentCommandDispatcher
	fence                biz.FenceValidator
	newID                func() (string, error)
	now                  func() time.Time
	timeout              time.Duration
	telemetryIdentityKey []byte
}

func NewAgentDockerGateway(
	dispatcher managedhostbiz.AgentCommandDispatcher,
	fence biz.FenceValidator,
	newID func() (string, error),
	now func() time.Time,
	timeout time.Duration,
	telemetryIdentityKey []byte,
) (*AgentDockerGateway, error) {
	if dispatcher == nil || fence == nil || newID == nil || now == nil ||
		timeout <= 0 || timeout > 30*time.Minute || len(telemetryIdentityKey) < 32 {
		return nil, ErrAgentDockerGatewayUnavailable
	}
	return &AgentDockerGateway{
		dispatcher:           dispatcher,
		fence:                fence,
		newID:                newID,
		now:                  now,
		timeout:              timeout,
		telemetryIdentityKey: append([]byte(nil), telemetryIdentityKey...),
	}, nil
}

func (g *AgentDockerGateway) Prepare(
	ctx context.Context,
	plan biz.ExecutionPlan,
	credential biz.RuntimeCredential,
) error {
	deployment, err := agentDeploymentIdentity(plan)
	if err != nil {
		return err
	}
	deployment.ImageDigest = plan.ImageDigest
	deployment.RegistryAuthorization = append(
		[]byte(nil),
		credential.RegistryAuthorization...,
	)
	return g.dispatch(
		ctx,
		plan.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentPrepare,
		deployment,
	)
}

func (g *AgentDockerGateway) Deploy(
	ctx context.Context,
	plan biz.ExecutionPlan,
	_ biz.RuntimeCredential,
) error {
	if err := g.Stage(ctx, plan, biz.RuntimeCredential{}); err != nil {
		return err
	}
	if err := g.Activate(ctx, plan); err != nil {
		return err
	}
	return g.Retire(ctx, plan)
}

func (g *AgentDockerGateway) Stage(
	ctx context.Context,
	plan biz.ExecutionPlan,
	_ biz.RuntimeCredential,
) error {
	deployment, err := agentDeploymentIdentity(plan)
	if err != nil {
		return err
	}
	deployment.OrganizationID = plan.OrganizationID
	deployment.ProjectID = plan.ProjectID
	deployment.ReleaseID = plan.ReleaseID
	deployment.ApplicationID = plan.ApplicationID
	deployment.EnvironmentID = plan.EnvironmentID
	deployment.ManagedHostID = plan.ManagedHostID
	deployment.ImageDigest = plan.ImageDigest
	deployment.RuntimeSpec = plan.RuntimeSpec
	deployment.RuntimeSpec.EnvironmentKeys = append([]string(nil), plan.RuntimeSpec.EnvironmentKeys...)
	deployment.Environment = append([]string(nil), plan.Environment...)
	deployment.ManagedIngress = plan.ManagedIngress
	deployment.Bindings = plan.Bindings
	telemetryProof, err := telemetryidentity.Sign(
		g.telemetryIdentityKey,
		telemetryidentity.Identity{
			OrganizationID: plan.OrganizationID, ProjectID: plan.ProjectID,
			ApplicationID: plan.ApplicationID, EnvironmentID: plan.EnvironmentID,
			ReleaseID: plan.ReleaseID, DeploymentID: plan.DeploymentID,
			RuntimeTargetID: plan.RuntimeTargetID, ManagedHostID: plan.ManagedHostID,
		},
	)
	if err != nil {
		return executionError(biz.FailureConfiguration, err)
	}
	if len(deployment.RuntimeSpec.EnvironmentKeys) >= 100 {
		return executionError(biz.FailureConfiguration, telemetryidentity.ErrInvalidIdentity)
	}
	for _, name := range deployment.RuntimeSpec.EnvironmentKeys {
		if name == telemetryidentity.EnvironmentVariable {
			return executionError(biz.FailureConfiguration, telemetryidentity.ErrInvalidIdentity)
		}
	}
	deployment.RuntimeSpec.EnvironmentKeys = append(
		deployment.RuntimeSpec.EnvironmentKeys,
		telemetryidentity.EnvironmentVariable,
	)
	deployment.Environment = append(
		deployment.Environment,
		telemetryidentity.EnvironmentVariable+"="+telemetryProof,
	)

	return g.dispatch(
		ctx,
		plan.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentStage,
		deployment,
	)
}

func (g *AgentDockerGateway) Activate(
	ctx context.Context,
	plan biz.ExecutionPlan,
) error {
	return g.ActivatePrepared(ctx, plan, plan)
}

// ActivatePrepared authorizes the operation with the current Worker lease,
// then dispatches the original durable execution identity. This lets a new
// Worker safely resume a cutover without creating a second candidate slot.
func (g *AgentDockerGateway) ActivatePrepared(
	ctx context.Context,
	authorization biz.ExecutionPlan,
	execution biz.ExecutionPlan,
) error {
	if !samePreparedExecution(authorization, execution) {
		return executionError(biz.FailureConfiguration, biz.ErrCutoverConflict)
	}
	if err := g.validateFence(ctx, authorization); err != nil {
		g.cancelStagedCandidate(execution)
		return staleExecutionError()
	}
	activation, err := agentDeploymentIdentity(execution)
	if err != nil {
		return err
	}
	return g.dispatch(
		ctx,
		execution.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentActivate,
		activation,
	)
}

// CancelPrepared uses the current lease only for authorization and removes
// the exact candidate allocated by the durable cutover transaction.
func (g *AgentDockerGateway) CancelPrepared(
	ctx context.Context,
	authorization biz.ExecutionPlan,
	execution biz.ExecutionPlan,
) error {
	if !samePreparedExecution(authorization, execution) {
		return executionError(biz.FailureConfiguration, biz.ErrCutoverConflict)
	}
	if err := g.validateFence(ctx, authorization); err != nil {
		return staleExecutionError()
	}
	deployment, err := agentDeploymentIdentity(execution)
	if err != nil {
		return err
	}
	return g.dispatch(
		ctx,
		execution.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentCancel,
		deployment,
	)
}

func samePreparedExecution(left, right biz.ExecutionPlan) bool {
	return left.DeploymentID == right.DeploymentID &&
		left.CutoverSequence == right.CutoverSequence &&
		left.ProjectID == right.ProjectID &&
		left.ApplicationID == right.ApplicationID &&
		left.EnvironmentID == right.EnvironmentID &&
		left.RuntimeTargetID == right.RuntimeTargetID &&
		left.ContainerName == right.ContainerName &&
		left.TargetConnection.Mode == right.TargetConnection.Mode &&
		left.TargetConnection.ManagedHostID == right.TargetConnection.ManagedHostID
}

func (g *AgentDockerGateway) Retire(
	ctx context.Context,
	plan biz.ExecutionPlan,
) error {
	retirement, err := agentDeploymentIdentity(plan)
	if err != nil {
		return err
	}
	return g.dispatch(
		ctx,
		plan.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentRetire,
		retirement,
	)
}

func (g *AgentDockerGateway) Cancel(
	ctx context.Context,
	plan biz.ExecutionPlan,
	_ biz.RuntimeCredential,
) error {
	deployment, err := agentDeploymentIdentity(plan)
	if err != nil {
		return err
	}
	if err := g.validateFence(ctx, plan); err != nil {
		return staleExecutionError()
	}
	return g.dispatch(
		ctx,
		plan.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentCancel,
		deployment,
	)
}

func (g *AgentDockerGateway) RemoveRuntime(
	ctx context.Context,
	plan biz.ExecutionPlan,
	_ biz.RuntimeCredential,
) error {
	return g.dispatchCutover(ctx, plan, agentprotocol.AgentCommandRuntimeRemove)
}

// ReleaseCutoverWatermark is the narrow Agent boundary used by product
// deletion orchestration. The caller must first prevent new work for the slot,
// wait for every in-flight Deployment command, and remove the managed runtime
// resource. The Agent then releases only this exact Deployment/sequence pair.
func (g *AgentDockerGateway) ReleaseCutoverWatermark(
	ctx context.Context,
	plan biz.ExecutionPlan,
) error {
	return g.dispatchCutover(ctx, plan, agentprotocol.AgentCommandCutoverRelease)
}

func (g *AgentDockerGateway) dispatchCutover(
	ctx context.Context,
	plan biz.ExecutionPlan,
	kind agentprotocol.AgentCommandKind,
) error {
	if err := plan.TargetConnection.Validate(); err != nil ||
		plan.TargetConnection.Mode != runtimeaccess.ModeAgent {
		if err == nil {
			err = runtimeaccess.ErrUnsupportedMode
		}
		return executionError(biz.FailureConfiguration, err)
	}
	commandID, err := g.newID()
	if err != nil {
		return executionError(
			biz.FailureRuntime,
			fmt.Errorf("generate Agent command ID: %w", err),
		)
	}
	return g.dispatchCommand(
		ctx,
		plan.TargetConnection.ManagedHostID,
		managedhostbiz.AgentCommand{
			ID:       commandID,
			Kind:     kind,
			Deadline: g.commandDeadline(ctx),
			Cutover: &agentprotocol.CutoverCommand{
				DeploymentID:    plan.DeploymentID,
				CutoverSequence: plan.CutoverSequence,
				RuntimeTargetID: plan.RuntimeTargetID,
				ContainerName:   plan.ContainerName,
			},
		},
	)
}

func (g *AgentDockerGateway) dispatch(
	ctx context.Context,
	hostID string,
	kind agentprotocol.AgentCommandKind,
	deployment agentprotocol.DeploymentCommand,
) error {
	commandID, err := g.newID()
	if err != nil {
		return executionError(
			biz.FailureRuntime,
			fmt.Errorf("generate Agent command ID: %w", err),
		)
	}
	command := managedhostbiz.AgentCommand{
		ID:         commandID,
		Kind:       kind,
		Deadline:   g.commandDeadline(ctx),
		Deployment: &deployment,
	}
	return g.dispatchCommand(ctx, hostID, command)
}

func (g *AgentDockerGateway) commandDeadline(ctx context.Context) time.Time {
	deadline := g.now().UTC().Add(g.timeout)
	if contextDeadline, ok := ctx.Deadline(); ok &&
		contextDeadline.Before(deadline) {
		return contextDeadline.UTC()
	}
	return deadline
}

func (g *AgentDockerGateway) dispatchCommand(
	ctx context.Context,
	hostID string,
	command managedhostbiz.AgentCommand,
) error {
	result, err := g.dispatcher.Dispatch(ctx, hostID, command)
	if err != nil {
		return g.dispatchError(ctx, err)
	}
	if err := result.Validate(command); err != nil {
		return executionError(biz.FailureRuntime, err)
	}
	if result.Status == agentprotocol.AgentCommandSucceeded {
		return nil
	}
	return agentResultError(result.ErrorCode)
}

func (g *AgentDockerGateway) dispatchError(
	ctx context.Context,
	err error,
) error {
	if contextError := ctx.Err(); contextError != nil {
		return executionError(biz.FailureRuntime, contextError)
	}
	switch {
	case errors.Is(err, managedhostbiz.ErrAgentNotConnected),
		errors.Is(err, managedhostbiz.ErrAgentDisconnected),
		errors.Is(err, managedhostbiz.ErrAgentCommandExpired),
		errors.Is(err, managedhostbiz.ErrAgentBackpressure),
		errors.Is(err, context.DeadlineExceeded):
		return executionError(biz.FailureTargetUnreachable, err)
	case errors.Is(err, managedhostbiz.ErrAgentCapabilityUnavailable):
		return executionError(biz.FailureUnsupportedTarget, err)
	default:
		return executionError(biz.FailureRuntime, err)
	}
}

func (g *AgentDockerGateway) validateFence(
	ctx context.Context,
	plan biz.ExecutionPlan,
) error {
	return g.fence.ValidateFence(
		ctx,
		plan.ProjectID,
		plan.DeploymentID,
		plan.WorkerID,
		plan.FencingToken,
		g.now().UTC(),
	)
}

func (g *AgentDockerGateway) cancelStagedCandidate(
	plan biz.ExecutionPlan,
) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		min(g.timeout, 10*time.Second),
	)
	defer cancel()
	deployment, err := agentDeploymentIdentity(plan)
	if err != nil {
		return
	}
	_ = g.dispatch(
		ctx,
		plan.TargetConnection.ManagedHostID,
		agentprotocol.AgentCommandDeploymentCancel,
		deployment,
	)
}

func agentDeploymentIdentity(
	plan biz.ExecutionPlan,
) (agentprotocol.DeploymentCommand, error) {
	if err := plan.TargetConnection.Validate(); err != nil {
		return agentprotocol.DeploymentCommand{}, executionError(
			biz.FailureConfiguration,
			err,
		)
	}
	if plan.TargetConnection.Mode != runtimeaccess.ModeAgent {
		return agentprotocol.DeploymentCommand{}, executionError(
			biz.FailureConfiguration,
			runtimeaccess.ErrUnsupportedMode,
		)
	}
	if plan.ManagedHostID == "" || plan.ManagedHostID != plan.TargetConnection.ManagedHostID {
		return agentprotocol.DeploymentCommand{}, executionError(
			biz.FailureConfiguration,
			runtimeaccess.ErrInvalidConnection,
		)
	}
	return agentprotocol.DeploymentCommand{
		DeploymentID:    plan.DeploymentID,
		WorkerID:        plan.WorkerID,
		FencingToken:    plan.FencingToken,
		CutoverSequence: plan.CutoverSequence,
		RuntimeTargetID: plan.RuntimeTargetID,
		ContainerName:   plan.ContainerName,
	}, nil
}

func agentResultError(code string) error {
	switch code {
	case "runtime_configuration", "ingress_unavailable":
		return executionError(
			biz.FailureConfiguration,
			errors.New(code),
		)
	case "target_unreachable", "command_expired":
		return executionError(
			biz.FailureTargetUnreachable,
			errors.New(code),
		)
	case "image_pull":
		return executionError(
			biz.FailureImagePull,
			errors.New(code),
		)
	case "stale_execution":
		return staleExecutionError()
	case "cutover_conflict":
		return executionError(biz.FailureRuntime, biz.ErrCutoverConflict)
	default:
		return executionError(
			biz.FailureRuntime,
			errors.New(code),
		)
	}
}

var _ biz.ManagedIngressRuntimeGateway = (*AgentDockerGateway)(nil)

func executionError(
	category biz.FailureCategory,
	cause error,
) error {
	return &biz.ExecutionError{
		Category: category,
		Cause:    cause,
	}
}
