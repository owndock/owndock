package data

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/deployment/biz"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimespec"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

type agentCommandDispatcherStub struct {
	commands []managedhostbiz.AgentCommand
	hosts    []string
	results  []managedhostbiz.AgentCommandResult
	errs     []error
	onCall   func(managedhostbiz.AgentCommand)
}

func (d *agentCommandDispatcherStub) Dispatch(
	_ context.Context,
	hostID string,
	command managedhostbiz.AgentCommand,
) (managedhostbiz.AgentCommandResult, error) {
	d.hosts = append(d.hosts, hostID)
	d.commands = append(d.commands, command)
	if d.onCall != nil {
		d.onCall(command)
	}
	index := len(d.commands) - 1
	if index < len(d.errs) && d.errs[index] != nil {
		return managedhostbiz.AgentCommandResult{}, d.errs[index]
	}
	if index < len(d.results) {
		result := d.results[index]
		if result.CommandID == "" {
			result.CommandID = command.ID
		}
		return result, nil
	}
	return managedhostbiz.AgentCommandResult{
		CommandID: command.ID,
		Status:    managedhostbiz.AgentCommandSucceeded,
	}, nil
}

type agentFenceStub struct {
	err        error
	calls      int
	lastWorker string
	lastToken  uint64
	onCall     func()
}

func (f *agentFenceStub) ValidateFence(
	_ context.Context,
	_ string,
	_ string,
	workerID string,
	token uint64,
	_ time.Time,
) error {
	f.calls++
	f.lastWorker, f.lastToken = workerID, token
	if f.onCall != nil {
		f.onCall()
	}
	return f.err
}

func TestAgentDockerGatewayAuthorizesCurrentLeaseAndActivatesOriginalIdentity(t *testing.T) {
	dispatcher := &agentCommandDispatcherStub{}
	fence := &agentFenceStub{}
	gateway := newAgentGateway(t, dispatcher, fence)
	authorization := testAgentExecutionPlan(t)
	authorization.WorkerID = "worker-2"
	authorization.FencingToken = 9
	execution := testAgentExecutionPlan(t)
	if err := gateway.ActivatePrepared(t.Context(), authorization, execution); err != nil {
		t.Fatal(err)
	}
	if fence.lastWorker != "worker-2" || fence.lastToken != 9 ||
		len(dispatcher.commands) != 1 || dispatcher.commands[0].Deployment == nil ||
		dispatcher.commands[0].Deployment.WorkerID != "worker-1" ||
		dispatcher.commands[0].Deployment.FencingToken != 2 {
		t.Fatalf("fence = %s/%d, commands = %+v",
			fence.lastWorker, fence.lastToken, dispatcher.commands)
	}
}

func TestAgentDockerGatewayBuildsNarrowPrepareCommand(t *testing.T) {
	dispatcher := &agentCommandDispatcherStub{}
	gateway := newAgentGateway(t, dispatcher, &agentFenceStub{})
	plan := testAgentExecutionPlan(t)
	authorization := []byte("encoded-secret")
	if err := gateway.Prepare(
		t.Context(),
		plan,
		biz.RuntimeCredential{
			RegistryAuthorization: authorization,
		},
	); err != nil {
		t.Fatal(err)
	}
	if len(dispatcher.commands) != 1 {
		t.Fatalf("commands = %d", len(dispatcher.commands))
	}
	command := dispatcher.commands[0]
	if dispatcher.hosts[0] != "host-1" ||
		command.Kind != agentprotocol.AgentCommandDeploymentPrepare ||
		command.Deployment == nil ||
		command.Deployment.ImageDigest != plan.ImageDigest ||
		string(command.Deployment.RegistryAuthorization) !=
			string(authorization) ||
		command.Deployment.ProjectID != "" ||
		len(command.Deployment.Environment) != 0 {
		t.Fatalf("command = %+v", command)
	}
}

func TestAgentDockerGatewayStagesFencesThenActivates(t *testing.T) {
	order := make([]string, 0, 4)
	dispatcher := &agentCommandDispatcherStub{
		onCall: func(command managedhostbiz.AgentCommand) {
			order = append(order, string(command.Kind))
		},
	}
	fence := &agentFenceStub{
		onCall: func() {
			order = append(order, "fence")
		},
	}
	gateway := newAgentGateway(t, dispatcher, fence)
	plan := testAgentExecutionPlan(t)
	plan.Environment = []string{"MODE=production"}
	if err := gateway.Deploy(
		t.Context(),
		plan,
		biz.RuntimeCredential{
			RegistryAuthorization: []byte("must-not-be-forwarded"),
		},
	); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") !=
		"deployment.stage,fence,deployment.activate,deployment.retire" {
		t.Fatalf("order = %v", order)
	}
	if fence.calls != 1 || len(dispatcher.commands) != 3 {
		t.Fatalf(
			"fence calls = %d, commands = %d",
			fence.calls,
			len(dispatcher.commands),
		)
	}
	stage := dispatcher.commands[0]
	activate := dispatcher.commands[1]
	retire := dispatcher.commands[2]
	if stage.Deployment == nil ||
		stage.Deployment.ProjectID != plan.ProjectID ||
		stage.Deployment.Environment[0] != "MODE=production" ||
		len(stage.Deployment.Environment) != 2 ||
		len(stage.Deployment.RuntimeSpec.EnvironmentKeys) != 2 ||
		stage.Deployment.RuntimeSpec.EnvironmentKeys[1] != telemetryidentity.EnvironmentVariable ||
		len(stage.Deployment.RegistryAuthorization) != 0 {
		t.Fatalf("stage = %+v", stage)
	}
	proof := strings.TrimPrefix(stage.Deployment.Environment[1], telemetryidentity.EnvironmentVariable+"=")
	if proof == stage.Deployment.Environment[1] || !telemetryidentity.Verify(
		[]byte("01234567890123456789012345678901"),
		telemetryidentity.Identity{
			OrganizationID: plan.OrganizationID, ProjectID: plan.ProjectID,
			ApplicationID: plan.ApplicationID, EnvironmentID: plan.EnvironmentID,
			ReleaseID: plan.ReleaseID, DeploymentID: plan.DeploymentID,
			RuntimeTargetID: plan.RuntimeTargetID, ManagedHostID: plan.ManagedHostID,
		},
		proof,
	) {
		t.Fatalf("invalid deployment telemetry proof: %q", proof)
	}
	if len(plan.RuntimeSpec.EnvironmentKeys) != 1 {
		t.Fatal("gateway mutated the durable execution plan")
	}
	if activate.Deployment == nil ||
		activate.Deployment.ProjectID != "" ||
		activate.Deployment.ImageDigest != "" ||
		len(activate.Deployment.Environment) != 0 {
		t.Fatalf("activate = %+v", activate)
	}
	if retire.Deployment == nil || retire.Kind != agentprotocol.AgentCommandDeploymentRetire ||
		retire.Deployment.ProjectID != "" || retire.Deployment.ImageDigest != "" {
		t.Fatalf("retire = %+v", retire)
	}
}

func TestAgentDockerGatewayCancelsCandidateAfterFenceLoss(
	t *testing.T,
) {
	dispatcher := &agentCommandDispatcherStub{}
	fence := &agentFenceStub{err: biz.ErrStaleExecution}
	gateway := newAgentGateway(t, dispatcher, fence)
	err := gateway.Deploy(
		t.Context(),
		testAgentExecutionPlan(t),
		biz.RuntimeCredential{},
	)
	if !errors.Is(err, biz.ErrStaleExecution) ||
		len(dispatcher.commands) != 2 ||
		dispatcher.commands[0].Kind !=
			agentprotocol.AgentCommandDeploymentStage ||
		dispatcher.commands[1].Kind !=
			agentprotocol.AgentCommandDeploymentCancel {
		t.Fatalf(
			"error = %v, commands = %+v",
			err,
			dispatcher.commands,
		)
	}
}

func TestAgentDockerGatewayMapsSafeAgentFailures(t *testing.T) {
	tests := []struct {
		name     string
		result   managedhostbiz.AgentCommandResult
		err      error
		category biz.FailureCategory
	}{
		{
			name: "image pull",
			result: managedhostbiz.AgentCommandResult{
				Status:    managedhostbiz.AgentCommandFailed,
				ErrorCode: "image_pull",
			},
			category: biz.FailureImagePull,
		},
		{
			name:     "offline",
			err:      managedhostbiz.ErrAgentNotConnected,
			category: biz.FailureTargetUnreachable,
		},
		{
			name:     "capability unavailable",
			err:      managedhostbiz.ErrAgentCapabilityUnavailable,
			category: biz.FailureUnsupportedTarget,
		},
		{
			name: "runtime conflict",
			result: managedhostbiz.AgentCommandResult{
				Status:    managedhostbiz.AgentCommandFailed,
				ErrorCode: "runtime_conflict",
			},
			category: biz.FailureRuntime,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dispatcher := &agentCommandDispatcherStub{
				results: []managedhostbiz.AgentCommandResult{
					test.result,
				},
				errs: []error{test.err},
			}
			gateway := newAgentGateway(
				t,
				dispatcher,
				&agentFenceStub{},
			)
			err := gateway.Prepare(
				t.Context(),
				testAgentExecutionPlan(t),
				biz.RuntimeCredential{},
			)
			var executionError *biz.ExecutionError
			if !errors.As(err, &executionError) ||
				executionError.Category != test.category {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestAgentDockerGatewayRejectsDirectConnection(t *testing.T) {
	gateway := newAgentGateway(
		t,
		&agentCommandDispatcherStub{},
		&agentFenceStub{},
	)
	plan := testExecutionPlan()
	err := gateway.Prepare(
		t.Context(),
		plan,
		biz.RuntimeCredential{},
	)
	var executionError *biz.ExecutionError
	if !errors.As(err, &executionError) ||
		executionError.Category != biz.FailureConfiguration {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentDockerGatewayBuildsNarrowCutoverRelease(t *testing.T) {
	dispatcher := &agentCommandDispatcherStub{}
	gateway := newAgentGateway(t, dispatcher, &agentFenceStub{})
	plan := testAgentExecutionPlan(t)
	if err := gateway.ReleaseCutoverWatermark(t.Context(), plan); err != nil {
		t.Fatal(err)
	}
	if len(dispatcher.commands) != 1 || dispatcher.hosts[0] != "host-1" {
		t.Fatalf("dispatch = %+v, hosts = %v", dispatcher.commands, dispatcher.hosts)
	}
	command := dispatcher.commands[0]
	if command.Kind != agentprotocol.AgentCommandCutoverRelease ||
		command.Deployment != nil || command.Cutover == nil ||
		command.Cutover.DeploymentID != plan.DeploymentID ||
		command.Cutover.CutoverSequence != plan.CutoverSequence ||
		command.Cutover.RuntimeTargetID != plan.RuntimeTargetID ||
		command.Cutover.ContainerName != plan.ContainerName {
		t.Fatalf("command = %+v", command)
	}
}

func TestAgentDockerGatewayBuildsNarrowRuntimeRemoval(t *testing.T) {
	dispatcher := &agentCommandDispatcherStub{}
	gateway := newAgentGateway(t, dispatcher, &agentFenceStub{})
	plan := testAgentExecutionPlan(t)
	if err := gateway.RemoveRuntime(
		t.Context(), plan, biz.RuntimeCredential{},
	); err != nil {
		t.Fatal(err)
	}
	if len(dispatcher.commands) != 1 ||
		dispatcher.commands[0].Kind != agentprotocol.AgentCommandRuntimeRemove ||
		dispatcher.commands[0].Deployment != nil ||
		dispatcher.commands[0].Cutover == nil ||
		dispatcher.commands[0].Cutover.DeploymentID != plan.DeploymentID ||
		dispatcher.commands[0].Cutover.CutoverSequence != plan.CutoverSequence {
		t.Fatalf("commands = %+v", dispatcher.commands)
	}
}

func TestAgentDockerGatewayRejectsDirectCutoverRelease(t *testing.T) {
	gateway := newAgentGateway(
		t,
		&agentCommandDispatcherStub{},
		&agentFenceStub{},
	)
	err := gateway.ReleaseCutoverWatermark(t.Context(), testExecutionPlan())
	var executionError *biz.ExecutionError
	if !errors.As(err, &executionError) ||
		executionError.Category != biz.FailureConfiguration {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentDockerGatewayMapsCutoverCommandIDFailure(t *testing.T) {
	gateway, err := NewAgentDockerGateway(
		&agentCommandDispatcherStub{},
		&agentFenceStub{},
		func() (string, error) { return "", errors.New("ID unavailable") },
		time.Now,
		time.Minute,
		[]byte("01234567890123456789012345678901"),
	)
	if err != nil {
		t.Fatal(err)
	}
	err = gateway.ReleaseCutoverWatermark(
		t.Context(),
		testAgentExecutionPlan(t),
	)
	var executionError *biz.ExecutionError
	if !errors.As(err, &executionError) ||
		executionError.Category != biz.FailureRuntime {
		t.Fatalf("error = %v", err)
	}
}

func TestAgentDockerGatewayRejectsManagedHostIdentityDrift(t *testing.T) {
	dispatcher := &agentCommandDispatcherStub{}
	gateway := newAgentGateway(t, dispatcher, &agentFenceStub{})
	plan := testAgentExecutionPlan(t)
	plan.ManagedHostID = "host-2"
	err := gateway.Stage(t.Context(), plan, biz.RuntimeCredential{})
	var executionError *biz.ExecutionError
	if !errors.As(err, &executionError) || executionError.Category != biz.FailureConfiguration ||
		len(dispatcher.commands) != 0 {
		t.Fatalf("error=%v commands=%d", err, len(dispatcher.commands))
	}
}

func newAgentGateway(
	t *testing.T,
	dispatcher managedhostbiz.AgentCommandDispatcher,
	fence biz.FenceValidator,
) *AgentDockerGateway {
	t.Helper()
	counter := 0
	gateway, err := NewAgentDockerGateway(
		dispatcher,
		fence,
		func() (string, error) {
			counter++
			return "command-" + strconv.Itoa(counter), nil
		},
		time.Now,
		time.Minute,
		[]byte("01234567890123456789012345678901"),
	)
	if err != nil {
		t.Fatal(err)
	}
	return gateway
}

func testAgentExecutionPlan(t *testing.T) biz.ExecutionPlan {
	t.Helper()
	connection, err := runtimeaccess.NewAgent("host-1")
	if err != nil {
		t.Fatal(err)
	}
	return biz.ExecutionPlan{
		DeploymentID:    "deployment-1",
		WorkerID:        "worker-1",
		FencingToken:    2,
		CutoverSequence: 1,
		OrganizationID:  "organization-1",
		ProjectID:       "project-1",
		ReleaseID:       "release-1",
		ApplicationID:   "application-1",
		EnvironmentID:   "environment-1",
		RuntimeTargetID: "target-1",
		ImageDigest: "registry.example/team/api@sha256:" +
			strings.Repeat("a", 64),
		TargetConnection: connection,
		RuntimeSpec: runtimespec.Spec{
			EnvironmentKeys: []string{"MODE"},
			Resources: runtimespec.Resources{
				CPUMilli:    runtimespec.DefaultCPUMilli,
				MemoryBytes: runtimespec.DefaultMemoryBytes,
			},
		},
		Environment:   []string{"MODE=production"},
		ContainerName: "owndock-runtime",
		ManagedHostID: "host-1",
	}
}
