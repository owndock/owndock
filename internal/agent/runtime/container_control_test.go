package agentruntime

import (
	"context"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

type controlStub struct {
	*agentDockerEngineStub
	calls int
}

func (s *controlStub) ContainerStop(context.Context, string, client.ContainerStopOptions) (client.ContainerStopResult, error) {
	s.calls++
	return client.ContainerStopResult{}, nil
}
func (s *controlStub) ContainerRestart(context.Context, string, client.ContainerRestartOptions) (client.ContainerRestartResult, error) {
	s.calls++
	return client.ContainerRestartResult{}, nil
}
func TestControlRequiresCurrentSlotAndOwnership(t *testing.T) {
	stub := &controlStub{agentDockerEngineStub: newAgentDockerEngineStub()}
	e := DockerExecutor{newDeploymentEngine: func(string) (dockerDeploymentEngine, error) { return stub, nil }}
	x := agentprotocol.ContainerControl{OrganizationID: "o", ProjectID: "p", RuntimeTargetID: "t", ManagedHostID: "h", DeploymentID: "d", Action: "stop", RuntimeID: strings.Repeat("a", 64)}
	name, _ := runtimeidentity.ContainerName("p", "a", "e", "t")
	labels := map[string]string{organizationLabel: "o", projectLabel: "p", runtimeTargetLabel: "t", managedHostLabel: "h", deploymentLabel: "d", applicationLabel: "a", environmentLabel: "e"}
	r := container.InspectResponse{ID: x.RuntimeID, Name: "/" + name, Config: &container.Config{Labels: labels}}
	stub.containers[x.RuntimeID] = client.ContainerInspectResult{Container: r}
	for k, v := range labels {
		labels[k] = "different"
		if e.controlContainer(t.Context(), x) {
			t.Fatalf("accepted mismatch on %s", k)
		}
		labels[k] = v
	}
	if !e.controlContainer(t.Context(), x) {
		t.Fatal("current slot rejected")
	}
	r.Name += "-previous-1"
	stub.containers[x.RuntimeID] = client.ContainerInspectResult{Container: r}
	if e.controlContainer(t.Context(), x) || stub.calls != 1 {
		t.Fatal("unexpected engine operation")
	}
}
