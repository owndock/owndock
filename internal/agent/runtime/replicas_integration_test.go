package agentruntime

import (
	"context"
	"fmt"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDockerHorizontalScaling(t *testing.T) {
	img := os.Getenv("OWNDOCK_TEST_REPLICA_IMAGE")
	if img == "" {
		t.Skip("isolated Docker daemon required")
	}
	run := func(args ...string) string {
		b, err := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		return strings.TrimSpace(string(b))
	}
	org := fmt.Sprintf("test%d", time.Now().UnixNano())
	name, _ := runtimeidentity.ContainerName(org, "app", "env", "target")
	alias, _ := agentprotocol.DeploymentBackendAlias(org)
	dir := t.TempDir()
	config := fmt.Sprintf(`{"admin":{"listen":"unix//sock/admin.sock","config":{"persist":false}},"apps":{"http":{"servers":{"%s":{"listen":[":9090"],"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"%s:8080"}]}]}]}}}}}`, alias, alias)
	if err := os.WriteFile(dir+"/config.json", []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	gw := run("run", "-d", "--network", agentprotocol.ManagedIngressNetwork, "-v", dir+":/sock", img, "/caddy", "run", "--config", "/sock/config.json")
	defer run("rm", "-f", "--volumes", gw)
	args := []string{"run", "-d", "--name", name, "--network", agentprotocol.ManagedIngressNetwork, "--network-alias", alias, "--cpus=0.1", "--memory=64m", "--health-cmd", "test ! -f /unhealthy", "--health-interval=1s", "--health-retries=1"}
	for k, v := range map[string]string{organizationLabel: org, projectLabel: org, managedHostLabel: "host", runtimeTargetLabel: "target", deploymentLabel: org, applicationLabel: "app", environmentLabel: "env"} {
		args = append(args, "--label", k+"="+v)
	}
	id := run(append(args, img, "/echo")...)
	defer run("rm", "-f", "--volumes", id)
	gateway, err := NewCaddyGateway(CaddyGatewayConfig{AdminSocket: dir + "/admin.sock", RequestTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	e := DockerExecutor{newDeploymentEngine: newLocalDockerDeploymentEngine, socketPath: "/var/run/docker.sock", ingress: &IngressExecutor{gateway: gateway}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := e.StartCPUScaling(ctx, dir, org, "host", slog.Default()); err != nil {
		t.Fatal(err)
	}
	x := agentprotocol.ContainerControl{OrganizationID: org, ProjectID: org, ManagedHostID: "host", RuntimeTargetID: "target", DeploymentID: org, RuntimeID: id, Action: "replicas", Task: &agentprotocol.ContainerTask{Replicas: &agentprotocol.Replicas{Min: 1, Max: 2}}}
	defer func() { exec.Command("docker", "rm", "-f", "--volumes", copyName(name, 2)).Run() }()
	time.Sleep(2500 * time.Millisecond)
	if !e.controlContainer(t.Context(), x, &agentprotocol.AgentCommandResult{}) {
		t.Fatalf("enable failed: %s", run("logs", gw))
	}
	cancel()
	restored := DockerExecutor{newDeploymentEngine: newLocalDockerDeploymentEngine, socketPath: "/var/run/docker.sock", ingress: e.ingress}
	if err := restored.StartCPUScaling(ctx, dir, org, "host", slog.Default()); err != nil {
		t.Fatal(err)
	}
	x = restored.scaling.rules[name]
	if x.Task == nil || x.Task.Replicas == nil {
		t.Fatal("policy lost after restart")
	}
	wait := func(want int) {
		for i := 0; i < 13; i++ {
			restored.reconcileReplicas(t.Context(), name, x, slog.Default())
			restored.scaling.mu.Lock()
			ready := restored.scaling.ready[name]
			restored.scaling.mu.Unlock()
			if ready == want {
				return
			}
			time.Sleep(1350 * time.Millisecond)
		}
		t.Fatalf("expected %d ready: %s", want, run("logs", gw))
	}
	wait(2)
	fetch := func() string { return run("exec", gw, "/bin/busybox", "wget", "-qO-", "http://127.0.0.1:9090/") }
	responses := map[string]int{}
	for i := 0; i < 24; i++ {
		responses[fetch()]++
	}
	if len(responses) != 2 {
		t.Fatal(responses)
	}
	t.Log("requests by replica", responses)
	run("exec", id, "touch", "/unhealthy")
	wait(1)
	for i := 0; i < 6; i++ {
		if fetch() == id[:12] {
			t.Fatal("unhealthy primary received traffic")
		}
	}
	t.Log("primary excluded")
	run("exec", id, "rm", "/unhealthy")
	wait(2)
	run("exec", id, "touch", "/idle")
	run("exec", copyName(name, 2), "touch", "/idle")
	restored.scaling.mu.Lock()
	delete(restored.scaling.samples, name)
	restored.scaling.mu.Unlock()
	wait(1)
	for i := 0; i < 6; i++ {
		if fetch() != id[:12] {
			t.Fatal("traffic after scale down")
		}
	}
	x.Task = &agentprotocol.ContainerTask{}
	if !restored.controlContainer(t.Context(), x, &agentprotocol.AgentCommandResult{}) {
		t.Fatal("disable failed")
	}
}
