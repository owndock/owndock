package agentruntime

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestIsolatedWorkspaceDocker(t *testing.T) {
	image := os.Getenv("OWNDOCK_TEST_BUSYBOX_IMAGE")
	if image == "" {
		t.Skip("requires an isolated Docker daemon and local busybox image")
	}
	run := func(args ...string) string {
		b, err := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		return strings.TrimSpace(string(b))
	}
	org := strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "")
	scope := resourceScope{org, org, "host", "target"}
	volume := scope.name("test")
	labels := scope.labels()
	args := []string{"volume", "create"}
	for k, v := range labels {
		args = append(args, "--label", k+"="+v)
	}
	run(append(args, volume)...)
	defer run("volume", "rm", volume)
	labels[applicationLabel] = "app"
	labels[environmentLabel] = "env"
	labels[deploymentLabel] = "deployment"
	name, _ := runtimeidentity.ContainerName(org, "app", "env", "target")
	args = []string{"run", "--pull=never", "--network=none", "-d", "--name", name, "--cpus=0.2", "-v", volume + ":/data", "-v", volume + ":/mnt:ro"}
	for k, v := range labels {
		args = append(args, "--label", k+"="+v)
	}
	id := run(append(args, image, "sh", "-c", "ln -s /etc /data/link; while [ ! -f /data/idle ]; do :; done; exec sleep 360")...)
	defer run("rm", "-f", id)
	x := agentprotocol.ContainerControl{OrganizationID: org, ProjectID: org, ManagedHostID: "host", RuntimeTargetID: "target", DeploymentID: "deployment", RuntimeID: id}
	e := DockerExecutor{newDeploymentEngine: newLocalDockerDeploymentEngine, socketPath: "/var/run/docker.sock"}
	if err := e.StartCPUScaling(t.Context(), t.TempDir(), org, "host", slog.Default()); err != nil {
		t.Fatal(err)
	}
	call := func(op string, task agentprotocol.ContainerTask, want bool) *agentprotocol.ContainerView {
		t.Helper()
		x.Action = op
		x.Task = &task
		var r agentprotocol.AgentCommandResult
		if e.controlContainer(t.Context(), x, &r) != want {
			t.Fatalf("unexpected %s result", op)
		}
		return r.View
	}
	call("mkdir", agentprotocol.ContainerTask{Mount: "/mnt", File: "blocked"}, false)
	call("files", agentprotocol.ContainerTask{Mount: "/data", Dir: "link"}, false)
	call("mkdir", agentprotocol.ContainerTask{Mount: "/data", File: "nested"}, true)
	if len(call("files", agentprotocol.ContainerTask{Mount: "/data"}, true).Directories) != 1 {
		t.Fatal("directory list")
	}
	data := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0, 255}, 16384))
	task := agentprotocol.ContainerTask{Mount: "/data", Dir: "nested", File: "test.bin", Data: data}
	call("upload", task, true)
	task.Data = ""
	if call("download", task, true).Data != data {
		t.Fatal("binary mismatch")
	}
	call("read", task, false)
	if len(call("files", agentprotocol.ContainerTask{Mount: "/data", Dir: "nested"}, true).Files) != 1 {
		t.Fatal("file list")
	}
	blob := make([]byte, 8<<20+113)
	rand.Read(blob)
	v := agentprotocol.Transfer{ID: strings.Repeat("a", 32), Size: int64(len(blob))}
	part := agentprotocol.ContainerTask{Mount: "/data", Dir: "nested", File: "blob.bin", Transfer: &v}
	for offset := 0; offset < len(blob); offset += 32768 {
		v.Offset = int64(offset)
		part.Data = base64.StdEncoding.EncodeToString(blob[offset:min(offset+32768, len(blob))])
		call("put_part", part, true)
	}
	v.ID = strings.Repeat("b", 32)
	v.Size = 0
	part.Data = ""
	var received []byte
	for len(received) < len(blob) {
		v.Offset = int64(len(received))
		reply := call("get_part", part, true)
		v.Size = reply.Size
		chunk, err := base64.StdEncoding.DecodeString(reply.Data)
		if err != nil || len(chunk) == 0 {
			t.Fatal("invalid file part")
		}
		received = append(received, chunk...)
	}
	if !bytes.Equal(received, blob) {
		t.Fatal("round trip mismatch")
	}
	t.Logf("verified %d bytes sha256=%x", len(blob), sha256.Sum256(received))
	call("autoscale", agentprotocol.ContainerTask{Scale: &agentprotocol.CPUScale{Min: 100, Max: 250}}, true)
	for i := 0; i < 7; i++ {
		e.scaleOnce(t.Context(), name, x, slog.Default())
		if call("inspect", agentprotocol.ContainerTask{}, true).CPU == 250 {
			break
		}
		time.Sleep(1500 * time.Millisecond)
		e.scaling.mu.Lock()
		x = e.scaling.rules[name]
		e.scaling.mu.Unlock()

	}
	if call("inspect", agentprotocol.ContainerTask{}, true).CPU != 250 {
		t.Fatal("CPU not scaled")
	}
	run("exec", id, "touch", "/data/idle")
	// Start a fresh sampling window to test sustained low usage independently of cooldown.
	call("autoscale", agentprotocol.ContainerTask{Scale: &agentprotocol.CPUScale{Min: 200, Max: 250}}, true)
	for i := 0; i < 9; i++ {
		e.scaleOnce(t.Context(), name, x, slog.Default())
		if call("inspect", agentprotocol.ContainerTask{}, true).CPU == 200 {
			break
		}
		time.Sleep(1300 * time.Millisecond)
		e.scaling.mu.Lock()
		x = e.scaling.rules[name]
		e.scaling.mu.Unlock()
	}
	if call("inspect", agentprotocol.ContainerTask{}, true).CPU != 200 {
		t.Fatal("CPU not reduced")
	}
	call("autoscale", agentprotocol.ContainerTask{}, true)
	if call("inspect", agentprotocol.ContainerTask{}, true).Scale != nil {
		t.Fatal("not disabled")
	}
}
