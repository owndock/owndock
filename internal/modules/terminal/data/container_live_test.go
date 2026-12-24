package data

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	mobyclient "github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/adapters/dockerengine"
	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
)

func TestLocalContainerShell(t *testing.T) {
	image := os.Getenv("OWNDOCK_TERMINAL_TEST_IMAGE")
	if image == "" {
		t.Skip("set OWNDOCK_TERMINAL_TEST_IMAGE to a local image with /bin/sh")
	}
	socket, err := exec.Command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output()
	if err != nil || !strings.HasPrefix(string(socket), "unix://") {
		t.Fatal("requires a local Docker socket")
	}
	target := directContainerTarget(t)
	args := []string{"run", "-d", "--rm", "--network=none", "--name", target.ContainerName}
	for k, v := range authorizedContainer(target, "").Container.Config.Labels {
		args = append(args, "--label", k+"="+v)
	}
	id, err := exec.Command("docker", append(args, image, "sleep", "60")...).Output()
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Command("docker", "stop", "-t", "1", strings.TrimSpace(string(id))).Run()
	gateway, err := NewDirectContainerGateway(&containerCredentialResolverStub{})
	if err != nil {
		t.Fatal(err)
	}
	gateway.openEngine = func(runtimeaccess.Connection, dockerengine.TLSCredential) (containerExecEngine, error) {
		return mobyclient.New(mobyclient.WithHost(strings.TrimSpace(string(socket))))
	}
	stream, err := gateway.OpenContainer(t.Context(), "test-session", target, biz.TerminalSize{Columns: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("printf 'OD_%s_OK\\n' SHELL\n")); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		var out bytes.Buffer
		buf := make([]byte, 1024)
		for out.Len() < 8192 {
			n, err := stream.Read(buf)
			out.Write(buf[:n])
			if bytes.Contains(out.Bytes(), []byte("OD_SHELL_OK")) {
				done <- true
				return
			}
			if err != nil {
				break
			}
		}
		done <- false
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("missing shell response")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("shell timed out")
	}
}
