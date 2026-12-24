package agentruntime

import (
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

func TestDiagnosticBoundaries(t *testing.T) {
	var r client.ContainerInspectResult
	r.Container.Mounts = []container.MountPoint{{Destination: "/app"}}
	if !safeDiagnosticPath("/version", r) {
		t.Fatal("version blocked")
	}
	for _, s := range []string{"/app/version", "/proc/1/environ", "/run/secrets/key", "/sys/test", "/etc/../version", "/.env", "/root/a", "/dev/null", "/", "version"} {
		if safeDiagnosticPath(s, r) {
			t.Fatalf("unsafe path %q", s)
		}
	}
	if (agentprotocol.ContainerTask{Text: "args"}).Valid("processes") || (agentprotocol.ContainerTask{File: "/../version"}).Valid("preview") {
		t.Fatal("unexpected parameters accepted")
	}
}
