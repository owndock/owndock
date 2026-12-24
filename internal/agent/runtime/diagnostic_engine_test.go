package agentruntime

import (
	"archive/tar"
	"bytes"
	"context"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"io"
	"os"
	"strings"
	"testing"
)

type diagnosticFixture struct {
	fileEngine
	link bool
}

func (d diagnosticFixture) ContainerStatPath(_ context.Context, _ string, o client.ContainerStatPathOptions) (r client.ContainerStatPathResult, e error) {
	if o.Path == "/app" {
		r.Stat.Mode = os.ModeDir
	}
	if d.link {
		r.Stat.LinkTarget = "elsewhere"
	}
	return
}
func (d diagnosticFixture) CopyFromContainer(context.Context, string, client.CopyFromContainerOptions) (r client.CopyFromContainerResult, e error) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	w.WriteHeader(&tar.Header{Name: "VERSION", Size: 2, Typeflag: tar.TypeReg})
	w.Write([]byte("v2"))
	w.Close()
	r.Content = io.NopCloser(&buf)
	return
}
func (d diagnosticFixture) ContainerTop(context.Context, string, client.ContainerTopOptions) (r client.ContainerTopResult, e error) {
	r.Titles = make([]string, 7)
	r.Processes = [][]string{{"skip"}, {"1", "0", "S", "1", "0", "2", "app"}, {"2", "1", "S", "1", "0", "1", strings.Repeat("x", 8200)}}
	return
}
func TestDiagnosticEngine(t *testing.T) {
	t.Setenv("OWNDOCK_DIAGNOSTIC_FILES", "/proc/status,/app/VERSION")
	var r client.ContainerInspectResult
	r.Container.HostConfig = &container.HostConfig{}
	run := func(action string, link bool, want bool) *agentprotocol.ContainerView {
		out, ok := diagnostics(t.Context(), diagnosticFixture{link: link}, agentprotocol.ContainerControl{Action: action, Task: &agentprotocol.ContainerTask{File: "/app/VERSION"}}, r, &agentprotocol.ContainerView{})
		if ok != want {
			t.Fatalf("%s %v", action, ok)
		}
		return out
	}
	if len(run("diagnostic_files", false, true).Files) != 1 || run("preview", false, true).Text != "v2" {
		t.Fatal("preview")
	}
	run("preview", true, false)
	if x := run("processes", false, true); !x.Truncated || !strings.Contains(x.Text, "app") {
		t.Fatal(x)
	}
	r.Container.HostConfig.PidMode = "host"
	run("processes", false, false)
}
