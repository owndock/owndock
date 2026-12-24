package agentruntime

import (
	"archive/tar"
	"context"
	"io"
	"os"
	"path"
	"strings"

	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

type processEngine interface {
	ContainerTop(context.Context, string, client.ContainerTopOptions) (client.ContainerTopResult, error)
}

func diagnostics(ctx context.Context, e fileEngine, x agentprotocol.ContainerControl, r client.ContainerInspectResult, out *agentprotocol.ContainerView) (*agentprotocol.ContainerView, bool) {
	if x.Action == "processes" {
		engine, ok := e.(processEngine)
		if !ok || r.Container.HostConfig.PidMode.IsHost() || r.Container.HostConfig.PidMode.IsContainer() {
			return nil, false
		}
		top, err := engine.ContainerTop(ctx, x.RuntimeID, client.ContainerTopOptions{Arguments: []string{"-o", "pid,ppid,stat,etime,time,rss,comm"}})
		if err != nil || len(top.Titles) != 7 {
			return nil, false
		}
		for _, row := range top.Processes {
			if len(row) != 7 {
				continue
			}
			line := strings.Join(row, "\t") + "\n"
			if len(out.Text)+len(line) > 8192 {
				out.Truncated = true
				break
			}
			out.Text += line
		}
		return out, agentprotocol.ValidText(out.Text)
	}
	// Only operator-selected, non-mounted, regular text files. No arbitrary path argument.
	allowed := []string{"/version", "/VERSION", "/etc/os-release", "/app/VERSION", "/app/version", "/app/README.md"}
	if configured := os.Getenv("OWNDOCK_DIAGNOSTIC_FILES"); configured != "" {
		allowed = strings.Split(configured, ",")
	}
	for _, name := range allowed {
		if len(out.Files) >= 32 {
			break
		}
		if !safeDiagnosticPath(name, r) {
			continue
		}
		if x.Action == "preview" && x.Task.File != name {
			continue
		}
		valid := true
		for part := name; part != "/"; part = path.Dir(part) {
			st, err := e.ContainerStatPath(ctx, x.RuntimeID, client.ContainerStatPathOptions{Path: part})
			if err != nil || st.Stat.LinkTarget != "" || part == name && (!st.Stat.Mode.IsRegular() || st.Stat.Size > 8192) || part != name && !st.Stat.Mode.IsDir() {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if x.Action == "diagnostic_files" {
			out.Files = append(out.Files, name)
			continue
		}
		arc, err := e.CopyFromContainer(ctx, x.RuntimeID, client.CopyFromContainerOptions{SourcePath: name})
		if err != nil {
			return nil, false
		}
		defer arc.Content.Close()
		tr := tar.NewReader(io.LimitReader(arc.Content, 16384))
		h, err := tr.Next()
		if err != nil || h.Typeflag != tar.TypeReg || h.Name != path.Base(name) || h.Size > 8192 || !arc.Stat.Mode.IsRegular() || arc.Stat.LinkTarget != "" {
			return nil, false
		}
		b, err := io.ReadAll(tr)
		if err != nil || !agentprotocol.ValidText(string(b)) {
			return nil, false
		}
		out.Text = string(b)
		return out, true
	}
	return out, x.Action == "diagnostic_files"
}

func safeDiagnosticPath(name string, r client.ContainerInspectResult) bool {
	if !path.IsAbs(name) || name != path.Clean(name) || len(name) > 192 {
		return false
	}
	for _, part := range strings.Split(name[1:], "/") {
		if !agentprotocol.ValidFile(part) {
			return false
		}
	}
	switch strings.Split(name, "/")[1] {
	case "proc", "sys", "dev", "run", "root", "var", "home":
		return false
	}
	for _, m := range r.Container.Mounts {
		if m.Destination == "/" || name == m.Destination || strings.HasPrefix(name, m.Destination+"/") {
			return false
		}
	}
	return true
}
