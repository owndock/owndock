package agentruntime

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"io"
	"path"
	"strings"
)

type fileEngine interface {
	resourceEngine
	ContainerStatPath(context.Context, string, client.ContainerStatPathOptions) (client.ContainerStatPathResult, error)
	CopyFromContainer(context.Context, string, client.CopyFromContainerOptions) (client.CopyFromContainerResult, error)
	CopyToContainer(context.Context, string, client.CopyToContainerOptions) (client.CopyToContainerResult, error)
	ContainerUpdate(context.Context, string, client.ContainerUpdateOptions) (client.ContainerUpdateResult, error)
}

func workspace(ctx context.Context, engine dockerDeploymentEngine, x agentprotocol.ContainerControl, r client.ContainerInspectResult, pool *transferPool) (*agentprotocol.ContainerView, bool) {
	e, ok := engine.(fileEngine)
	t := x.Task
	if !ok || t == nil || !t.Valid(x.Action) || r.Container.HostConfig == nil {
		return nil, false
	}
	s := resourceScope{x.OrganizationID, x.ProjectID, x.ManagedHostID, x.RuntimeTargetID}
	config := r.Container.HostConfig
	out := &agentprotocol.ContainerView{CPU: config.NanoCPUs / 1000000, Memory: config.Memory >> 20}
	switch x.Action {
	case "processes", "diagnostic_files", "preview":
		return diagnostics(ctx, e, x, r, out)
	}
	if x.Action == "limits" {
		resources := container.Resources{NanoCPUs: t.CPU * 1000000, Memory: t.Memory << 20}
		if config.MemorySwap > 0 && config.MemorySwap < resources.Memory {
			resources.MemorySwap = resources.Memory
		}
		_, err := e.ContainerUpdate(ctx, x.RuntimeID, client.ContainerUpdateOptions{Resources: &resources})
		if err != nil {
			return nil, false
		}
		latest, err := engine.ContainerInspect(ctx, x.RuntimeID, client.ContainerInspectOptions{})
		if err != nil || latest.Container.HostConfig == nil || latest.Container.HostConfig.NanoCPUs != resources.NanoCPUs || latest.Container.HostConfig.Memory != resources.Memory {
			return nil, false
		}
		out.CPU = t.CPU
		out.Memory = t.Memory
		return out, true
	}
	volume := ""
	found, rw := false, false
	for _, m := range r.Container.Mounts {
		if m.Type != "volume" || !strings.HasPrefix(m.Name, s.name("")) || !s.volume(ctx, e, m.Name) {
			continue
		}
		out.Mounts = append(out.Mounts, m.Destination)
		if m.Destination == t.Mount {
			found = true
			rw = m.RW
			volume = m.Name
		}
	}
	if x.Action == "inspect" {
		return out, true
	}
	if !found {
		return nil, false
	}
	dir := path.Join(t.Mount, t.Dir)
	src := path.Join(dir, t.File)
	for _, m := range r.Container.Mounts {
		if strings.HasPrefix(m.Destination, t.Mount+"/") && (m.Destination == src || strings.HasPrefix(src, m.Destination+"/")) {
			return nil, false
		}
	}
	// Never traverse a symlink in a user-selected directory.
	for part := dir; part != t.Mount; part = path.Dir(part) {
		st, err := e.ContainerStatPath(ctx, x.RuntimeID, client.ContainerStatPathOptions{Path: part})
		if err != nil || !st.Stat.Mode.IsDir() || st.Stat.LinkTarget != "" {
			return nil, false
		}
	}
	if t.Transfer != nil {
		if x.Action == "put_part" && !rw {
			return nil, false
		}
		v, err := e.VolumeInspect(ctx, volume, client.VolumeInspectOptions{})
		if err != nil || v.Volume.Name != volume || !s.owns(v.Volume.Labels) || v.Volume.Driver != "local" || len(v.Volume.Options) > 0 || !path.IsAbs(v.Volume.Mountpoint) || !strings.HasSuffix(v.Volume.Mountpoint, "/"+volume+"/_data") {
			return nil, false
		}
		if !pool.part(v.Volume.Mountpoint, x, out) {
			return nil, false
		}
		return out, true
	}
	if x.Action == "write" || x.Action == "upload" || x.Action == "mkdir" {
		if !rw {
			return nil, false
		}
		st, err := e.ContainerStatPath(ctx, x.RuntimeID, client.ContainerStatPathOptions{Path: src})
		if err != nil && !cerrdefs.IsNotFound(err) || err == nil && (x.Action == "mkdir" || !st.Stat.Mode.IsRegular() || st.Stat.LinkTarget != "") {
			return nil, false
		}
		data := []byte(t.Text)
		if x.Action == "upload" {
			data, err = base64.StdEncoding.DecodeString(t.Data)
			if err != nil {
				return nil, false
			}
		}
		h := tar.Header{Name: t.File, Mode: 0644, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if x.Action == "mkdir" {
			h.Typeflag = tar.TypeDir
			h.Mode = 0755
		}
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		if tw.WriteHeader(&h) != nil {
			return nil, false
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				return nil, false
			}
		}
		if tw.Close() != nil {
			return nil, false
		}
		_, err = e.CopyToContainer(ctx, x.RuntimeID, client.CopyToContainerOptions{DestinationPath: dir, Content: &b})
		return out, err == nil
	}
	arc, err := e.CopyFromContainer(ctx, x.RuntimeID, client.CopyFromContainerOptions{SourcePath: src})
	if err != nil {
		return nil, false
	}
	defer arc.Content.Close()
	bounded := &io.LimitedReader{R: arc.Content, N: 8 << 20}
	tr := tar.NewReader(bounded)
	if x.Action == "read" || x.Action == "download" {
		h, err := tr.Next()
		if err != nil || h.Typeflag != tar.TypeReg || h.Name != t.File || h.Size > 32768 || !arc.Stat.Mode.IsRegular() {
			return nil, false
		}
		data, err := io.ReadAll(tr)
		if err == nil && x.Action == "download" {
			out.Data = base64.StdEncoding.EncodeToString(data)
			return out, true
		}
		if err != nil || !agentprotocol.ValidText(string(data)) {
			return nil, false
		}
		out.Text = string(data)
		return out, true
	}
	if !arc.Stat.Mode.IsDir() {
		return nil, false
	}
	for {
		h, err := tr.Next()
		if bounded.N == 0 {
			out.Truncated = true
			return out, true
		}
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		entry := strings.TrimSuffix(h.Name, "/")
		name := path.Base(entry)
		if path.Dir(entry) != path.Base(src) || !agentprotocol.ValidFile(name) {
			continue
		}
		if len(out.Files)+len(out.Directories) >= 100 {
			out.Truncated = true
			return out, true
		}
		switch h.Typeflag {
		case tar.TypeDir:
			out.Directories = append(out.Directories, name)
		case tar.TypeReg:
			out.Files = append(out.Files, name)
		}
	}
}
