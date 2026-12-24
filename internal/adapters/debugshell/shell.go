// Package debugshell provides an opt-in network-only shell for images without a shell.
package debugshell

import (
	"context"
	"errors"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	docker "github.com/moby/moby/client"
)

var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var unavailable = errors.New("network debug terminal unavailable")

// Try returns nil without error for a normal image or a disabled fallback.
// Callers have already authorized and inspected the exact deployment instance.
func Try(ctx context.Context, client *docker.Client, target docker.ContainerInspectResult, current func(context.Context) bool) (*Shell, error) {
	image := os.Getenv("OWNDOCK_TERMINAL_DEBUG_IMAGE")
	if image == "" || client == nil {
		return nil, nil
	}
	if !imageID.MatchString(image) {
		return nil, unavailable
	}
	id := target.Container.ID
	for _, path := range []string{"/bin/sh", "/bin/bash", "/bin/ash"} {
		_, err := client.ContainerStatPath(ctx, id, docker.ContainerStatPathOptions{Path: path})
		if err == nil {
			return nil, nil
		}
		if !errdefs.IsNotFound(err) {
			return nil, unavailable
		}
	}
	hc := target.Container.HostConfig
	if hc == nil || hc.NetworkMode.IsHost() || hc.NetworkMode.IsContainer() || !current(ctx) {
		return nil, unavailable
	}
	limit := int64(32)
	result, err := client.ContainerCreate(ctx, docker.ContainerCreateOptions{
		Config: &container.Config{Image: image, User: "65534:65534", Tty: true, OpenStdin: true, StdinOnce: true, AttachStdin: true, AttachStdout: true, AttachStderr: true,
			Entrypoint: []string{"/bin/sh", "-c"}, Cmd: []string{"echo '[OwnDock] Isolated debug shell - application network only'; exec timeout -s KILL 900 /bin/sh -i"},
			Labels: map[string]string{"net.owndock.debug_for": id}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode("container:" + id), ReadonlyRootfs: true, AutoRemove: true,
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"},
			Resources: container.Resources{Memory: 64 << 20, NanoCPUs: 250000000, PidsLimit: &limit}},
	})
	if err != nil {
		return nil, unavailable
	}
	attached := false
	defer func() {
		if !attached {
			remove(client, result.ID)
		}
	}()
	conn, err := client.ContainerAttach(ctx, result.ID, docker.ContainerAttachOptions{Stream: true, Stdin: true, Stdout: true, Stderr: true})
	if err != nil {
		return nil, unavailable
	}
	if _, err = client.ContainerStart(ctx, result.ID, docker.ContainerStartOptions{}); err != nil || !current(ctx) {
		conn.Close()
		return nil, unavailable
	}
	attached = true
	shell := &Shell{client: client, id: result.ID, conn: conn, done: make(chan struct{})}
	go shell.watch(ctx, current)
	return shell, nil
}

type Shell struct {
	client *docker.Client
	id     string
	conn   docker.ContainerAttachResult
	once   sync.Once
	done   chan struct{}
}

func (s *Shell) Read(b []byte) (int, error)  { return s.conn.Reader.Read(b) }
func (s *Shell) Write(b []byte) (int, error) { return s.conn.Conn.Write(b) }
func (s *Shell) Resize(ctx context.Context, cols, rows uint16) error {
	_, err := s.client.ContainerResize(ctx, s.id, docker.ContainerResizeOptions{Width: uint(cols), Height: uint(rows)})
	return err
}
func remove(c *docker.Client, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = c.ContainerRemove(ctx, id, docker.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
}
func (s *Shell) Close() error {
	s.once.Do(func() { close(s.done); s.conn.Close(); remove(s.client, s.id); s.client.Close() })
	return nil
}
func (s *Shell) watch(ctx context.Context, current func(context.Context) bool) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	defer s.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case <-ticker.C:
			check, cancel := context.WithTimeout(ctx, 4*time.Second)
			ok := current(check)
			cancel()
			if !ok {
				return
			}
		}
	}
}
