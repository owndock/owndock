package debugshell

import (
	"context"
	"encoding/json"
	"github.com/moby/moby/api/types/container"
	docker "github.com/moby/moby/client"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDebugLifecycle(t *testing.T) {
	var removed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "HEAD":
			w.WriteHeader(404)
		case strings.HasSuffix(r.URL.Path, "/create"):
			var req struct {
				HostConfig container.HostConfig
				User       string
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || !req.HostConfig.ReadonlyRootfs || req.HostConfig.NetworkMode != "container:target" || req.User != "65534:65534" {
				t.Error("isolation")
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			w.Write([]byte(`{"Id":"debug"}`))
		case strings.HasSuffix(r.URL.Path, "/attach"):
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nready")
			rw.Flush()
			rw.ReadByte()
		case r.Method == "DELETE":
			removed.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	c, err := docker.New(docker.WithHost("tcp://"+srv.Listener.Addr().String()), docker.WithAPIVersion("1.51"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var target docker.ContainerInspectResult
	target.Container.ID = "target"
	target.Container.HostConfig = &container.HostConfig{}
	allowed := func(context.Context) bool { return true }
	t.Setenv("OWNDOCK_TERMINAL_DEBUG_IMAGE", "bad")
	if _, err := Try(t.Context(), c, target, allowed); err == nil {
		t.Fatal("unpinned")
	}
	t.Setenv("OWNDOCK_TERMINAL_DEBUG_IMAGE", "sha256:"+strings.Repeat("a", 64))
	if _, err := Try(t.Context(), c, target, func(context.Context) bool { return false }); err == nil {
		t.Fatal("stale")
	}
	if sh, err := Try(t.Context(), nil, target, allowed); err != nil || sh != nil {
		t.Fatal("disabled")
	}
	var checks atomic.Int32
	sh, err := Try(t.Context(), c, target, func(context.Context) bool { return checks.Add(1) <= 2 })
	if err != nil || sh == nil {
		t.Fatal(err)
	}
	defer sh.Close()
	b := make([]byte, 5)
	if _, err = io.ReadFull(sh, b); err != nil || string(b) != "ready" {
		t.Fatal(err)
	}
	if err = sh.Resize(t.Context(), 80, 24); err != nil {
		t.Fatal(err)
	}
	if _, err = sh.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sh.done:
	case <-time.After(6 * time.Second):
		t.Fatal("revocation timeout")
	}
	sh.Close()
	sh.Close()
	if removed.Load() != 1 {
		t.Fatal("cleanup")
	}
}
