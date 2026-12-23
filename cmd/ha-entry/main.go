// ha-entry serves one owner-configured application. Each ingress runs independently.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

type config struct {
	Listen      string
	Backend     string
	Health      string
	Application string
	Project     string
	Environment string
	Target      string
	Peer        string
}

var id = regexp.MustCompile("^[0-9a-f]{32}$")
var ns = regexp.MustCompile("^/var/run/docker/netns/[0-9a-f]{12}$")

func (c config) valid() bool {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || (host != "127.0.0.1" && !(host == "0.0.0.0" && os.Getenv("OWNDOCK_ISOLATED_VM") == "1")) || !strings.HasPrefix(c.Health, "/") {
		return false
	}
	for _, a := range []string{c.Backend, c.Peer} {
		if a == "" {
			continue
		}
		h, _, e := net.SplitHostPort(a)
		if e != nil || h != "127.0.0.1" {
			return false
		}
	}
	return c.Backend != "" && (c.Application == "" || id.MatchString(c.Application) && id.MatchString(c.Project) && id.MatchString(c.Environment) && id.MatchString(c.Target))
}
func (c config) dial(ctx context.Context) (net.Conn, error) {
	if c.Application == "" {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", c.Backend)
	}
	args := []string{"ps", "--no-trunc", "--format", "{{.ID}}", "--filter", "health=healthy"}
	for k, v := range map[string]string{"project_id": c.Project, "application_id": c.Application, "environment_id": c.Environment, "runtime_target_id": c.Target} {
		args = append(args, "--filter", "label=net.owndock."+k+"="+v)
	}
	ids, e := exec.CommandContext(ctx, "docker", args...).Output()
	if e != nil {
		return nil, e
	}
	for _, cid := range strings.Fields(string(ids)) {
		raw, e := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Name}} {{.NetworkSettings.SandboxKey}} {{.HostConfig.NetworkMode}}", cid).Output()
		fields := strings.Fields(string(raw))
		if e != nil || len(fields) != 3 || !regexp.MustCompile("^/owndock-[0-9a-f]{24}$").MatchString(fields[0]) || !ns.MatchString(fields[1]) || fields[2] == "host" || strings.HasPrefix(fields[2], "container:") {
			continue
		}
		_, port, _ := net.SplitHostPort(c.Backend)
		left, right, e := socketPair()
		if e != nil {
			return nil, e
		}
		cmd := exec.Command("nsenter", "--net="+fields[1], "/usr/local/bin/owndock-ci-stream", "--ready", port)
		cmd.Stdin = right
		cmd.Stdout = right
		e = cmd.Start()
		right.Close()
		if e != nil {
			left.Close()
			return nil, e
		}
		go func() { _ = cmd.Wait() }()
		left.SetReadDeadline(time.Now().Add(4 * time.Second))
		var buf [1]byte
		_, e = io.ReadFull(left, buf[:])
		if e != nil || buf[0] != 1 {
			left.Close()
			continue
		}
		left.SetReadDeadline(time.Time{})
		return left, nil
	}
	return nil, errors.New("no ready deployment")
}

type ingress struct {
	cfg   config
	mu    sync.RWMutex
	ready bool
}

func (i *ingress) check() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return i.cfg.dial(ctx) }}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost"+i.cfg.Health, nil)
	if err != nil {
		return
	}
	resp, e := tr.RoundTrip(req)
	ok := e == nil && resp.StatusCode/100 == 2
	if e == nil {
		resp.Body.Close()
	}
	i.mu.Lock()
	i.ready = ok
	i.mu.Unlock()
}
func (i *ingress) serve(c net.Conn) {
	defer c.Close()
	i.mu.RLock()
	ok := i.ready
	i.mu.RUnlock()
	var up net.Conn
	var e error
	if ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		up, e = i.cfg.dial(ctx)
		cancel()
	}
	if !ok || e != nil {
		if i.cfg.Peer == "" {
			return
		}
		up, e = net.DialTimeout("tcp", i.cfg.Peer, 3*time.Second)
		if e != nil {
			return
		}
	}
	defer up.Close()
	deadline := time.Now().Add(2 * time.Minute)
	c.SetDeadline(deadline)
	up.SetDeadline(deadline)
	go func() {
		io.Copy(up, c)
		if w, ok := up.(interface{ CloseWrite() error }); ok {
			w.CloseWrite()
		}
	}()
	io.Copy(c, up)
}
func main() {
	if len(os.Args) != 2 {
		panic("configuration file required")
	}
	b, e := os.ReadFile(os.Args[1])
	var cfg config
	if e != nil || json.Unmarshal(b, &cfg) != nil || !cfg.valid() {
		panic("invalid configuration")
	}
	i := &ingress{cfg: cfg}
	i.check()
	go func() {
		for {
			time.Sleep(3 * time.Second)
			i.check()
		}
	}()
	l, e := net.Listen("tcp", cfg.Listen)
	if e != nil {
		panic(e)
	}
	slots := make(chan struct{}, 32)
	fmt.Println("listening", cfg.Listen)
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); i.serve(c) }()
		default:
			c.Close()
		}
	}
}
