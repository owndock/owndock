package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// A route belongs to one organization, project, environment and target.
// Only the local primary is exported, never another peer's forwarded traffic.
type route struct {
	config
	Organization         string
	Listen, Export, Peer int
	AllowSpare           bool
}

func (r route) validate() bool {
	c := r.config
	c.Image = "sha256:" + strings.Repeat("0", 64)
	return c.valid() && r.Image == "" && id.MatchString(r.Organization) && r.Listen >= 20000 && r.Listen <= 23997 && r.Export == r.Listen+1 && r.Peer == r.Listen+2
}
func (r route) matches(v info) bool {
	if !v.State.Running || !digest.MatchString(v.Image) || v.State.Health != nil && v.State.Health.Status != "healthy" {
		return false
	}
	for _, pair := range append(r.labels(), "net.owndock.organization_id="+r.Organization) {
		k, x, _ := strings.Cut(pair, "=")
		if v.Config.Labels[k] != x {
			return false
		}
	}
	return true
}
func (r route) discover() (string, info) {
	args := []string{"ps", "-q", "--no-trunc"}
	for _, l := range r.labels() {
		args = append(args, "--filter", "label="+l)
	}
	raw, err := docker(args...)
	if err != nil {
		return "", info{}
	}
	var selected info
	var address string
	var seq uint64
	for _, cid := range strings.Fields(raw) {
		v, e := inspect(cid)
		if e != nil || !r.matches(v) {
			continue
		}
		n, e := strconv.ParseUint(v.Config.Labels["net.owndock.cutover_sequence"], 10, 64)
		if e != nil || n <= seq {
			continue
		}
		if a := r.dynamicAddress(v); a != "" {
			address, selected, seq = a, v, n
		}
	}
	return address, selected
}
func (r route) dynamicAddress(v info) string {
	if v.HostConfig.NetworkMode == "host" || strings.HasPrefix(v.HostConfig.NetworkMode, "container:") {
		return ""
	}
	if v.NetworkSettings.IPAddress != "" {
		return r.address(v)
	}
	names := make([]string, 0, len(v.NetworkSettings.Networks))
	for name := range v.NetworkSettings.Networks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var endpoint struct{ IPAddress string }
		if json.Unmarshal(v.NetworkSettings.Networks[name], &endpoint) != nil {
			continue
		}
		v.NetworkSettings.IPAddress = endpoint.IPAddress
		if a := r.address(v); a != "" {
			return a
		}
	}
	return ""
}
func loop(p int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)) }

type liveRoute struct {
	snapshot atomic.Pointer[state]
	next     atomic.Uint64
}

func (l *liveRoute) serve(primary bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := l.snapshot.Load()
		if s == nil || time.Now().Unix()-s.Updated > 20 || len(s.destinations(primary)) == 0 {
			http.Error(w, "no healthy replica", 503)
			return
		}
		pool := s.destinations(primary)
		if primary && s.RouteKey != "" {
			if r.URL.Path == "/"+s.RouteKey+"/.owndock-ready" {
				w.WriteHeader(204)
				return
			}
			if r.Header.Get("X-OwnDock-Route") != s.RouteKey {
				http.Error(w, "route mismatch", 503)
				return
			}
		}
		r.Header.Del("X-OwnDock-Route")
		if primary && r.URL.Path == "/.owndock-ready" {
			w.WriteHeader(204)
			return
		}
		i := int((l.next.Add(1) - 1) % uint64(len(pool)))
		proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: pool[i]})
		proxy.Transport = client.Transport
		if !primary && pool[i] == s.Peer && s.RouteKey != "" {
			r.Header.Set("X-OwnDock-Route", s.RouteKey)
		}
		if !primary {
			w.Header().Set("X-OwnDock-Slot", strconv.Itoa(i))
		}
		if len(pool) > 1 && (r.Method == "GET" || r.Method == "HEAD") && r.ContentLength == 0 && r.Header.Get("Upgrade") == "" {
			proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, _ error) {
				fallback := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: pool[(i+1)%len(pool)]})
				fallback.Transport = client.Transport
				r.Header.Del("X-OwnDock-Route")
				if pool[(i+1)%len(pool)] == s.Peer && s.RouteKey != "" {
					r.Header.Set("X-OwnDock-Route", s.RouteKey)
				}
				fallback.ServeHTTP(w, r)
			}
		}
		proxy.ServeHTTP(w, r)
	}
}
func safeEnv(env []string) bool {
	for _, v := range env {
		if !strings.HasPrefix(v, "PATH=") && !strings.HasPrefix(v, "OTEL_RESOURCE_ATTRIBUTES=") {
			return false
		}
	}
	return true
}
func runRoute(file string) error {
	var r route
	b, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(b, &r) != nil || !r.validate() {
		return errors.New("invalid dynamic route")
	}
	var l liveRoute
	for port, primary := range map[int]bool{r.Listen: false, r.Export: true} {
		server := &http.Server{Addr: loop(port), Handler: l.serve(primary), ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 55 * time.Second}
		go func() { log.Fatal(server.ListenAndServe()) }()
	}
	var p policy
	var last state
	for {
		last = r.refreshRoute(&l, &p, last, root)
		time.Sleep(3 * time.Second)
	}
}
func relay(port string) error {
	if port == "19581" {
		return errors.New("invalid port")
	}
	return relayIO(port, os.Stdin, os.Stdout)
}
func relayIO(port string, input io.Reader, output io.Writer) error {
	n, err := strconv.Atoi(port)
	if err != nil || !(n >= 20001 && n <= 23998 || port == "19581" || n == 19610 || n == 3100 || n == 9090) {
		return errors.New("invalid port")
	}
	c, err := net.DialTimeout("tcp", loop(n), 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(90 * time.Second))
	go func() { io.Copy(c, input); c.(*net.TCPConn).CloseWrite() }()
	_, err = io.Copy(output, c)
	return err
}

func (r route) refreshRoute(l *liveRoute, p *policy, last state, dir string) state {
	a, v := r.discover()
	s := state{Local: a}
	if (config{Health: "/.owndock-ready"}).healthy(loop(r.Peer)) {
		s.Peer = loop(r.Peer)
	}
	if r.AllowSpare && a != "" && len(v.Mounts) == 0 && len(v.Config.Volumes) == 0 && safeEnv(v.Config.Env) && len(v.NetworkSettings.Networks) == 1 && v.NetworkSettings.IPAddress != "" {
		c := r.config
		c.Image = v.Image
		var err error
		s.Spare, err = c.spareNamed(p.step(true, s.Peer != ""), fmt.Sprintf("od-route-%d-%s", r.Listen, r.Application))
		if err != nil {
			log.Print(err)
		}
	}
	if last.Local != s.Local || last.Peer != s.Peer || last.Spare != s.Spare {
		log.Printf("route %d primary=%t peer=%t spare=%t", r.Listen, a != "", s.Peer != "", s.Spare != "")
	}
	s.Updated = time.Now().Unix()
	l.snapshot.Store(&s)

	b, _ := json.Marshal(s)
	path := fmt.Sprintf("%sroute-%d.json", dir, r.Listen)
	if os.WriteFile(path+".new", b, 0600) == nil {
		_ = os.Rename(path+".new", path)
	}
	return s

}
