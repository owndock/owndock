// owndock-pair maintains a preapproved stateless service on two Docker hosts.
// Each host exports only its primary replica to avoid recursive failover.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const root = "/var/lib/owndock-pair/"

type config struct {
	Project, Application, Environment, Target, Image, Health string
	Port                                                     int
}

var id = regexp.MustCompile("^[a-f0-9]{32}$")
var digest = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

func (c config) valid() bool {
	return id.MatchString(c.Project) && id.MatchString(c.Application) && id.MatchString(c.Environment) && id.MatchString(c.Target) && digest.MatchString(c.Image) && c.Port > 0 && c.Port < 65536 && regexp.MustCompile("^/[a-zA-Z0-9_/.-]*$").MatchString(c.Health)
}

type state struct {
	Local, Peer, Spare string
	RouteKey           string `json:",omitempty"`
	Updated            int64
}
type policy struct {
	misses, good int
	want         bool
}

func (p *policy) step(local, peer bool) bool {
	if !local {
		p.good = 0
		p.misses = 0
		p.want = false
	} else if !peer {
		p.good = 0
		p.misses++
		if p.misses >= 3 {
			p.want = true
		}
	} else {
		p.misses = 0
		p.good++
		if p.good >= 3 {
			p.want = false
		}
	}
	return p.want
}

// Bound transient Docker CLI memory independently of concurrent network probes.
var dockerSlots = make(chan struct{}, 2)

func docker(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	select {
	case dockerSlots <- struct{}{}:
		defer func() { <-dockerSlots }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "GOMEMLIMIT=24MiB")
	b, e := cmd.Output()
	return strings.TrimSpace(string(b)), e
}

type info struct {
	ID, Image string
	Config    struct {
		Labels           map[string]string
		Volumes          map[string]any
		Env              []string
		Cmd, Entrypoint  []string
		User, WorkingDir string
	}
	HostConfig struct {
		Privileged  bool
		NetworkMode string
	}
	Mounts []json.RawMessage
	State  struct {
		Running bool
		Health  *struct{ Status string }
	}
	NetworkSettings struct {
		IPAddress string
		Networks  map[string]json.RawMessage
	}
}

func inspect(cid string) (info, error) {
	var v info
	if localEngine != nil {
		if !containerID.MatchString(cid) && !(strings.HasPrefix(cid, "od-web-") && id.MatchString(strings.TrimPrefix(cid, "od-web-"))) {
			return v, errors.New("invalid container reference")
		}
		if err := localEngine.get("containers/"+cid+"/json", &v); err != nil {
			return info{}, err
		}
		if !containerID.MatchString(v.ID) || (containerID.MatchString(cid) && cid != v.ID) {
			return info{}, errors.New("unexpected container ID")
		}
		return v, nil
	}
	raw, e := docker("inspect", "--type", "container", "--format", "{{json .}}", cid)
	if e != nil {
		return v, e
	}
	e = json.Unmarshal([]byte(raw), &v)
	return v, e
}
func (c config) labels() []string {
	return []string{"net.owndock.project_id=" + c.Project, "net.owndock.application_id=" + c.Application, "net.owndock.environment_id=" + c.Environment, "net.owndock.runtime_target_id=" + c.Target}
}
func (c config) primary() string {
	raw, e := runningIDs(c.labels())
	if e != nil {
		return ""
	}
	for _, cid := range strings.Fields(raw) {
		v, e := inspect(cid)
		if e == nil && v.Image == c.Image && len(v.Config.Volumes) == 0 && v.State.Running {
			if a := c.address(v); a != "" {
				return a
			}
		}
	}
	return ""
}

var client = &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Pool only synthetic peer probes. Application requests and container
// health checks must never inherit an idle socket after a target changes.
var peerProbes = &http.Client{
	Timeout: client.Timeout, CheckRedirect: client.CheckRedirect,
	Transport: &http.Transport{MaxIdleConns: 8, MaxIdleConnsPerHost: 4, IdleConnTimeout: 14 * time.Second, DisableCompression: true},
}

func peerReady(address string) bool {
	return healthCheck(peerProbes, "http://"+address+"/.owndock-ready")
}

// Reuse only the restricted hop. The peer still checks its current primary
// on a fresh connection for every request, including after a deployment.
func (c config) peerHealthy(address string) bool {
	return healthCheck(peerProbes, "http://"+address+c.Health)
}

func (c config) healthy(a string) bool {
	if a == "" {
		return false
	}
	return healthCheck(client, "http://"+a+c.Health)
}

func healthCheck(probe *http.Client, url string) bool {
	r, e := probe.Get(url)
	if e != nil {
		return false
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	return r.StatusCode >= 200 && r.StatusCode < 300
}
func (c config) address(v info) string {
	ip := net.ParseIP(v.NetworkSettings.IPAddress)
	if ip == nil || !ip.IsPrivate() {
		return ""
	}
	a := fmt.Sprintf("%s:%d", ip, c.Port)
	if c.healthy(a) {
		return a
	}
	return ""
}
func (c config) spare(want bool) (string, error) {
	return c.spareNamed(want, "owndock-pair-"+c.Application)
}
func (c config) spareNamed(want bool, name string) (string, error) {
	const label = "net.owndock.pair"
	cid, e := spareID(name)
	if e != nil {
		return "", e
	}
	if cid != "" {
		v, e := inspect(cid)
		if e != nil || v.Config.Labels[label] != c.Application || v.Image != c.Image || v.ID != cid {
			return "", errors.New("unowned spare")
		}
		if want && v.State.Running {
			return c.address(v), nil
		}
		if _, e = docker("rm", "-f", "-v", cid); e != nil {
			return "", e
		}
	}
	if !want {
		return "", nil
	}
	cid, e = docker("run", "--pull=never", "--name", name, "--label", label+"="+c.Application, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=32m", "--cpus=0.1", "--log-opt=max-size=1m", "--log-opt=max-file=2", "-d", c.Image)
	if e != nil {
		return "", e
	}
	v, e := inspect(cid)
	if e != nil {
		return "", e
	}
	return c.address(v), nil
}

var legacy liveRoute

func (s state) destinations(primary bool) []string {
	if primary {
		if s.Local != "" {
			return []string{s.Local}
		}
		return nil
	}
	out := make([]string, 0, 3)
	for _, a := range []string{s.Local, s.Peer, s.Spare} {
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}
func handler(primary bool) http.HandlerFunc {
	return legacy.proxyHandler(primary, 25, false)
}

func fixedEntries() []*http.Server {
	var entries []*http.Server
	for port, primary := range map[int]bool{19580: false, 19581: true} {
		entries = append(entries, &http.Server{
			Addr: loop(port), Handler: handler(primary), IdleTimeout: 16 * time.Second,
			ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 55 * time.Second,
		})
	}
	return entries
}

// Bind both sockets before exposing either route.
func startFixed(entries []*http.Server) error {
	listeners := make([]net.Listener, 0, len(entries))
	for _, server := range entries {
		ln, err := net.Listen("tcp", server.Addr)
		if err != nil {
			for _, prev := range listeners {
				prev.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	for i, server := range entries {
		go func() {
			if err := server.Serve(listeners[i]); err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "bridge" {
		runBridge()
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "fleet" {
		initEngine()
		runFleet(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "route" {
		initEngine()
		log.Fatal(runRoute(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == "relay" {
		if err := relay(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "stream" {
		if err := relayIO("19581", os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	b, e := os.ReadFile("/etc/owndock-pair/service.json")
	var c config
	if e != nil || json.Unmarshal(b, &c) != nil || !c.valid() {
		log.Fatal("invalid pair config")
	}
	initEngine()
	if err := startFixed(fixedEntries()); err != nil {
		log.Fatal(err)
	}
	var p policy
	for {
		c.refresh(&p, root)
		time.Sleep(3 * time.Second)
	}
}

func (c config) refresh(p *policy, dir string) {
	s := state{Local: c.primary()}
	if c.peerHealthy("127.0.0.1:19582") {
		s.Peer = "127.0.0.1:19582"
	}
	var e error
	s.Spare, e = c.spare(p.step(s.Local != "", s.Peer != ""))
	if e != nil {
		log.Print(e)
	}
	s.Updated = time.Now().Unix()
	legacy.snapshot.Store(&s)
	b, _ := json.Marshal(s)
	if e = os.WriteFile(dir+"status.tmp", b, 0600); e == nil {
		e = os.Rename(dir+"status.tmp", dir+"status.json")
	}
	if e != nil {
		log.Print(e)
	}

}
