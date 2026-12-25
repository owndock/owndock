package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type identity struct {
	Project, Application, Environment, Target string
	Safe                                      bool
}
type rule struct {
	Key, Health           string
	Listen, Port, Version int
	Enabled, Spare        bool
}
type report struct {
	Key         string          `json:"key"`
	Project     string          `json:"project"`
	Application string          `json:"application"`
	Environment string          `json:"environment"`
	Safe        bool            `json:"safe"`
	Local       bool            `json:"local"`
	Peer        bool            `json:"peer"`
	Temporary   bool            `json:"temporary"`
	Applied     int             `json:"applied"`
	Rule        json.RawMessage `json:"rule,omitempty"`
}
type survey struct {
	Nodes  map[string]identity
	Health map[string]bool
	Spare  map[string]bool
}
type pool struct {
	org, dir  string
	lastPush  time.Time
	defaults  map[string]imageDefaults
	lock      sync.Mutex
	exports   sync.Map
	listeners map[int]net.Listener
	live      map[int]*liveRoute
	policies  map[string]*policy
	previous  map[string]identity
}

func keyFor(org string, x identity) string {
	h := sha256.Sum256([]byte(org + x.Project + x.Application + x.Environment))
	return fmt.Sprintf("%x", h[:16])
}

// Inspect bounded batches to avoid starting a Docker CLI per container.
// A disappearing container may yield partial output. Keep only requested IDs.
func inventoryBatch(ids []string) []info {
	if localEngine != nil {
		var result []info
		for _, cid := range ids {
			if v, err := inspect(cid); err == nil && v.State.Running {
				result = append(result, v)
			}
		}
		return result
	}
	args := []string{"inspect", "--type", "container", "--format", "{{json .}}"}
	raw, _ := docker(append(args, ids...)...)
	allowed := make(map[string]bool, len(ids))
	for _, id := range ids {
		allowed[id] = true
	}
	var result []info
	for _, line := range strings.Split(raw, "\n") {
		var v info
		if json.Unmarshal([]byte(line), &v) == nil && allowed[v.ID] {
			result = append(result, v)
			delete(allowed, v.ID)
		}
	}
	return result
}

func (p *pool) inventory() map[string]identity {
	nodes := map[string]identity{}
	// Keep only immutable image metadata seen in the previous successful pass.
	// inventory is serialized by pool.lock. Never retain container info or env.
	images := make(map[string]imageDefaults)
	raw, e := runningIDs([]string{"net.owndock.organization_id=" + p.org})
	if e != nil {
		return nodes
	}
	ids := strings.Fields(raw)
	for len(ids) > 0 {
		n := min(len(ids), 12)
		batch := inventoryBatch(ids[:n])
		ids = ids[n:]
		for _, v := range batch {
			if v.Config.Labels["net.owndock.organization_id"] != p.org {
				continue
			}
			get := func(k string) string { return v.Config.Labels["net.owndock."+k+"_id"] }
			if c, ok := p.defaults[v.Image]; ok && len(images) < 64 {
				images[v.Image] = c
			}
			x := identity{get("project"), get("application"), get("environment"), get("runtime_target"), eligibleWithDefaults(v, images)}
			if !id.MatchString(x.Project) || !id.MatchString(x.Application) || !id.MatchString(x.Environment) || !id.MatchString(x.Target) {
				continue
			}
			k := keyFor(p.org, x)
			if prev, ok := nodes[k]; ok {
				if prev.Target != x.Target {
					x.Target = ""
				}
				x.Safe = x.Safe && prev.Safe
			}
			nodes[k] = x
		}
	}
	p.defaults = images
	return nodes
}

type imageDefaults struct {
	Cmd, Entrypoint  []string
	User, WorkingDir string
}

func eligible(v info) bool { return eligibleWithDefaults(v, nil) }

// Image defaults are immutable for a digest. Always recheck mounts, privileges
// and runtime overrides per container, even on cache hits.
func eligibleWithDefaults(v info, images map[string]imageDefaults) bool {
	if len(v.Mounts) != 0 || len(v.Config.Volumes) != 0 || !safeEnv(v.Config.Env) || len(v.NetworkSettings.Networks) != 1 || v.NetworkSettings.IPAddress == "" || v.HostConfig.Privileged || v.HostConfig.NetworkMode != "bridge" {
		return false
	}
	c, ok := images[v.Image]
	if !ok {
		raw, e := imageConfig(v.Image)
		if e != nil || json.Unmarshal([]byte(raw), &c) != nil {
			return false
		}
		if images != nil && digest.MatchString(v.Image) && len(images) < 64 && len(raw) <= 8192 {
			images[v.Image] = c
		}
	}
	return strings.Join(c.Cmd, "\x00") == strings.Join(v.Config.Cmd, "\x00") && strings.Join(c.Entrypoint, "\x00") == strings.Join(v.Config.Entrypoint, "\x00") && c.User == v.Config.User && c.WorkingDir == v.Config.WorkingDir
}

var validHealthPath = regexp.MustCompile("^/[a-zA-Z0-9_/.-]{0,120}$")

func (p *pool) apply(rules map[string]rule, nodes map[string]identity) survey {
	result := survey{nodes, map[string]bool{}, map[string]bool{}}
	used := map[int]bool{}
	var workers sync.WaitGroup
	var results sync.Mutex
	slots := make(chan struct{}, 4)
	for k, r := range rules {
		x, ok := nodes[k]
		l := p.live[r.Listen]
		if !r.Enabled || !id.MatchString(k) || (ok && (!id.MatchString(x.Target) || keyFor(p.org, x) != k)) || r.Key != k || used[r.Listen] || r.Port < 1 || r.Port > 65535 || !validHealthPath.MatchString(r.Health) {
			continue
		}
		if l == nil {
			l = p.allocate(r.Listen)
		}
		if l == nil {
			continue
		}
		used[r.Listen] = true
		if p.policies[k] == nil {
			p.policies[k] = &policy{}
		}
		pol := p.policies[k]
		slots <- struct{}{}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			peer := r.Listen + 2
			if r.Listen >= 21000 {
				peer = 20993
			}
			c := route{config: config{Project: x.Project, Application: x.Application, Environment: x.Environment, Target: x.Target, Port: r.Port, Health: r.Health}, Organization: p.org}
			var a string
			var v info
			if ok {
				a, v = c.discover()
			}
			s := state{Local: a}
			if peerReady(loop(peer) + "/" + k) {
				s.Peer = loop(peer)
			}
			want := pol.step(a != "", s.Peer != "")
			if a != "" && (r.Spare || p.previous[k].Safe) {
				c.Image = v.Image
				s.Spare, _ = c.spareNamed(want && r.Spare && x.Safe && eligible(v), "od-web-"+k)
			}
			results.Lock()
			result.Health[k] = a != ""
			result.Spare[k] = s.Spare != ""
			results.Unlock()
			s.Updated = time.Now().Unix()
			s.RouteKey = k
			l.snapshot.Store(&s)
			if r.Listen >= 21000 {
				p.exports.Store(k, l)
			}
		}()
	}
	workers.Wait()
	for port, l := range p.live {
		if !used[port] {
			l.snapshot.Store(nil)
			p.release(port)
		}
	}
	p.exports.Range(func(key, value any) bool {
		r := rules[key.(string)]
		if !r.Enabled || p.live[r.Listen] != value {
			p.exports.Delete(key)
		}
		return true
	})
	for k := range p.policies {
		if !rules[k].Enabled {
			delete(p.policies, k)
		}
	}
	for k, prev := range p.previous {
		if !rules[k].Enabled || !rules[k].Spare || !nodes[k].Safe {
			cleanupSpare(k, prev.Application)
			delete(p.previous, k)
			delete(p.policies, k)
		}
	}
	for k, r := range rules {
		if r.Enabled && r.Spare && nodes[k].Safe {
			p.previous[k] = nodes[k]
		}
	}
	return result
}
func cleanupSpare(k, app string) {
	if !id.MatchString(k) || !id.MatchString(app) {
		return
	}
	v, e := inspect("od-web-" + k)
	if e == nil && v.Config.Labels["net.owndock.pair"] == app {
		_, _ = docker("rm", "-fv", v.ID)
	}
}
func readRules(path string) map[string]rule {
	r := map[string]rule{}
	b, e := os.ReadFile(path)
	if e == nil && json.Unmarshal(b, &r) == nil {
		return r
	}
	return map[string]rule{}
}
func writeFile(path string, v any) {
	b, e := json.Marshal(v)
	if e != nil {
		return
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".fleet-")
	if e != nil {
		return
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if f.Close() == nil && e == nil {
		if filepath.Base(path) == "pair-catalog.json" {
			if os.Chmod(f.Name(), 0644) != nil {
				return
			}
		}
		os.Rename(f.Name(), path)
	}
}
func syncKey() string {
	b, e := os.ReadFile("/etc/owndock-pair/fleet.key")
	if e != nil || len(b) != 64 {
		log.Fatal("invalid fleet key")
	}
	return string(b)
}
func (p *pool) tick() {
	p.syncRules(syncKey)
}

func (p *pool) syncRules(key func() string) {
	p.lock.Lock()
	defer p.lock.Unlock()
	// A successful push has already refreshed the peer. Keep the independent
	// fallback loop for lost connections and never suppress controller polls.
	if p.dir == root && time.Since(p.lastPush) < 4*time.Second {
		return
	}
	nodes := p.inventory()
	rules := readRules(p.dir + "/pair-rules.json")
	if p.dir == root {
		p.apply(rules, nodes)
		return
	}
	b, _ := json.Marshal(rules)
	var other survey
	req, _ := http.NewRequest("POST", "http://127.0.0.1:20991/sync", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+key())
	response, e := (&http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e == nil {
		defer response.Body.Close()
		if response.StatusCode == 200 {
			e = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&other)
		}
	}
	mine := p.apply(rules, nodes)
	items := []report{}
	var raw map[string]json.RawMessage
	data, _ := os.ReadFile(p.dir + "/pair-rules.json")
	json.Unmarshal(data, &raw)
	for k, x := range nodes {
		y, ok := other.Nodes[k]
		if !ok && !rules[k].Enabled {
			continue
		}
		if ok && (x.Target == "" || x.Target == y.Target || y.Target == "" || keyFor(p.org, y) != k) {
			continue
		}
		t := report{Key: k, Project: x.Project, Application: x.Application, Environment: x.Environment, Safe: ok && x.Safe && y.Safe, Local: mine.Health[k], Peer: other.Health[k], Temporary: mine.Spare[k] || other.Spare[k], Rule: raw[k]}
		if _, bound := mine.Health[k]; e == nil && other.Nodes != nil && (!rules[k].Enabled || bound && hasHealth(other, k)) {
			t.Applied = rules[k].Version
		}
		items = append(items, t)
	}
	for k, r := range rules {
		if _, ok := nodes[k]; !ok && r.Enabled {
			x := other.Nodes[k]
			t := report{Key: k, Rule: raw[k], Peer: other.Health[k], Temporary: other.Spare[k]}
			if keyFor(p.org, x) == k {
				t.Project, t.Application, t.Environment = x.Project, x.Application, x.Environment
			}
			if _, bound := mine.Health[k]; e == nil && other.Nodes != nil && (!rules[k].Enabled || bound && hasHealth(other, k)) {
				t.Applied = r.Version
			}
			items = append(items, t)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	p.publish(items, time.Now().Unix())
}

// A changed health report is published immediately. Refresh unchanged reports
// every 12 seconds, well inside the 45-second consumer freshness window.
func (p *pool) publish(items []report, now int64) {
	path := filepath.Join(p.dir, "pair-catalog.json")
	catalog := map[string]any{"organization": p.org, "items": items}
	var previous struct{ Updated int64 }
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &previous) == nil && previous.Updated > 0 && previous.Updated <= now && now-previous.Updated < 12 {
		catalog["updated"] = previous.Updated
		if raw, err := json.Marshal(catalog); err == nil && bytes.Equal(raw, data) {
			return
		}
	}
	catalog["updated"] = now
	writeFile(path, catalog)
}
func runFleet(org, dir string) {
	if !id.MatchString(org) {
		log.Fatal("invalid organization")
	}
	p := pool{org: org, dir: dir, listeners: map[int]net.Listener{}, live: map[int]*liveRoute{}, policies: map[string]*policy{}, previous: map[string]identity{}}
	go func() {
		srv := &http.Server{Addr: loop(20992), Handler: http.HandlerFunc(p.dispatch), IdleTimeout: 16 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 50 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}()
	for i := 20800; i <= 20809; i += 3 {
		l := &liveRoute{}
		p.live[i] = l
		for port, primary := range map[int]bool{i: false, i + 1: true} {
			s := &http.Server{Addr: loop(port), Handler: l.serve(primary), IdleTimeout: 16 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 50 * time.Second}
			go func() { log.Fatal(s.ListenAndServe()) }()
		}
	}
	if dir == root {
		s := &http.Server{Addr: loop(20990), IdleTimeout: 16 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, Handler: http.HandlerFunc(p.syncHandler(syncKey))}
		go func() { log.Fatal(s.ListenAndServe()) }()
	}
	for {
		p.tick()
		time.Sleep(4 * time.Second)
	}
}

func hasHealth(s survey, k string) bool { _, ok := s.Health[k]; return ok }

func (p *pool) syncHandler(key func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rules map[string]rule
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key())) != 1 || r.Method != "POST" || r.URL.Path != "/sync" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&rules) != nil {
			w.WriteHeader(400)
			return
		}
		p.lock.Lock()
		defer p.lock.Unlock()
		path := filepath.Join(p.dir, "pair-rules.json")
		data, _ := json.Marshal(rules)
		if old, err := os.ReadFile(path); err != nil || !bytes.Equal(old, data) {
			writeFile(path, rules)
		}
		result := p.apply(rules, p.inventory())
		p.lastPush = time.Now()
		json.NewEncoder(w).Encode(result)
	}
}
