package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"

	"strings"
	"testing"
	"time"
)

type fleetTransport func(*http.Request) (*http.Response, error)

func (f fleetTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFleetLifecycle(t *testing.T) {
	d := t.TempDir()
	a := strings.Repeat("a", 32)
	x := identity{a, a, a, a, true}
	k := keyFor(a, x)
	c := config{a, a, a, a, "sha256:" + a + a, "/health", 8080}
	var v info
	v.ID = "main"
	v.Image = c.Image
	v.State.Running = true
	v.HostConfig.NetworkMode = "bridge"
	v.NetworkSettings.IPAddress = "10.0.0.1"
	v.NetworkSettings.Networks = map[string]json.RawMessage{"bridge": json.RawMessage(`{"IPAddress":"10.0.0.1"}`)}
	v.Config.Labels = map[string]string{"net.owndock.organization_id": a, "net.owndock.cutover_sequence": "1", "net.owndock.pair": a}
	for _, l := range c.labels() {
		name, val, _ := strings.Cut(l, "=")
		v.Config.Labels[name] = val
	}
	writeFile(d+"/info", v)
	if err := os.WriteFile(d+"/docker", []byte(`#!/bin/sh
if [ "$1" = "$FAIL_COMMAND" ]; then exit 1; fi
case "$1" in
ps) if [ "$2" = "-aq" ]; then echo "$SPARE"; else echo "$NODES"; fi;;
inspect) shift 5; status=0; for id in "$@"; do if [ "$id" = missing ]; then status=1; else cat "$FIX/info"; echo; fi; done; exit "$status";;
image) echo '{}';;
run) echo main;;
rm) echo "$@" >> "$FIX/removed";;
*) exit 1;;
esac`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	t.Setenv("FIX", d)
	t.Setenv("NODES", "missing main main")
	if got := inventoryBatch([]string{"missing", "main", "main"}); len(got) != 1 || got[0].ID != "main" {
		t.Fatal("partial batch")
	}
	if len(inventoryBatch([]string{"foreign"})) != 0 {
		t.Fatal("unexpected container")
	}
	t.Setenv("SPARE", "")
	cache := make(map[string]imageDefaults)
	if !eligibleWithDefaults(v, cache) || len(cache) != 1 {
		t.Fatal("missing image defaults")
	}
	t.Setenv("FAIL_COMMAND", "image")
	if !eligibleWithDefaults(v, cache) || eligible(v) {
		t.Fatal("unexpected cache scope")
	}
	override := v
	override.Config.User = "different"
	if eligibleWithDefaults(override, cache) {
		t.Fatal("runtime override accepted")
	}
	t.Setenv("FAIL_COMMAND", "")
	old, transport, probes := client, http.DefaultTransport, peerProbes
	defer func() { peerProbes = probes }()
	defer func() { client = old; http.DefaultTransport = transport }()
	peer := x
	peer.Target = strings.Repeat("b", 32)
	remote := survey{map[string]identity{k: peer}, map[string]bool{k: true}, nil}
	rt := fleetTransport(func(r *http.Request) (*http.Response, error) {
		body := "ok"
		if r.URL.Path == "/sync" {
			if r.Header.Get("Authorization") != "Bearer fixture" || r.Method != "POST" {
				t.Error("sync request")
			}
			b, _ := json.Marshal(remote)
			body = string(b)
		} else if r.URL.Host == "bad" {
			return nil, errors.New("down")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	client = &http.Client{Transport: rt}
	peerProbes = client
	http.DefaultTransport = rt
	p := pool{org: a, dir: d, live: map[int]*liveRoute{21001: {}}, policies: map[string]*policy{}, previous: map[string]identity{}}
	for _, auth := range []string{"wrong", "fixture"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/sync", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+auth)
		p.syncHandler(func() string { return "fixture" })(w, req)
		if auth == "wrong" && w.Code != 400 || auth == "fixture" && w.Code != 200 {
			t.Fatal("sync authorization", w.Code)
		}
	}
	p.inventory()
	t.Setenv("FAIL_COMMAND", "image")
	if !p.inventory()[k].Safe {
		t.Fatal("lost immutable defaults")
	}
	t.Setenv("NODES", "")
	p.inventory()
	if len(p.defaults) != 0 {
		t.Fatal("retained unused image")
	}
	t.Setenv("NODES", "missing main main")
	if p.inventory()[k].Safe {
		t.Fatal("missing defaults must fail closed")
	}
	t.Setenv("FAIL_COMMAND", "")
	if p.inventory()[k] != x || c.primary() != "10.0.0.1:8080" {
		t.Fatal("discovery")
	}
	r := route{config: c, Organization: a}
	r.Listen = 21002
	r.Peer = 21004
	r.AllowSpare = true
	c.refresh(&policy{}, d+"/")
	if legacy.snapshot.Load().Local == "" || legacy.snapshot.Load().Peer == "" {
		t.Fatal("static health")
	}
	if s := r.refreshRoute(&liveRoute{}, &policy{}, state{}, d+"/"); s.Local == "" || s.Peer == "" {
		t.Fatal("route health")
	}
	v.NetworkSettings.IPAddress = ""
	if r.dynamicAddress(v) != c.primary() || eligible(v) {
		t.Fatal("network endpoint")
	}
	rules := map[string]rule{k: {k, "/health", 21001, 8080, 7, true, true}}
	writeFile(d+"/pair-rules.json", rules)
	p.syncRules(func() string { return "fixture" })
	b, e := os.ReadFile(d + "/pair-catalog.json")
	var catalog struct{ Items []report }
	if e != nil || json.Unmarshal(b, &catalog) != nil || len(catalog.Items) != 1 {
		t.Fatal(string(b), e)
	}
	item := catalog.Items[0]
	if !item.Local || !item.Peer || !item.Safe || item.Applied != 7 {
		t.Fatal(item)
	}
	t.Setenv("NODES", "")
	p.syncRules(func() string { return "fixture" })
	b, e = os.ReadFile(d + "/pair-catalog.json")
	if e != nil || json.Unmarshal(b, &catalog) != nil || len(catalog.Items) != 1 || catalog.Items[0].Local || !catalog.Items[0].Peer || catalog.Items[0].Application != a {
		t.Fatal("peer-only catalog")
	}
	t.Setenv("NODES", "main")
	p.apply(rules, p.inventory())
	l := p.live[21001]
	for _, s := range []*state{nil, {Local: "bad"}, {Local: "bad", Peer: "peer", RouteKey: k, Updated: time.Now().Unix()}} {
		l.snapshot.Store(s)
		legacy.snapshot.Store(s)
		for _, h := range []http.HandlerFunc{handler(false), l.serve(false)} {
			w := httptest.NewRecorder()
			h(w, httptest.NewRequest("GET", "/", nil))
			if (s == nil || s.Updated == 0) && w.Code != 503 {
				t.Fatal(w.Code)
			}
			if s != nil && s.Updated != 0 && w.Code != 200 {
				t.Fatal(w.Code)
			}
		}
	}
	legacy.snapshot.Store(nil)
	for _, spare := range []string{"", "main", "foreign"} {
		t.Setenv("SPARE", spare)
		addr, err := c.spare(true)
		if spare == "foreign" {
			if err == nil {
				t.Error("foreign spare")
			}
			continue
		}
		if err != nil || addr == "" {
			t.Fatal(err)
		}
		if _, err = c.spare(false); err != nil {
			t.Fatal(err)
		}
	}
	p.apply(nil, nil)
	if _, ok := p.exports.Load(k); ok || len(p.previous) != 0 || l.snapshot.Load() != nil {
		t.Fatal("stale rule")
	}
	if b, _ := os.ReadFile(d + "/removed"); !strings.Contains(string(b), "rm -fv main") {
		t.Fatal("cleanup")
	}
	t.Setenv("SPARE", "")
	for _, cmd := range []string{"ps", "inspect", "run", "rm"} {
		t.Setenv("FAIL_COMMAND", cmd)
		if cmd == "ps" {
			if len(p.inventory()) != 0 || c.primary() != "" {
				t.Fatal("Docker unavailable")
			}
			if a, _ := r.discover(); a != "" {
				t.Fatal(a)
			}
		}
		if cmd == "rm" {
			t.Setenv("SPARE", "main")
		}
		if _, err := c.spare(cmd != "rm"); err == nil {
			t.Fatal(cmd)
		}
	}
	t.Setenv("FAIL_COMMAND", "")
	v.NetworkSettings.Networks = map[string]json.RawMessage{"a": json.RawMessage("false"), "b": json.RawMessage("{}")}
	if r.dynamicAddress(v) != "" {
		t.Fatal("missing endpoint")
	}
	v.HostConfig.NetworkMode = "host"
	if r.dynamicAddress(v) != "" {
		t.Fatal("host mode")
	}
	v.State.Running = false
	if r.matches(v) {
		t.Fatal("stopped")
	}
	v.Config.Labels = nil
	writeFile(d+"/info", v)
	if len(p.inventory()) != 0 {
		t.Fatal("missing labels")
	}
	p.apply(map[string]rule{k: {Key: k, Enabled: true, Health: "/", Port: 80, Listen: 100}}, nil)
	p.apply(map[string]rule{k: {}}, nil)
	if e := relayIO("1", nil, nil); e == nil {
		t.Fatal("invalid relay")
	}
	if c.healthy("") || c.healthy("bad") {
		t.Fatal("missing host")
	}
	v.NetworkSettings.IPAddress = "8.8.8.8"
	if c.address(v) != "" {
		t.Error("public address")
	}
	writeFile(d+"/missing/catalog", v)
	writeFile(d+"/invalid", make(chan int))
	if len(readRules(d+"/invalid")) != 0 {
		t.Fatal("invalid rules")
	}
	cleanupSpare("bad", "bad")
	if runRoute(d+"/missing") == nil || relay("0") == nil {
		t.Fatal("bad config")
	}
}

func TestRelayDuplex(t *testing.T) {
	ln, e := net.Listen("tcp4", loop(23742))
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	input, e := os.CreateTemp(t.TempDir(), "input")
	if e != nil {
		t.Fatal(e)
	}
	defer input.Close()
	output, e := os.CreateTemp(t.TempDir(), "output")
	if e != nil {
		t.Fatal(e)
	}
	defer output.Close()
	input.WriteString("request")
	input.Seek(0, 0)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second * 3))
		if b, _ := io.ReadAll(conn); string(b) == "request" {
			io.WriteString(conn, "reply")
		}
	}()
	if e := relayIO("23742", input, output); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(output.Name())
	if !strings.HasPrefix(string(b), "reply") {
		t.Fatal(string(b))
	}
}

func TestPeerProbeReuse(t *testing.T) {
	requests := make(chan string, 3)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.RemoteAddr
		if r.URL.Path != "/route/.owndock-ready" {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer s.Close()
	host := s.Listener.Addr().String()
	if !peerReady(host+"/route") || !peerReady(host+"/route") || peerReady(host+"/other") {
		t.Fatal("probe result")
	}
	if <-requests != <-requests {
		t.Fatal("peer probe connection not reused")
	}
	if peerProbes.Transport == client.Transport {
		t.Fatal("shared application transport")
	}
}

func TestPeerSkipsOnlyRecentPush(t *testing.T) {
	p := pool{dir: root, lastPush: time.Now()}
	// A skipped refresh must leave the existing listener snapshot alone.
	p.policies = map[string]*policy{"marker": {}}
	p.syncRules(nil)
	if len(p.policies) != 1 {
		t.Fatal("duplicate refresh")
	}
	p.lastPush = time.Now().Add(-5 * time.Second)
	t.Setenv("PATH", t.TempDir())
	p.syncRules(nil)
	if len(p.policies) != 0 {
		t.Fatal("lost peer fallback")
	}
}

func TestDynamicIdleDrain(t *testing.T) {
	s := dynamicServer(&liveRoute{})
	if s.IdleTimeout != 16*time.Second || s.WriteTimeout != 50*time.Second {
		t.Fatal("dynamic handoff limits")
	}
	s.IdleTimeout = 100 * time.Millisecond
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(l)
	defer s.Close()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(c)
	if err != nil || !strings.HasPrefix(string(raw), "HTTP/1.1 503") {
		t.Fatal("idle connection was not drained", err)
	}
}
