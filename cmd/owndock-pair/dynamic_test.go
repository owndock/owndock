package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDynamicScope(t *testing.T) {
	k := strings.Repeat("a", 32)
	r := route{config: config{Project: k, Application: k, Environment: k, Target: k, Port: 8080, Health: "/"}, Organization: k, Listen: 20700, Export: 20701, Peer: 20702}
	if !r.validate() {
		t.Fatal("valid route")
	}
	var v info
	v.Image = "sha256:" + k + k
	v.State.Running = true
	v.Config.Labels = map[string]string{"net.owndock.organization_id": k}
	for _, p := range r.labels() {
		key, val, _ := strings.Cut(p, "=")
		v.Config.Labels[key] = val
	}
	if !r.matches(v) {
		t.Fatal("primary rejected")
	}
	for key := range v.Config.Labels {
		v.Config.Labels[key] = "wrong"
		if r.matches(v) {
			t.Fatal(key)
		}
		v.Config.Labels[key] = k
	}
	if safeEnv([]string{"PASSWORD=example"}) {
		t.Fatal("unsafe spare")
	}
}
func TestDynamicHealthCannotRecurse(t *testing.T) {
	var l liveRoute
	for _, s := range []state{{Peer: "127.0.0.1:1", Updated: time.Now().Unix()}, {Local: "127.0.0.1:2", Updated: 1}} {
		l.snapshot.Store(&s)
		w := httptest.NewRecorder()
		l.serve(true)(w, httptest.NewRequest("GET", "/.owndock-ready", nil))
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
	}
}

func TestRouteIsolation(t *testing.T) {
	var l liveRoute
	l.snapshot.Store(&state{RouteKey: "app1", Local: "127.0.0.1:2", Updated: time.Now().Unix()})
	for path, want := range map[string]int{"/app1/.owndock-ready": 204, "/app2/.owndock-ready": 503, "/": 503} {
		w := httptest.NewRecorder()
		l.serve(true)(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: got %d", path, w.Code)
		}
	}
	a := identity{Project: "p", Application: "a", Environment: "dev"}
	b := a
	b.Environment = "prod"
	if keyFor("org", a) == keyFor("org", b) || keyFor("org", a) == keyFor("other", a) {
		t.Fatal("route scope")
	}
}
