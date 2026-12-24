package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSwitch(t *testing.T) {
	key := strings.Repeat("a", 32)
	var online atomic.Bool
	var hits atomic.Int32
	backend := func(local bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if local && !online.Load() {
				w.WriteHeader(503)
				return
			}
			if r.URL.Path == "/"+key+"/.owndock-ready" {
				w.WriteHeader(204)
				return
			}
			if r.Header.Get("X-OwnDock-Route") != key {
				t.Error("route mismatch")
			}
			hits.Add(1)
			if r.Method == "POST" {
				c, _, _ := w.(http.Hijacker).Hijack()
				c.Close()
				return
			}
			w.WriteHeader(200)
		}))
	}
	a, b := backend(true), backend(false)
	defer a.Close()
	defer b.Close()
	for _, which := range []string{"local", "peer", "local", "write"} {
		online.Store(which != "peer")
		method := "GET"
		if which == "write" {
			method = "POST"
		}
		req := httptest.NewRequest(method, "/ok", nil)
		req.Header.Set("X-OwnDock-Route", "wrong")
		w := httptest.NewRecorder()
		forward(w, req, key, [2]string{a.Listener.Addr().String(), b.Listener.Addr().String()})
		if method == "GET" && (w.Code != 200 || w.Header().Get("X-OwnDock-Ingress") != which) {
			t.Fatal(which, w.Code)
		}
		if method == "POST" && w.Code != 503 {
			t.Fatal(w.Code)
		}
	}
	if hits.Load() != 4 {
		t.Fatal("write replayed")
	}
}
func TestRules(t *testing.T) {
	file := t.TempDir() + "/rules"
	for _, in := range []string{"{}", `{"bad":{"enabled":true,"listen":21000}}`, `{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","listen":5173,"enabled":true}}`} {
		os.WriteFile(file, []byte(in), 0600)
		if len(rules(file)) != 0 {
			t.Fatal(in)
		}
	}
}

// Run only on a configured host. The fault affects this test client, never the fleet.
func TestPrivatePeer(t *testing.T) {
	path := os.Getenv("OWNDOCK_DR_RULES")
	if path == "" {
		t.Skip("live host only")
	}
	entries := rules(path)
	if len(entries) == 0 {
		t.Fatal("no active rules")
	}
	for p, v := range entries {
		if p != 21000 && p != 20803 && p != 21063 {
			continue
		}
		ports := v.ports()
		for _, want := range []string{"local", "peer", "local"} {
			current := ports
			if want == "peer" {
				current[0] = "127.0.0.1:0"
			}
			w := httptest.NewRecorder()
			forward(w, httptest.NewRequest("GET", "/ok", nil), v.Key, current)
			if w.Code != 200 || w.Header().Get("X-OwnDock-Ingress") != want {
				t.Fatal(p, w.Code, want)
			}
			t.Log(p, want, w.Code)
		}
	}
}
