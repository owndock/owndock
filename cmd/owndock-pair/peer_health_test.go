package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixedPeerHealth(t *testing.T) {
	var calls atomic.Int32
	peers := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peers <- r.RemoteAddr
		if r.URL.Path != "/health/app" {
			t.Error(r.URL.Path)
		}
		switch calls.Add(1) {
		case 2:
			http.Error(w, "unhealthy", 503)
		case 3:
			w.Header().Set("Connection", "close")
			http.Redirect(w, r, "/", 302)
		default:
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	c := config{Health: "/health/app"}
	addr := strings.TrimPrefix(srv.URL, "http://")
	for i, want := range []bool{true, false, false, true} {
		if c.peerHealthy(addr) != want {
			t.Fatalf("unexpected result at %d", i)
		}
	}
	if len(peers) != 4 {
		t.Fatal("missing checks")
	}
	first := <-peers
	if first != <-peers || first != <-peers || first == <-peers {
		t.Fatal("expected reuse then reconnect")
	}
}

func TestFixedEntryBoundaries(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	old := legacy.snapshot.Load()
	defer legacy.snapshot.Store(old)
	legacy.snapshot.Store(&state{Peer: strings.TrimPrefix(upstream.URL, "http://"), Updated: time.Now().Unix()})
	expected := map[string]int{"127.0.0.1:19580": 204, "127.0.0.1:19581": 503}
	for _, s := range fixedEntries() {
		if s.IdleTimeout != 16*time.Second || s.ReadHeaderTimeout != 4*time.Second || s.WriteTimeout != 55*time.Second {
			t.Fatal("unexpected listener settings", s.Addr)
		}
		rec := httptest.NewRecorder()
		s.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if rec.Code != expected[s.Addr] {
			t.Fatal(s.Addr, rec.Code)
		}
		delete(expected, s.Addr)
	}
	if len(expected) > 0 {
		t.Fatal("missing listener", expected)
	}
}

func TestFixedEntryBindFailures(t *testing.T) {
	entries := fixedEntries()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	entries[0].Addr = addr
	entries[1].Addr = "127.0.0.1:70000"
	if startFixed(entries) == nil {
		t.Fatal("missing listener error")
	}
	entries[1].Addr = "127.0.0.1:0"
	if err := startFixed(entries); err != nil {
		t.Fatal(err)
	}
	for _, s := range entries {
		defer s.Close()
	}
	r, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
}
