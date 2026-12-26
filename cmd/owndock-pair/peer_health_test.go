package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
