package main

import (
	"context"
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

func TestTransportFailover(t *testing.T) {
	old := client
	defer func() { client = old }()
	for _, tc := range []struct {
		method, mode string
		want, calls  int
	}{
		{"GET", "reset", 200, 2}, {"HEAD", "reset", 200, 2}, {"POST", "reset", 502, 1},
		{"GET", "body", 502, 1}, {"GET", "upgrade", 502, 1}, {"GET", "app", 502, 1},
		{"GET", "both", 502, 2}, {"GET", "changed", 502, 1}, {"GET", "cancel", 200, 1},
	} {
		t.Run(tc.method+tc.mode, func(t *testing.T) {
			var l liveRoute
			s := state{Local: "local", Peer: "peer", RouteKey: "fixture", Updated: time.Now().Unix()}
			l.snapshot.Store(&s)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequest(tc.method, "/ok?x=1", nil).WithContext(ctx)
			req.Header.Set("X-OwnDock-Route", "spoof")
			if tc.mode == "body" {
				req.Body = io.NopCloser(strings.NewReader("body"))
				req.ContentLength = 4
			}
			if tc.mode == "upgrade" {
				req.Header.Set("Upgrade", "websocket")
			}
			calls := 0
			client = &http.Client{Transport: fleetTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host == "local" && r.Header.Get("X-OwnDock-Route") != "" {
					t.Fatal("leaked peer key")
				}
				if r.URL.Host == "peer" && r.Header.Get("X-OwnDock-Route") != "fixture" {
					t.Fatal("lost peer key")
				}
				code := 200
				if r.URL.Host == "local" || tc.mode == "both" {
					if tc.mode == "cancel" {
						cancel()
					}
					if tc.mode == "changed" {
						l.snapshot.Store(nil)
					}
					if tc.mode != "app" {
						return nil, errors.New("reset")
					}
					code = 502
				}
				return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("reply"))}, nil
			})}
			w := httptest.NewRecorder()
			l.serve(false)(w, req)
			if w.Code != tc.want || calls != tc.calls {
				t.Fatalf("%d after %d attempts", w.Code, calls)
			}
			if tc.mode == "reset" && tc.calls == 2 {
				if w.Header().Get("X-OwnDock-Slot") != "1" {
					t.Fatal("wrong fallback slot")
				}
				l.next.Store(0)
				l.serve(false)(httptest.NewRecorder(), req)
				if calls != 3 {
					t.Fatal("cooldown not respected")
				}
			}
		})
	}
}

// Use independent loopback listeners, never production ports or Docker services.
func TestResetOnWire(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		c.(*net.TCPConn).SetLinger(0)
		c.Close()
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer good.Close()
	for _, dynamic := range []bool{false, true} {
		l := &liveRoute{}
		l.snapshot.Store(&state{Local: bad.Listener.Addr().String(), Peer: good.Listener.Addr().String(), Updated: time.Now().Unix()})
		h := httptest.NewServer(l.proxyHandler(false, 20, dynamic))
		for i := 0; i < 12; i++ {
			resp, err := client.Get(h.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatal(resp.Status)
			}
		}
		h.Close()
	}
}

func TestBridgeSnapshot(t *testing.T) {
	original := legacy.snapshot.Load()
	defer legacy.snapshot.Store(original)
	legacy.snapshot.Store(nil)
	path := t.TempDir() + "/status"
	for _, data := range []string{"invalid", `{"Local":"bad","Updated":9999999999}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		updateBridge(path)
		if legacy.snapshot.Load() != nil {
			t.Fatal("accepted invalid state")
		}
	}
	if err := os.WriteFile(path, []byte(`{"Local":"local","Updated":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	updateBridge(path)
	if legacy.snapshot.Load().Local != "local" {
		t.Fatal("missing snapshot")
	}
	w := httptest.NewRecorder()
	handler(false)(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 503 {
		t.Fatal("used stale state")
	}
}
