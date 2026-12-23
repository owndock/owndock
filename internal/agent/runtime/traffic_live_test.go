package agentruntime

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Run only inside the isolated Linux gateway fixture, with no public listeners.
func TestIsolatedCaddyRollout(t *testing.T) {
	if os.Getenv("OWNDOCK_ROLLOUT_FIXTURE") != "1" {
		t.Skip("requires isolated gateway fixture")
	}
	g, err := NewCaddyGateway(CaddyGatewayConfig{AdminSocket: "/tmp/admin.sock", RequestTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	g.probeClient = ingressIntegrationHTTPClient("127.0.0.1:8080")
	store, err := NewFileIngressFenceStore(restrictedTempDirectory(t), 8)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewIngressExecutor(store, g)
	old := rolloutCommand(t, 1, "stable", "")
	next := rolloutCommand(t, 2, "candidate", "canary")
	if _, err = e.Prepare(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Commit(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		count := 0
		for i := range 100 {
			if want%10 == 0 && i%10 == 0 && count != want*i/100 {
				t.Fatalf("burst at %d: %d", i, count)
			}
			req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://127.0.0.1:8080/", nil)
			req.Host = "shop.example.com"
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			switch string(b) {
			case "stable":
			case "candidate":
				count++
			default:
				t.Fatal(res.Status, string(b))
			}
		}
		t.Logf("candidate %d/100, expected %d", count, want)
		if count != want {
			t.Fatal("traffic mismatch")
		}
	}
	for _, w := range []int{0, 10, 50} {
		data, id, err := buildTrafficConfig(g.adminSocket, next, &trafficStage{old, w})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = g.loadConfig(t.Context(), next, data, id); err != nil {
			t.Fatal(err)
		}
		if err = g.Probe(t.Context(), next); err != nil {
			t.Fatal(err)
		}
		check(w)
		if w == 50 {
			res, err := http.Get("http://127.0.0.1:2019/metrics")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(res.Body)
			res.Body.Close()
			for _, a := range []string{old.Routes[0].BackendAlias, next.Routes[0].BackendAlias} {
				found := false
				for _, line := range strings.Split(string(raw), "\n") {
					if strings.HasPrefix(line, "caddy_http_request_duration_seconds_count{") && strings.Contains(line, `server="`+a+`"`) && strings.Contains(line, `handler="reverse_proxy"`) && strings.Contains(line, `host="shop.example.com"`) {
						if !strings.HasSuffix(line, " 50") {
							t.Fatal("unexpected public request count", line)
						}
						found = true
						t.Log(line)
					}
				}
				if !found {
					t.Fatal("missing version metrics", a)
				}
			}
		}
	}
	if _, err = g.Apply(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	bad := rolloutCommand(t, 2, "broken", "canary")
	if _, err = e.Prepare(t.Context(), bad); !errors.Is(err, ErrIngressBackendUnhealthy) {
		t.Fatal("failed candidate", err)
	}
	check(0)
	late := rolloutCommand(t, 3, "late-failure", "canary")
	if _, err = e.Prepare(t.Context(), late); !errors.Is(err, ErrIngressBackendUnhealthy) {
		t.Fatal("expected failure at 10%", err)
	}
	check(0)
	custom := rolloutCommand(t, 4, "candidate", "canary")
	custom.Rollout.Steps = "7,33"
	custom.Rollout.Seconds = 5
	custom.ConfigDigest, _ = custom.DesiredDigest()
	for _, weight := range []int{7, 33} {
		custom.Stage = weight
		start := time.Now()
		if _, err = e.Prepare(t.Context(), custom); err != nil || time.Since(start) < 5*time.Second {
			t.Fatal("custom window", err)
		}
		check(weight)
	}
	custom.Stage = 0
	if _, err = e.Abort(t.Context(), custom); err != nil {
		t.Fatal(err)
	}
	check(0)
	for i, strategy := range []string{"canary", "blue_green"} {
		cmd := rolloutCommand(t, uint64(i+5), []string{"candidate", "stable"}[i], strategy)
		if _, err = e.Prepare(t.Context(), cmd); err != nil {
			t.Fatal(fmt.Sprint(strategy, err))
		}
		if _, err = e.Commit(t.Context(), cmd); err != nil {
			t.Fatal(err)
		}
		check([]int{100, 0}[i])
	}
}

// The first three private probes pass. The first probe after moving 10%
// of traffic to the candidate returns a real HTTP 503.
func TestIsolatedFailingBackend(t *testing.T) {
	if os.Getenv("OWNDOCK_FAILING_FIXTURE") != "1" {
		t.Skip("fixture only")
	}
	var probes atomic.Int32
	server := http.Server{Addr: ":8080", ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(caddyProbeHeader) != "" && probes.Add(1) > 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = io.WriteString(w, "candidate")
	})}
	t.Fatal(server.ListenAndServe())
}
