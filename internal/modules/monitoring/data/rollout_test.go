package data

import (
	"errors"
	"fmt"
	"github.com/owndock/owndock/internal/shared/rollout"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRolloutPrometheus(t *testing.T) {
	for _, tc := range []struct {
		name, requests, age, bps, latency string
		want                              error
	}{
		{"healthy", "40", "8", "100", "200", nil},
		{"5xx", "40", "8", "101", "200", rollout.ErrRolloutErrors},
		{"slow", "40", "8", "10", "201", rollout.ErrRolloutLatency},
		{"missing", "0", "8", "0", "0", rollout.ErrRolloutSamples},
		{"sparse", "4", "8", "0", "0", rollout.ErrRolloutSamples},
		{"stale", "40", "35", "0", "0", rollout.ErrRolloutSamples},
		{"unknown", "40", "3", "0", "NaN", rollout.ErrRolloutSamples},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				q := req.FormValue("query")
				if !strings.Contains(q, `server="deployment-dda18a0e21ae47c53b430943"`) || !strings.Contains(q, `owndock_organization_id="org"`) || !strings.Contains(q, "host-1") || !strings.Contains(q, "shop") {
					t.Error("scope missing")
				}
				v := tc.requests
				switch {
				case strings.HasPrefix(q, "time()"):
					v = tc.age
				case strings.HasPrefix(q, "10000"):
					v = tc.bps
				case strings.HasPrefix(q, "histogram"):
					v = tc.latency
				}
				fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"host":"shop"},"values":[[300,"%s"]]}]}}`, v)
			}))
			defer api.Close()
			r, _ := NewPrometheusReader(api.URL, time.Second)
			got := r.CheckRollout(t.Context(), "org", "host-1", "candidate", []string{"shop"}, time.Unix(300, 0), rollout.Policy{Seconds: 60, ErrorBPS: 100, P95MS: 200, Minimum: 5})
			if !errors.Is(got, tc.want) {
				t.Fatalf("%v want %v", got, tc.want)
			}
		})
	}
}
