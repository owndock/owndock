package data

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
)

type routeResolverStub struct {
	routes    []RouteMetricIdentity
	truncated bool
	err       error
}

type applicationResolverStub struct {
	applications []ApplicationMetricIdentity
	truncated    bool
	err          error
}

func (s applicationResolverStub) ResolveMonitoringApplications(context.Context, string, []string) ([]ApplicationMetricIdentity, bool, error) {
	return s.applications, s.truncated, s.err
}

func (s routeResolverStub) ResolveMonitoringRoutes(context.Context, string, []string) ([]RouteMetricIdentity, bool, error) {
	return s.routes, s.truncated, s.err
}

func TestPrometheusReaderBuildsTenantScopedQueriesAndMapsResourceSeries(t *testing.T) {
	var mutex sync.Mutex
	expressions := make([]string, 0, len(resourceMetricQueries))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/query_range" {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		mutex.Lock()
		expressions = append(expressions, r.Form.Get("query"))
		mutex.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{"resultType": "matrix", "result": []any{map[string]any{
				"metric": map[string]string{
					"owndock_organization_id": "org-1", "owndock_project_id": "project.+",
					"service_name": "app-1", "deployment_environment_name": "env-1",
					"owndock_release_id": "release-1", "owndock_runtime_target_id": "target-1",
					"owndock_managed_host_id": "host-1",
					"service_instance_id":     "instance-1",
				},
				"values": []any{[]any{float64(1790942400), "0.5"}},
			}}},
		})
	}))
	defer server.Close()

	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Unix(1790942400, 0).UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project.+"}, biz.Query{
		From: from, To: from.Add(time.Minute), Step: time.Minute,
		ProjectID: "project.+", ApplicationID: "app-1", EnvironmentID: "env-1", ManagedHostID: "host-1",
	})
	if err != nil || result.Status != biz.StatusAvailable || len(result.Series) != len(resourceMetricQueries)+len(applicationMetricQueries) {
		t.Fatalf("result = %#v, error = %v", result, err)
	}
	if result.Series[0].ProjectID != "project.+" || result.Series[0].ApplicationID != "app-1" ||
		result.Series[0].ManagedHostID != "host-1" || result.Series[0].InstanceID != "instance-1" {
		t.Fatalf("series = %#v", result.Series[0])
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(expressions) != len(resourceMetricQueries)+len(applicationMetricQueries) {
		t.Fatalf("expressions = %#v", expressions)
	}
	for _, expression := range expressions {
		if !strings.Contains(expression, `owndock_organization_id="org-1"`) ||
			!strings.Contains(expression, `owndock_project_id=~"^(?:project\\.\\+)$"`) ||
			!strings.Contains(expression, `service_name="app-1"`) ||
			!strings.Contains(expression, `owndock_managed_host_id="host-1"`) {
			t.Fatalf("unscoped expression = %s", expression)
		}
	}
	joined := strings.Join(expressions, "\n")
	for _, required := range []string{"http_server_request_duration_count", "http_server_request_duration_bucket", `http_response_status_code=~"5.."`} {
		if !strings.Contains(joined, required) {
			t.Fatalf("application metric query is missing %q: %s", required, joined)
		}
	}
}

func TestPrometheusReaderReportsUnavailableWithoutLeakingProviderErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal provider detail", http.StatusInternalServerError)
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: time.Now().Add(-time.Hour), To: time.Now(), Step: time.Minute,
	})
	if err != nil || result.Status != biz.StatusUnavailable || result.AvailabilityReason != "telemetry_provider_unavailable" {
		t.Fatalf("result = %#v, error = %v", result, err)
	}
}

func TestPrometheusReaderMapsTrustedIngressMetricsThroughRegisteredRoutes(t *testing.T) {
	var mutex sync.Mutex
	ingressExpressions := make([]string, 0, len(ingressMetricQueries))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		result := []any{}
		if strings.Contains(expression, "increase(caddy_http_") {
			metric := map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1"}
			value := "2.5"
			switch {
			case strings.Contains(expression, "_bucket"):
				result = []any{
					map[string]any{"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1", "le": "0.1"}, "values": []any{[]any{float64(1790942400), "2"}}},
					map[string]any{"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1", "le": "+Inf"}, "values": []any{[]any{float64(1790942400), "2.5"}}},
				}
			case strings.Contains(expression, `code=~"5.."`):
				value = "0"
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), value}}}}
			default:
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), value}}}}
			}
		} else if strings.Contains(expression, "caddy_http_") {
			mutex.Lock()
			ingressExpressions = append(ingressExpressions, expression)
			mutex.Unlock()
			result = []any{map[string]any{
				"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1"},
				"values": []any{[]any{float64(1790942400), "2.5"}},
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": result}})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{routes: []RouteMetricIdentity{{
		Hostname: "api.example.com", ProjectID: "project-1", ApplicationID: "app-1",
		EnvironmentID: "env-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1",
	}}})
	from := time.Unix(1790942400, 0).UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: from, To: from.Add(time.Minute), Step: time.Minute, ProjectID: "project-1", ApplicationID: "app-1",
	})
	if err != nil || result.Status != biz.StatusAvailable || len(result.Series) != len(ingressMetricQueries) ||
		result.Summary == nil || result.Summary.RequestCount != 3 || len(result.Services) != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	for _, series := range result.Series {
		if series.ProjectID != "project-1" || series.ApplicationID != "app-1" || series.RuntimeTargetID != "target-1" || series.ManagedHostID != "host-1" || series.InstanceID != "" {
			t.Fatalf("series=%+v", series)
		}
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(ingressExpressions) != len(ingressMetricQueries) {
		t.Fatalf("ingress expressions=%v", ingressExpressions)
	}
	for _, expression := range ingressExpressions {
		if !strings.Contains(expression, `owndock_organization_id="org-1"`) ||
			!strings.Contains(expression, `host=~"^(?:api\\.example\\.com)$"`) ||
			!strings.Contains(expression, `handler="reverse_proxy"`) {
			t.Fatalf("unscoped ingress expression=%s", expression)
		}
	}
}

func TestPrometheusReaderBuildsServiceSummaryFromAuthorizedApplicationMetricsWithoutRoutes(t *testing.T) {
	var mutex sync.Mutex
	expressions := make([]string, 0, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		result := []any{}
		if strings.Contains(expression, "increase(http_server_request_duration_") {
			mutex.Lock()
			expressions = append(expressions, expression)
			mutex.Unlock()
			metric := map[string]string{"owndock_project_id": "project-1", "service_name": "app-1"}
			foreign := map[string]string{"owndock_project_id": "project-1", "service_name": "unregistered-app"}
			switch {
			case strings.Contains(expression, "_bucket"):
				result = []any{
					map[string]any{"metric": mergeMetricLabels(metric, "le", "0.1"), "values": []any{[]any{float64(1790942400), "80"}}},
					map[string]any{"metric": mergeMetricLabels(metric, "le", "+Inf"), "values": []any{[]any{float64(1790942400), "100"}}},
					map[string]any{"metric": mergeMetricLabels(foreign, "le", "+Inf"), "values": []any{[]any{float64(1790942400), "999"}}},
				}
			case strings.Contains(expression, "http_response_status_code"):
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), "5"}}}}
			default:
				result = []any{
					map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), "100"}}},
					map[string]any{"metric": foreign, "values": []any{[]any{float64(1790942400), "999"}}},
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success", "data": map[string]any{"resultType": "matrix", "result": result},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{}).WithApplicationResolver(applicationResolverStub{applications: []ApplicationMetricIdentity{{
		ProjectID: "project-1", ApplicationID: "app-1", ApplicationName: "Checkout API",
	}}})
	to := time.Unix(1790942400, 0).UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: to.Add(-time.Hour), To: to, Step: 5 * time.Minute, ProjectID: "project-1",
	})
	if err != nil || result.Status != biz.StatusAvailable || result.Summary == nil ||
		result.Summary.RequestCount != 100 || result.Summary.ErrorCount != 5 || len(result.Services) != 1 ||
		result.Services[0].ApplicationID != "app-1" || result.Services[0].ApplicationName != "Checkout API" ||
		result.Services[0].RequestCount != 100 || result.Services[0].ErrorCount != 5 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(expressions) != 3 {
		t.Fatalf("application summary expressions=%v", expressions)
	}
	for _, expression := range expressions {
		if !strings.Contains(expression, "by (") || !strings.Contains(expression, "owndock_project_id,service_name") ||
			!strings.Contains(expression, `owndock_organization_id="org-1"`) ||
			!strings.Contains(expression, `owndock_project_id=~"^(?:project-1)$"`) {
			t.Fatalf("unsafe application summary expression=%s", expression)
		}
	}
}

func mergeMetricLabels(input map[string]string, key, value string) map[string]string {
	output := make(map[string]string, len(input)+1)
	for label, item := range input {
		output[label] = item
	}
	output[key] = value
	return output
}

func TestFilterMetricApplicationsOmitsRouteBackedAndOutOfScopeServices(t *testing.T) {
	applications := []ApplicationMetricIdentity{
		{ProjectID: "project-1", ApplicationID: "app-routed", ApplicationName: "Routed"},
		{ProjectID: "project-1", ApplicationID: "app-native", ApplicationName: "Native"},
		{ProjectID: "project-2", ApplicationID: "app-foreign", ApplicationName: "Foreign"},
	}
	filtered := filterMetricApplications(applications, []RouteMetricIdentity{{
		ProjectID: "project-1", ApplicationID: "app-routed",
	}}, biz.Query{ProjectID: "project-1"})
	if len(filtered) != 1 || filtered[0].ApplicationID != "app-native" {
		t.Fatalf("filtered applications = %+v", filtered)
	}
}

func TestPrometheusReaderQueriesExactAvailabilityCountsForAuthorizedRoutes(t *testing.T) {
	var mutex sync.Mutex
	expressions := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		mutex.Lock()
		expressions = append(expressions, expression)
		mutex.Unlock()
		value := "1000.4"
		if strings.Contains(expression, `code=~"5.."`) {
			value = "2.2"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{"resultType": "matrix", "result": []any{
				map[string]any{
					"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1"},
					"values": []any{[]any{float64(1790942400), value}},
				},
				map[string]any{
					"metric": map[string]string{"host": "unregistered.example.com", "owndock_managed_host_id": "host-1"},
					"values": []any{[]any{float64(1790942400), "999"}},
				},
			}},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{routes: []RouteMetricIdentity{{
		Hostname: "api.example.com", ProjectID: "project-1", ApplicationID: "app-1",
		EnvironmentID: "env-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1",
	}}})
	to := time.Unix(1790942400, 0).UTC()
	result, err := reader.QueryAvailability(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: to.Add(-time.Hour), To: to, Step: 5 * time.Minute,
		ProjectID: "project-1", ApplicationID: "app-1", EnvironmentID: "env-1",
	})
	if err != nil || result.Status != biz.StatusAvailable || result.RequestCount != 1000 || result.ErrorCount != 2 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(expressions) != 2 {
		t.Fatalf("expressions=%v", expressions)
	}
	for _, expression := range expressions {
		if !strings.Contains(expression, "increase(caddy_http_request_duration_seconds_count") ||
			!strings.Contains(expression, "[1h]") ||
			!strings.Contains(expression, `owndock_organization_id="org-1"`) ||
			!strings.Contains(expression, `host=~"^(?:api\\.example\\.com)$"`) {
			t.Fatalf("unsafe availability expression=%s", expression)
		}
	}
}

func TestPrometheusReaderRejectsTruncatedRoutesBeforeAvailabilityQuery(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "matrix", "result": []any{}},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{
		routes:    []RouteMetricIdentity{{Hostname: "api.example.com", ManagedHostID: "host-1"}},
		truncated: true,
	})
	to := time.Unix(1790942400, 0).UTC()
	result, err := reader.QueryAvailability(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: to.Add(-time.Hour), To: to, Step: 5 * time.Minute,
	})
	if err != nil || result.Status != biz.StatusUnavailable || result.AvailabilityReason != "telemetry_provider_unavailable" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if calls != 0 {
		t.Fatalf("provider calls = %d, want 0", calls)
	}
}

func TestPrometheusReaderQueriesExactLatencyBucketCounts(t *testing.T) {
	var mutex sync.Mutex
	expressions := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		mutex.Lock()
		expressions = append(expressions, expression)
		mutex.Unlock()
		value := "1000"
		if strings.Contains(expression, "_bucket") {
			value = "975"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{"resultType": "matrix", "result": []any{
				map[string]any{
					"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1"},
					"values": []any{[]any{float64(1790942400), value}},
				},
				map[string]any{
					"metric": map[string]string{"host": "unregistered.example.com", "owndock_managed_host_id": "host-1"},
					"values": []any{[]any{float64(1790942400), "999"}},
				},
			}},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{routes: []RouteMetricIdentity{{
		Hostname: "api.example.com", ProjectID: "project-1", ApplicationID: "app-1",
		EnvironmentID: "env-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1",
	}}})
	to := time.Unix(1790942400, 0).UTC()
	result, err := reader.QueryLatency(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: to.Add(-time.Hour), To: to, Step: 5 * time.Minute,
		ProjectID: "project-1", ApplicationID: "app-1", EnvironmentID: "env-1",
	}, 500)
	if err != nil || result.Status != biz.StatusAvailable || result.RequestCount != 1000 || result.BadEventCount != 25 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(expressions) != 2 {
		t.Fatalf("expressions=%v", expressions)
	}
	for _, expression := range expressions {
		if !strings.Contains(expression, "increase(caddy_http_request_duration_seconds_") ||
			!strings.Contains(expression, "[1h]") || !strings.Contains(expression, `host=~"^(?:api\\.example\\.com)$"`) {
			t.Fatalf("unsafe latency expression=%s", expression)
		}
	}
	if !strings.Contains(strings.Join(expressions, "\n"), `le="0.5"`) {
		t.Fatalf("latency bucket boundary missing: %v", expressions)
	}
}

func TestPrometheusReaderFallsBackToAuthenticatedApplicationMetricsWithoutRoutes(t *testing.T) {
	var mutex sync.Mutex
	expressions := make([]string, 0, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		mutex.Lock()
		expressions = append(expressions, expression)
		mutex.Unlock()
		value := "100"
		if strings.Contains(expression, "http_response_status_code") {
			value = "5"
		} else if strings.Contains(expression, "_bucket") {
			value = "95"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success", "data": map[string]any{"resultType": "matrix", "result": []any{map[string]any{
				"metric": map[string]string{}, "values": []any{[]any{float64(1790942400), value}},
			}}},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{})
	to := time.Unix(1790942400, 0).UTC()
	query := biz.Query{From: to.Add(-time.Hour), To: to, Step: 5 * time.Minute, ProjectID: "project-1", ApplicationID: "app-1"}
	availability, err := reader.QueryAvailability(t.Context(), "org-1", []string{"project-1"}, query)
	if err != nil || availability.Status != biz.StatusAvailable || availability.RequestCount != 100 || availability.ErrorCount != 5 {
		t.Fatalf("availability=%+v err=%v", availability, err)
	}
	latency, err := reader.QueryLatency(t.Context(), "org-1", []string{"project-1"}, query, 500)
	if err != nil || latency.Status != biz.StatusAvailable || latency.RequestCount != 100 || latency.BadEventCount != 5 {
		t.Fatalf("latency=%+v err=%v", latency, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(expressions) != 4 {
		t.Fatalf("expressions=%v", expressions)
	}
	for _, expression := range expressions {
		if !strings.Contains(expression, "http_server_request_duration_") ||
			!strings.Contains(expression, `owndock_organization_id="org-1"`) ||
			!strings.Contains(expression, `owndock_project_id=~"^(?:project-1)$"`) ||
			!strings.Contains(expression, `service_name="app-1"`) {
			t.Fatalf("unsafe application SLO expression=%s", expression)
		}
	}
}

func TestPrometheusReaderRejectsUnsupportedLatencyThreshold(t *testing.T) {
	reader, err := NewPrometheusReader("http://127.0.0.1:65530", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	result, err := reader.QueryLatency(t.Context(), "org-1", []string{"project-1"}, biz.Query{}, 333)
	if err != nil || result.Status != biz.StatusUnavailable {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestPrometheusReaderRejectsNonMonotonicIngressHistogram(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		expression := r.Form.Get("query")
		result := []any{}
		if strings.Contains(expression, "increase(caddy_http_") {
			metric := map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1"}
			switch {
			case strings.Contains(expression, "_bucket"):
				result = []any{
					map[string]any{"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1", "le": "0.1"}, "values": []any{[]any{float64(1790942400), "9"}}},
					map[string]any{"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1", "le": "1"}, "values": []any{[]any{float64(1790942400), "8"}}},
					map[string]any{"metric": map[string]string{"host": "api.example.com", "owndock_managed_host_id": "host-1", "le": "+Inf"}, "values": []any{[]any{float64(1790942400), "10"}}},
				}
			case strings.Contains(expression, `code=~"5.."`):
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), "0"}}}}
			case strings.Contains(expression, "request_duration_seconds_count"):
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), "10"}}}}
			default:
				result = []any{map[string]any{"metric": metric, "values": []any{[]any{float64(1790942400), "0"}}}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "matrix", "result": result},
		})
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithRouteResolver(routeResolverStub{routes: []RouteMetricIdentity{{
		Hostname: "api.example.com", ProjectID: "project-1", ApplicationID: "app-1", ApplicationName: "Orders",
		EnvironmentID: "env-1", RuntimeTargetID: "target-1", ManagedHostID: "host-1",
	}}})
	from := time.Unix(1790942400, 0).UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.Query{
		From: from, To: from.Add(time.Hour), Step: 5 * time.Minute,
	})
	if err != nil || result.Status != biz.StatusUnavailable || result.AvailabilityReason != "telemetry_provider_unavailable" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestNewPrometheusReaderRejectsPathsAndCredentials(t *testing.T) {
	for _, endpoint := range []string{"http://user:pass@example.test", "http://example.test/prometheus", "file:///tmp/prometheus"} {
		if _, err := NewPrometheusReader(endpoint, time.Second); err == nil {
			t.Fatalf("endpoint %q was accepted", endpoint)
		}
	}
}

func TestPrometheusPointsRespectMillisecondBoundaries(t *testing.T) {
	var series promSeries
	if err := json.Unmarshal([]byte(`{"values":[[1797853037.806,"1"],[1797853037.807,"2"]]}`), &series); err != nil {
		t.Fatal(err)
	}
	points, ok := prometheusPoints(series)
	if !ok || len(points) != 2 || !points[0].Timestamp.Equal(time.UnixMilli(1797853037806)) ||
		!points[1].Timestamp.Equal(time.UnixMilli(1797853037807)) {
		t.Fatalf("unexpected millisecond boundaries: %#v", points)
	}
}

func TestRangeSamplesStayInsideSubMillisecondBounds(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("start") != "2026-01-01T00:00:00.124Z" || r.FormValue("end") != "2026-01-01T00:01:00.123Z" {
			t.Errorf("unexpected range %s to %s", r.FormValue("start"), r.FormValue("end"))
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
	}))
	defer server.Close()
	reader, err := NewPrometheusReader(server.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 123456000, time.UTC)
	for _, duration := range []time.Duration{time.Minute, time.Microsecond} {
		result, err := reader.Query(t.Context(), "org", []string{"project"}, biz.Query{From: from, To: from.Add(duration), Step: time.Minute})
		if err != nil || result.Status != biz.StatusNoData {
			t.Fatalf("status %v, error %v", result.Status, err)
		}
	}
}
