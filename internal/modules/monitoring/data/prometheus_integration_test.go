package data

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	containertypes "github.com/moby/moby/api/types/container"
	networktypes "github.com/moby/moby/api/types/network"
	"github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	collectormetricsv1 "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const prometheusProviderIntegrationImage = "docker.io/prom/prometheus:v3.13.3@sha256:6976aa8a60fec930796ce5772b8d12da7a318a5daa8d40d69c5c7819a05eeed7"

const prometheusProviderIntegrationConfig = `global:
  scrape_interval: 30s
  evaluation_interval: 30s
storage:
  tsdb:
    out_of_order_time_window: 30m
otlp:
  translation_strategy: UnderscoreEscapingWithoutSuffixes
  keep_identifying_resource_attributes: true
  promote_resource_attributes:
    - owndock.organization.id
    - owndock.project.id
    - service.name
    - deployment.environment.name
    - owndock.release.id
    - owndock.runtime_target.id
    - owndock.managed_host.id
    - service.instance.id
scrape_configs: []
`

type emptyMonitoringRouteResolver struct{}

func (emptyMonitoringRouteResolver) ResolveMonitoringRoutes(context.Context, string, []string) ([]RouteMetricIdentity, bool, error) {
	return []RouteMetricIdentity{}, false, nil
}

func (emptyMonitoringRouteResolver) ResolveMonitoringApplications(context.Context, string, []string) ([]ApplicationMetricIdentity, bool, error) {
	return []ApplicationMetricIdentity{{
		ProjectID: "project-1", ApplicationID: "application-1", ApplicationName: "Checkout API",
	}}, false, nil
}

func TestPrometheusProviderIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_PROMETHEUS_INTEGRATION") != "1" {
		t.Skip("set OWNDOCK_RUN_PROMETHEUS_INTEGRATION=1 to run the pinned Prometheus provider integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const port = "9090/tcp"
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        prometheusProviderIntegrationImage,
			ExposedPorts: []string{port},
			Cmd: []string{
				"--config.file=/etc/prometheus/prometheus.yaml",
				"--storage.tsdb.path=/prometheus",
				"--storage.tsdb.retention.time=1h",
				"--web.enable-otlp-receiver",
				"--web.listen-address=0.0.0.0:9090",
			},
			Files: []testcontainers.ContainerFile{{
				Reader: strings.NewReader(prometheusProviderIntegrationConfig), ContainerFilePath: "/etc/prometheus/prometheus.yaml", FileMode: 0o444,
			}},
			WaitingFor: wait.ForHTTP("/-/ready").WithPort(port).WithStartupTimeout(45 * time.Second),
			HostConfigModifier: func(config *containertypes.HostConfig) {
				config.PortBindings = networktypes.PortMap{
					networktypes.MustParsePort(port): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
				}
			},
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start pinned Prometheus: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		if err := container.Terminate(cleanupContext, testcontainers.StopContext(cleanupContext), testcontainers.StopTimeout(5*time.Second)); err != nil {
			t.Errorf("terminate pinned Prometheus: %v", err)
		}
	})
	endpoint, err := container.Endpoint(ctx, "http")
	if err != nil {
		t.Fatalf("resolve Prometheus endpoint: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	first, second := now.Add(-90*time.Second), now.Add(-30*time.Second)
	postOTLPMetrics(t, ctx, endpoint, applicationHistogramRequest(first, second))

	reader, err := NewPrometheusReader(endpoint, 5*time.Second)
	if err != nil {
		t.Fatalf("create Prometheus reader: %v", err)
	}
	reader.WithRouteResolver(emptyMonitoringRouteResolver{})
	query := biz.Query{
		From: now.Add(-2 * time.Minute), To: now, Step: 30 * time.Second,
		ProjectID: "project-1", ApplicationID: "application-1",
	}
	var result biz.Result
	deadline := time.Now().Add(10 * time.Second)
	for {
		result, err = reader.Query(ctx, "organization-1", []string{"project-1"}, query)
		if err == nil && result.Status == biz.StatusAvailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("query real Prometheus = %+v/%v", result, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	metrics := make(map[string]biz.Series, len(result.Series))
	for _, series := range result.Series {
		if series.ProjectID != "project-1" || series.ApplicationID != "application-1" || series.EnvironmentID != "production" ||
			series.ReleaseID != "release-1" || series.RuntimeTargetID != "target-1" || series.ManagedHostID != "host-1" || series.InstanceID != "instance-1" {
			t.Fatalf("untrusted or incomplete Prometheus identity = %+v", series)
		}
		metrics[series.Metric] = series
	}
	for _, name := range []string{"request_rate", "error_rate", "latency_p50", "latency_p95", "latency_p99"} {
		series, exists := metrics[name]
		if !exists || len(series.Points) == 0 {
			t.Fatalf("real Prometheus series %s missing from %+v", name, result.Series)
		}
	}
	if result.Summary == nil || result.Summary.RequestCount != 130 || result.Summary.ErrorCount != 10 ||
		len(result.Services) != 1 || result.Services[0].ProjectID != "project-1" ||
		result.Services[0].ApplicationID != "application-1" || result.Services[0].ApplicationName != "Checkout API" ||
		result.Services[0].RequestCount != result.Summary.RequestCount || result.Services[0].ErrorCount != result.Summary.ErrorCount {
		t.Fatalf("real Prometheus application summary = %+v/%+v", result.Summary, result.Services)
	}

	availability, err := reader.QueryAvailability(ctx, "organization-1", []string{"project-1"}, query)
	if err != nil || availability.Status != biz.StatusAvailable || availability.RequestCount != result.Summary.RequestCount ||
		availability.ErrorCount != result.Summary.ErrorCount || availability.ErrorCount >= availability.RequestCount {
		t.Fatalf("real Prometheus availability = %+v/%v", availability, err)
	}
	latency, err := reader.QueryLatency(ctx, "organization-1", []string{"project-1"}, query, 500)
	if err != nil || latency.Status != biz.StatusAvailable || latency.RequestCount != result.Summary.RequestCount ||
		latency.BadEventCount == 0 || latency.BadEventCount >= latency.RequestCount {
		t.Fatalf("real Prometheus latency = %+v/%v", latency, err)
	}

	foreign := query
	foreign.ProjectID = "project-2"
	foreign.ApplicationID = ""
	foreignResult, err := reader.Query(ctx, "organization-1", []string{"project-2"}, foreign)
	if err != nil || foreignResult.Status != biz.StatusNoData {
		t.Fatalf("cross-project Prometheus query = %+v/%v", foreignResult, err)
	}
}

func postOTLPMetrics(t *testing.T, ctx context.Context, endpoint string, payload *collectormetricsv1.ExportMetricsServiceRequest) {
	t.Helper()
	body, err := proto.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal OTLP metrics: %v", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/api/v1/otlp/v1/metrics", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("create OTLP metrics request: %v", err)
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("post OTLP metrics: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("post OTLP metrics status = %s", response.Status)
	}
}

func applicationHistogramRequest(first, second time.Time) *collectormetricsv1.ExportMetricsServiceRequest {
	start := first.Add(-5 * time.Minute)
	points := []*metricsv1.HistogramDataPoint{
		histogramPoint(start, first, 200, 100, 20, []uint64{20, 30, 30, 15, 5, 0, 0}),
		histogramPoint(start, second, 200, 160, 33, []uint64{30, 50, 50, 25, 5, 0, 0}),
		histogramPoint(start, first, 503, 5, 4, []uint64{0, 0, 1, 2, 2, 0, 0}),
		histogramPoint(start, second, 503, 10, 8, []uint64{0, 0, 2, 4, 4, 0, 0}),
	}
	metric := &metricsv1.Metric{Name: "http.server.request.duration", Unit: "s", Data: &metricsv1.Metric_Histogram{Histogram: &metricsv1.Histogram{
		DataPoints: points, AggregationTemporality: metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
	}}}
	return &collectormetricsv1.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource: &resourcev1.Resource{Attributes: []*commonv1.KeyValue{
			stringMetricAttribute("owndock.organization.id", "organization-1"), stringMetricAttribute("owndock.project.id", "project-1"),
			stringMetricAttribute("service.name", "application-1"), stringMetricAttribute("deployment.environment.name", "production"),
			stringMetricAttribute("owndock.release.id", "release-1"), stringMetricAttribute("owndock.runtime_target.id", "target-1"),
			stringMetricAttribute("owndock.managed_host.id", "host-1"), stringMetricAttribute("service.instance.id", "instance-1"),
		}},
		ScopeMetrics: []*metricsv1.ScopeMetrics{{Metrics: []*metricsv1.Metric{metric}}},
	}}}
}

func histogramPoint(start, at time.Time, statusCode int64, count uint64, sum float64, buckets []uint64) *metricsv1.HistogramDataPoint {
	return &metricsv1.HistogramDataPoint{
		StartTimeUnixNano: uint64(start.UnixNano()), TimeUnixNano: uint64(at.UnixNano()), Count: count, Sum: &sum,
		ExplicitBounds: []float64{0.1, 0.25, 0.5, 1, 2.5, 5}, BucketCounts: buckets,
		Attributes: []*commonv1.KeyValue{
			stringMetricAttribute("http.request.method", "GET"), intMetricAttribute("http.response.status_code", statusCode),
		},
	}
}

func stringMetricAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func intMetricAttribute(key string, value int64) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_IntValue{IntValue: value}}}
}

func TestPrometheusProviderIntegrationImageIsImmutable(t *testing.T) {
	if !strings.Contains(prometheusProviderIntegrationImage, "@sha256:") || len(strings.Split(prometheusProviderIntegrationImage, "@sha256:")[1]) != 64 {
		t.Fatalf("Prometheus integration image is mutable: %s", prometheusProviderIntegrationImage)
	}
	if strings.TrimSpace(prometheusProviderIntegrationConfig) == "" {
		t.Fatal("Prometheus integration config is empty")
	}
}
