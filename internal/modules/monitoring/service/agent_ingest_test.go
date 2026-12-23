package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	collectormetricsv1 "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

type agentMetricAuthenticatorStub struct {
	identity managedhostbiz.AgentIdentity
}

func (s agentMetricAuthenticatorStub) AuthenticateAgentCertificate(context.Context, managedhostbiz.AgentCertificateIdentity) (managedhostbiz.AgentIdentity, error) {
	return s.identity, nil
}

type metricExporterStub struct {
	payload []byte
}

func (s *metricExporterStub) Export(_ context.Context, payload []byte) error {
	s.payload = append([]byte(nil), payload...)
	return nil
}

type metricResourceResolverStub struct {
	identity MetricResourceIdentity
	err      error
	calls    int
}

func (s *metricResourceResolverStub) ValidateMetricResource(_ context.Context, identity MetricResourceIdentity) error {
	s.calls++
	s.identity = identity
	return s.err
}

func TestAgentMetricIngestAuthenticatesAndSanitizes(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	handler, err := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, exporter, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler.now = func() time.Time { return now }
	payload, err := proto.Marshal(validMetricRequest(now, "host-1"))
	if err != nil {
		t.Fatal(err)
	}
	request := agentMetricRequest(payload)
	request.URL.Path = agentMetricsPath
	request.Header.Set("Content-Type", otlpMetricsProtobufType)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || len(exporter.payload) == 0 {
		t.Fatalf("response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}
	var forwarded collectormetricsv1.ExportMetricsServiceRequest
	if err := proto.Unmarshal(exporter.payload, &forwarded); err != nil {
		t.Fatal(err)
	}
	resourceMetrics := forwarded.ResourceMetrics[0]
	if len(resourceMetrics.Resource.Attributes) != len(metricIdentityAttributes) {
		t.Fatalf("resource attributes = %+v", resourceMetrics.Resource.Attributes)
	}
	point := resourceMetrics.ScopeMetrics[0].Metrics[0].GetSum().DataPoints[0]
	if len(point.Attributes) != 1 || point.Attributes[0].Key != "interface" {
		t.Fatalf("point attributes = %+v", point.Attributes)
	}
}

func TestAgentMetricIngestRejectsSpoofedManagedHost(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validMetricRequest(now, "host-2"))
	request := agentMetricRequest(payload)
	request.URL.Path = agentMetricsPath
	request.Header.Set("Content-Type", otlpMetricsProtobufType)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || len(exporter.payload) != 0 {
		t.Fatalf("response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}
}

func TestAgentMetricIngestRejectsUnknownMetric(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		OrganizationID: "org-1", ManagedHostID: "host-1",
	}}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	batch := validMetricRequest(now, "host-1")
	batch.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].Name = "process.command_line"
	payload, _ := proto.Marshal(batch)
	request := agentMetricRequest(payload)
	request.URL.Path = agentMetricsPath
	request.Header.Set("Content-Type", otlpMetricsProtobufType)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("response=%d %s", recorder.Code, recorder.Body.String())
	}
}

func TestAgentMetricIngestAcceptsOnlyCanonicalIngressHistograms(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		OrganizationID: "org-1", ManagedHostID: "host-1",
	}}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validIngressMetricRequest(now, "host-1"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentMetricRequest(payload))
	if recorder.Code != http.StatusOK {
		t.Fatalf("response=%d %s", recorder.Code, recorder.Body.String())
	}
	var forwarded collectormetricsv1.ExportMetricsServiceRequest
	if err := proto.Unmarshal(exporter.payload, &forwarded); err != nil {
		t.Fatal(err)
	}
	resource := forwarded.ResourceMetrics[0]
	if len(resource.Resource.Attributes) != 2 {
		t.Fatalf("resource attributes = %+v", resource.Resource.Attributes)
	}
	point := resource.ScopeMetrics[0].Metrics[0].GetHistogram().DataPoints[0]
	if len(point.Attributes) != 5 || len(point.Exemplars) != 0 {
		t.Fatalf("histogram point = %+v", point)
	}

	for _, server := range []string{"deployment-0123456789abcdef01234567", "deployment-1234", "deployment-0123456789abcdef0123456G", "telemetry"} {
		deployment := validIngressMetricRequest(now, "host-1")
		deployment.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].GetHistogram().DataPoints[0].Attributes[4] = stringAttribute("server", server)
		payload, _ = proto.Marshal(deployment)
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, agentMetricRequest(payload))
		if (recorder.Code == http.StatusOK) != (server == "deployment-0123456789abcdef01234567") {
			t.Fatalf("server %s status %d", server, recorder.Code)
		}
	}
	spoofed := validIngressMetricRequest(now, "host-2")
	payload, _ = proto.Marshal(spoofed)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentMetricRequest(payload))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("spoofed response=%d %s", recorder.Code, recorder.Body.String())
	}
}

func TestAgentMetricIngestAuthenticatesApplicationHTTPMetricsWithDeploymentProof(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	resolver := &metricResourceResolverStub{}
	handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		OrganizationID: "org-1", ManagedHostID: "host-1",
	}}, exporter, 30*24*time.Hour)
	handler.WithResourceResolver(resolver)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validApplicationMetricRequest(now, "host-1", "signed-proof"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentMetricRequest(payload))
	if recorder.Code != http.StatusOK || resolver.calls != 1 || resolver.identity.DeploymentID != "deployment-1" ||
		resolver.identity.TelemetryProof != "signed-proof" || len(exporter.payload) == 0 {
		t.Fatalf("response=%d %s resolver=%+v export=%d", recorder.Code, recorder.Body.String(), resolver, len(exporter.payload))
	}
	var forwarded collectormetricsv1.ExportMetricsServiceRequest
	if err := proto.Unmarshal(exporter.payload, &forwarded); err != nil {
		t.Fatal(err)
	}
	resource := forwarded.ResourceMetrics[0]
	for _, attribute := range resource.Resource.Attributes {
		if attribute.Key == "owndock.telemetry.proof" || attribute.Key == "untrusted.resource" || attribute.Key == "service.instance.id" {
			t.Fatalf("unsafe resource attribute forwarded: %+v", attribute)
		}
	}
	point := resource.ScopeMetrics[0].Metrics[0].GetHistogram().DataPoints[0]
	if len(point.Attributes) != 2 || point.Attributes[1].Key != "http.response.status_code" ||
		point.Attributes[1].Value.GetIntValue() != 503 || len(point.Exemplars) != 0 {
		t.Fatalf("application histogram point = %+v", point)
	}
}

func TestAgentMetricIngestRejectsUnverifiedApplicationMetricIdentity(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &metricExporterStub{}
	handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		OrganizationID: "org-1", ManagedHostID: "host-1",
	}}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validApplicationMetricRequest(now, "host-1", "signed-proof"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentMetricRequest(payload))
	if recorder.Code != http.StatusServiceUnavailable || len(exporter.payload) != 0 {
		t.Fatalf("missing resolver response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}

	resolver := &metricResourceResolverStub{err: ErrMetricIdentityMismatch}
	handler.WithResourceResolver(resolver)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentMetricRequest(payload))
	if recorder.Code != http.StatusBadRequest || resolver.calls != 1 || len(exporter.payload) != 0 {
		t.Fatalf("mismatched identity response=%d %s resolver=%+v", recorder.Code, recorder.Body.String(), resolver)
	}
}

func TestAgentMetricIngestRejectsInvalidApplicationHistogramShape(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	tests := map[string]func(*metricsv1.HistogramDataPoint){
		"missing required latency boundary": func(point *metricsv1.HistogramDataPoint) {
			point.ExplicitBounds = []float64{0.1, 0.25, 0.5, 1, 2.5}
			point.BucketCounts = []uint64{1, 0, 0, 0, 0, 1}
		},
		"invalid status code": func(point *metricsv1.HistogramDataPoint) {
			point.Attributes[1] = intAttribute("http.response.status_code", 700)
		},
		"lowercase method": func(point *metricsv1.HistogramDataPoint) {
			point.Attributes[0] = stringAttribute("http.request.method", "get")
		},
		"missing status code": func(point *metricsv1.HistogramDataPoint) {
			point.Attributes = point.Attributes[:1]
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			exporter := &metricExporterStub{}
			resolver := &metricResourceResolverStub{}
			handler, _ := NewAgentMetricIngestHTTP(agentMetricAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
				OrganizationID: "org-1", ManagedHostID: "host-1",
			}}, exporter, 30*24*time.Hour)
			handler.WithResourceResolver(resolver)
			handler.now = func() time.Time { return now }
			request := validApplicationMetricRequest(now, "host-1", "signed-proof")
			mutate(request.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].GetHistogram().DataPoints[0])
			payload, _ := proto.Marshal(request)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, agentMetricRequest(payload))
			if recorder.Code != http.StatusBadRequest || resolver.calls != 0 || len(exporter.payload) != 0 {
				t.Fatalf("response=%d %s resolver=%+v export=%d", recorder.Code, recorder.Body.String(), resolver, len(exporter.payload))
			}
		})
	}
}

func validMetricRequest(now time.Time, hostID string) *collectormetricsv1.ExportMetricsServiceRequest {
	resources := map[string]string{
		"owndock.organization.id": "org-1", "owndock.project.id": "project-1",
		"service.name": "application-1", "deployment.environment.name": "environment-1",
		"owndock.release.id": "release-1", "owndock.deployment.id": "deployment-1",
		"owndock.runtime_target.id": "target-1", "owndock.managed_host.id": hostID,
		"service.instance.id": "abcdef123456", "container.id": "abcdef123456",
	}
	attributes := make([]*commonv1.KeyValue, 0, len(resources)+1)
	for key, value := range resources {
		attributes = append(attributes, stringAttribute(key, value))
	}
	attributes = append(attributes, stringAttribute("untrusted.resource", "drop-me"))
	point := &metricsv1.NumberDataPoint{
		TimeUnixNano: uint64(now.Add(-time.Minute).UnixNano()),
		Attributes: []*commonv1.KeyValue{
			stringAttribute("interface", "eth0"), stringAttribute("untrusted.dimension", "drop-me"),
		},
		Value: &metricsv1.NumberDataPoint_AsInt{AsInt: 1024},
	}
	metric := &metricsv1.Metric{
		Name: "container.network.io.usage.rx_bytes", Unit: "By",
		Data: &metricsv1.Metric_Sum{Sum: &metricsv1.Sum{
			DataPoints: points(point), AggregationTemporality: metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
			IsMonotonic: true,
		}},
	}
	return &collectormetricsv1.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource:     &resourcev1.Resource{Attributes: attributes},
		ScopeMetrics: []*metricsv1.ScopeMetrics{{Metrics: []*metricsv1.Metric{metric}}},
	}}}
}

func validIngressMetricRequest(now time.Time, hostID string) *collectormetricsv1.ExportMetricsServiceRequest {
	sum := 1.25
	point := &metricsv1.HistogramDataPoint{
		TimeUnixNano: uint64(now.Add(-time.Minute).UnixNano()), Count: 2, Sum: &sum,
		ExplicitBounds: []float64{0.1, 1}, BucketCounts: []uint64{1, 0, 1},
		Attributes: []*commonv1.KeyValue{
			stringAttribute("host", "api.example.com"), stringAttribute("code", "200"),
			stringAttribute("method", "GET"), stringAttribute("handler", "reverse_proxy"),
			stringAttribute("server", "managed"), stringAttribute("untrusted", "drop-me"),
		},
	}
	metric := &metricsv1.Metric{Name: "caddy_http_request_duration_seconds", Unit: "s",
		Data: &metricsv1.Metric_Histogram{Histogram: &metricsv1.Histogram{
			DataPoints:             []*metricsv1.HistogramDataPoint{point},
			AggregationTemporality: metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
		}}}
	return &collectormetricsv1.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource: &resourcev1.Resource{Attributes: []*commonv1.KeyValue{
			stringAttribute("owndock.organization.id", "org-1"),
			stringAttribute("owndock.managed_host.id", hostID),
			stringAttribute("service.name", "untrusted-collector-value"),
		}},
		ScopeMetrics: []*metricsv1.ScopeMetrics{{Metrics: []*metricsv1.Metric{metric}}},
	}}}
}

func validApplicationMetricRequest(now time.Time, hostID, proof string) *collectormetricsv1.ExportMetricsServiceRequest {
	sum := 1.25
	point := &metricsv1.HistogramDataPoint{
		TimeUnixNano: uint64(now.Add(-time.Minute).UnixNano()), Count: 2, Sum: &sum,
		ExplicitBounds: []float64{0.1, 0.25, 0.5, 1, 2.5, 5}, BucketCounts: []uint64{1, 0, 0, 0, 0, 0, 1},
		Attributes: []*commonv1.KeyValue{
			stringAttribute("http.request.method", "GET"), intAttribute("http.response.status_code", 503),
			stringAttribute("http.route", "/orders/{id}"), stringAttribute("untrusted.dimension", "drop-me"),
		},
		Exemplars: []*metricsv1.Exemplar{{TimeUnixNano: uint64(now.UnixNano()), SpanId: []byte("12345678"), TraceId: []byte("1234567890123456")}},
	}
	metric := &metricsv1.Metric{Name: "http.server.request.duration", Unit: "s",
		Data: &metricsv1.Metric_Histogram{Histogram: &metricsv1.Histogram{
			DataPoints: []*metricsv1.HistogramDataPoint{point}, AggregationTemporality: metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
		}}}
	return &collectormetricsv1.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource: &resourcev1.Resource{Attributes: []*commonv1.KeyValue{
			stringAttribute("owndock.organization.id", "org-1"), stringAttribute("owndock.project.id", "project-1"),
			stringAttribute("service.name", "application-1"), stringAttribute("deployment.environment.name", "environment-1"),
			stringAttribute("owndock.release.id", "release-1"), stringAttribute("owndock.deployment.id", "deployment-1"),
			stringAttribute("owndock.runtime_target.id", "target-1"), stringAttribute("owndock.managed_host.id", hostID),
			stringAttribute("service.instance.id", "instance-1"), stringAttribute("owndock.telemetry.proof", proof),
			stringAttribute("untrusted.resource", "drop-me"),
		}},
		ScopeMetrics: []*metricsv1.ScopeMetrics{{Metrics: []*metricsv1.Metric{metric}}},
	}}}
}

func points(values ...*metricsv1.NumberDataPoint) []*metricsv1.NumberDataPoint { return values }

func stringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func intAttribute(key string, value int64) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_IntValue{IntValue: value}}}
}

func agentMetricRequest(payload []byte) *http.Request {
	request := httptest.NewRequest(http.MethodPost, agentMetricsPath, bytes.NewReader(payload))
	request.Header.Set("Content-Type", otlpMetricsProtobufType)
	identityURI, _ := url.Parse("spiffe://owndock/organizations/org-1/managed-hosts/host-1/agents/identity-1/instances/instance-1")
	certificate := &x509.Certificate{Raw: []byte("certificate"), SerialNumber: big.NewInt(1), URIs: []*url.URL{identityURI}}
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	return request
}
