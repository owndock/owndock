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
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

type traceAuthenticatorStub struct{ identity managedhostbiz.AgentIdentity }

func (s traceAuthenticatorStub) AuthenticateAgentCertificate(context.Context, managedhostbiz.AgentCertificateIdentity) (managedhostbiz.AgentIdentity, error) {
	return s.identity, nil
}

type traceExporterStub struct {
	organizationID string
	payload        []byte
}

type traceResourceResolverStub struct{ err error }

func (s traceResourceResolverStub) ValidateTraceResource(context.Context, TraceResourceIdentity) error {
	return s.err
}

func (s *traceExporterStub) Export(_ context.Context, organizationID string, payload []byte) error {
	s.organizationID = organizationID
	s.payload = append([]byte(nil), payload...)
	return nil
}

func TestAgentTraceIngestAuthenticatesSanitizesAndAssignsTenant(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &traceExporterStub{}
	handler, err := NewAgentIngestHTTP(traceAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, traceResourceResolverStub{}, exporter, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validTraceRequest(now, "host-1"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentTraceRequest(payload))
	if recorder.Code != http.StatusOK || exporter.organizationID != "org-1" {
		t.Fatalf("response=%d %s tenant=%q", recorder.Code, recorder.Body.String(), exporter.organizationID)
	}
	var forwarded collectortracev1.ExportTraceServiceRequest
	if proto.Unmarshal(exporter.payload, &forwarded) != nil {
		t.Fatal("forwarded payload is invalid")
	}
	span := forwarded.ResourceSpans[0].ScopeSpans[0].Spans[0]
	if len(span.Attributes) != 1 || span.Attributes[0].Key != "http.route" || len(span.Events) != 0 || len(span.Links) != 0 || span.TraceState != "" {
		t.Fatalf("sanitized span = %+v", span)
	}
	for _, attribute := range forwarded.ResourceSpans[0].Resource.Attributes {
		if attribute.Key == "owndock.telemetry.proof" {
			t.Fatal("telemetry proof was forwarded to the trace provider")
		}
	}
}

func TestAgentTraceIngestRejectsSpoofedManagedHost(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &traceExporterStub{}
	handler, _ := NewAgentIngestHTTP(traceAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, traceResourceResolverStub{}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validTraceRequest(now, "host-2"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentTraceRequest(payload))
	if recorder.Code != http.StatusBadRequest || len(exporter.payload) != 0 {
		t.Fatalf("response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}
}

func TestAgentTraceIngestRejectsMissingDeploymentProof(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &traceExporterStub{}
	handler, _ := NewAgentIngestHTTP(traceAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, traceResourceResolverStub{}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	request := validTraceRequest(now, "host-1")
	attributes := request.ResourceSpans[0].Resource.Attributes[:0]
	for _, attribute := range request.ResourceSpans[0].Resource.Attributes {
		if attribute.Key != "owndock.telemetry.proof" {
			attributes = append(attributes, attribute)
		}
	}
	request.ResourceSpans[0].Resource.Attributes = attributes
	payload, _ := proto.Marshal(request)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentTraceRequest(payload))
	if recorder.Code != http.StatusBadRequest || len(exporter.payload) != 0 {
		t.Fatalf("response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}
}

func validTraceRequest(now time.Time, hostID string) *collectortracev1.ExportTraceServiceRequest {
	resources := map[string]string{
		"owndock.organization.id": "org-1", "owndock.project.id": "project-1", "service.name": "application-1",
		"deployment.environment.name": "environment-1", "owndock.release.id": "release-1",
		"owndock.deployment.id": "deployment-1", "owndock.runtime_target.id": "target-1", "owndock.managed_host.id": hostID,
		"owndock.telemetry.proof": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	attributes := make([]*commonv1.KeyValue, 0, len(resources))
	for key, value := range resources {
		attributes = append(attributes, traceStringAttribute(key, value))
	}
	span := &tracev1.Span{
		TraceId: []byte("0123456789abcdef"), SpanId: []byte("01234567"), Name: "GET /orders", Kind: tracev1.Span_SPAN_KIND_SERVER,
		StartTimeUnixNano: uint64(now.Add(-time.Minute).UnixNano()), EndTimeUnixNano: uint64(now.Add(-time.Minute + 10*time.Millisecond).UnixNano()),
		Attributes: []*commonv1.KeyValue{traceStringAttribute("http.route", "/orders"), traceStringAttribute("authorization", "Bearer secret")},
		Events:     []*tracev1.Span_Event{{Name: "secret event"}}, Links: []*tracev1.Span_Link{{TraceId: []byte("fedcba9876543210"), SpanId: []byte("76543210")}}, TraceState: "private=value",
	}
	return &collectortracev1.ExportTraceServiceRequest{ResourceSpans: []*tracev1.ResourceSpans{{
		Resource: &resourcev1.Resource{Attributes: attributes}, ScopeSpans: []*tracev1.ScopeSpans{{Spans: []*tracev1.Span{span}}},
	}}}
}

func traceStringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func agentTraceRequest(payload []byte) *http.Request {
	request := httptest.NewRequest(http.MethodPost, agentTracesPath, bytes.NewReader(payload))
	request.Header.Set("Content-Type", otlpTraceProtobufType)
	identityURI, _ := url.Parse("spiffe://owndock/organizations/org-1/managed-hosts/host-1/agents/identity-1/instances/instance-1")
	certificate := &x509.Certificate{Raw: []byte("certificate"), SerialNumber: big.NewInt(1), URIs: []*url.URL{identityURI}}
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	return request
}
