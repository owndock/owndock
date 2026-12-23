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
	"strings"
	"testing"
	"time"

	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	collectorlogsv1 "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

type agentLogAuthenticatorStub struct {
	identity managedhostbiz.AgentIdentity
}

func (s agentLogAuthenticatorStub) AuthenticateAgentCertificate(
	_ context.Context,
	_ managedhostbiz.AgentCertificateIdentity,
) (managedhostbiz.AgentIdentity, error) {
	return s.identity, nil
}

type otlpExporterStub struct {
	organizationID string
	payload        []byte
}

func (s *otlpExporterStub) Export(_ context.Context, organizationID string, payload []byte) error {
	s.organizationID = organizationID
	s.payload = append([]byte(nil), payload...)
	return nil
}

func TestAgentLogIngestAuthenticatesSanitizesAndAssignsTenant(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &otlpExporterStub{}
	handler, err := NewAgentIngestHTTP(agentLogAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, exporter, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler.now = func() time.Time { return now }
	payload, err := proto.Marshal(validOTLPRequest(now, "host-1"))
	if err != nil {
		t.Fatal(err)
	}
	request := agentLogRequest(payload)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || exporter.organizationID != "org-1" || len(exporter.payload) == 0 {
		t.Fatalf("response=%d %s export=%q/%d", recorder.Code, recorder.Body.String(), exporter.organizationID, len(exporter.payload))
	}
	var forwarded collectorlogsv1.ExportLogsServiceRequest
	if err := proto.Unmarshal(exporter.payload, &forwarded); err != nil {
		t.Fatal(err)
	}
	resourceLogs := forwarded.ResourceLogs[0]
	if len(resourceLogs.Resource.Attributes) != len(allowedResourceAttributes) {
		t.Fatalf("resource attributes = %+v", resourceLogs.Resource.Attributes)
	}
	record := resourceLogs.ScopeLogs[0].LogRecords[0]
	if strings.Contains(record.Body.GetStringValue(), "top-secret") ||
		!strings.Contains(record.Body.GetStringValue(), "[REDACTED]") || len(record.Attributes) != 1 ||
		strings.Contains(record.Attributes[0].Value.GetStringValue(), "top-secret") {
		t.Fatalf("sanitized record = %+v", record)
	}
}

func TestAgentLogIngestRejectsSpoofedManagedHost(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	exporter := &otlpExporterStub{}
	handler, _ := NewAgentIngestHTTP(agentLogAuthenticatorStub{identity: managedhostbiz.AgentIdentity{
		ID: "identity-1", OrganizationID: "org-1", ManagedHostID: "host-1", InstanceID: "instance-1",
	}}, exporter, 30*24*time.Hour)
	handler.now = func() time.Time { return now }
	payload, _ := proto.Marshal(validOTLPRequest(now, "host-2"))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, agentLogRequest(payload))
	if recorder.Code != http.StatusBadRequest || len(exporter.payload) != 0 {
		t.Fatalf("response=%d %s export=%d", recorder.Code, recorder.Body.String(), len(exporter.payload))
	}
}

func validOTLPRequest(now time.Time, hostID string) *collectorlogsv1.ExportLogsServiceRequest {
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
	record := &logsv1.LogRecord{
		TimeUnixNano: uint64(now.Add(-time.Minute).UnixNano()),
		Body:         &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: "Authorization: Bearer top-secret"}},
		Attributes: []*commonv1.KeyValue{
			stringAttribute("logger.name", "token=top-secret"),
			stringAttribute("authorization", "Bearer top-secret"),
		},
	}
	return &collectorlogsv1.ExportLogsServiceRequest{ResourceLogs: []*logsv1.ResourceLogs{{
		Resource:  &resourcev1.Resource{Attributes: attributes},
		ScopeLogs: []*logsv1.ScopeLogs{{LogRecords: []*logsv1.LogRecord{record}}},
	}}}
}

func stringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func agentLogRequest(payload []byte) *http.Request {
	request := httptest.NewRequest(http.MethodPost, agentLogsPath, bytes.NewReader(payload))
	request.Header.Set("Content-Type", otlpProtobufType)
	identityURI, _ := url.Parse("spiffe://owndock/organizations/org-1/managed-hosts/host-1/agents/identity-1/instances/instance-1")
	certificate := &x509.Certificate{Raw: []byte("certificate"), SerialNumber: big.NewInt(1), URIs: []*url.URL{identityURI}}
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	return request
}
