package data

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	containertypes "github.com/moby/moby/api/types/container"
	networktypes "github.com/moby/moby/api/types/network"
	"github.com/owndock/owndock/internal/modules/traces/biz"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

const tempoProviderIntegrationImage = "docker.io/grafana/tempo:2.10.8@sha256:f0561deb1c68ec44d6e6e7e4487f30106c4e5e768642077695b37958b105812a"

const tempoProviderIntegrationConfig = `auth_enabled: true
server:
  http_listen_port: 3200
distributor:
  receivers:
    otlp:
      protocols:
        http:
          endpoint: 0.0.0.0:4318
ingester:
  max_block_duration: 5m
compactor:
  compaction:
    block_retention: 1h
storage:
  trace:
    backend: local
    wal:
      path: /tmp/tempo/wal
    local:
      path: /tmp/tempo/blocks
usage_report:
  reporting_enabled: false
`

func TestTempoProviderIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_TEMPO_INTEGRATION") != "1" {
		t.Skip("set OWNDOCK_RUN_TEMPO_INTEGRATION=1 to run the pinned Tempo provider integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const queryPort, otlpPort = "3200/tcp", "4318/tcp"
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        tempoProviderIntegrationImage,
			ExposedPorts: []string{queryPort, otlpPort},
			Cmd:          []string{"-config.file=/etc/tempo/tempo.yaml"},
			Files: []testcontainers.ContainerFile{{
				Reader: strings.NewReader(tempoProviderIntegrationConfig), ContainerFilePath: "/etc/tempo/tempo.yaml", FileMode: 0o444,
			}},
			WaitingFor: wait.ForHTTP("/ready").WithPort(queryPort).WithStartupTimeout(45 * time.Second),
			HostConfigModifier: func(config *containertypes.HostConfig) {
				config.PortBindings = networktypes.PortMap{
					networktypes.MustParsePort(queryPort): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
					networktypes.MustParsePort(otlpPort):  {{HostIP: netip.MustParseAddr("127.0.0.1")}},
				}
			},
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start pinned Tempo: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		if err := container.Terminate(cleanupContext, testcontainers.StopContext(cleanupContext), testcontainers.StopTimeout(5*time.Second)); err != nil {
			t.Errorf("terminate pinned Tempo: %v", err)
		}
	})
	queryMappedPort, err := container.MappedPort(ctx, queryPort)
	if err != nil {
		t.Fatalf("resolve Tempo query port: %v", err)
	}
	otlpMappedPort, err := container.MappedPort(ctx, otlpPort)
	if err != nil {
		t.Fatalf("resolve Tempo OTLP port: %v", err)
	}
	queryEndpoint := fmt.Sprintf("http://127.0.0.1:%s", queryMappedPort.Port())
	otlpEndpoint := fmt.Sprintf("http://127.0.0.1:%s", otlpMappedPort.Port())

	now := time.Now().UTC().Truncate(time.Second)
	payload, err := proto.Marshal(tempoIntegrationRequest(now.Add(-30 * time.Second)))
	if err != nil {
		t.Fatalf("marshal OTLP traces: %v", err)
	}
	postTempoOTLP(t, ctx, otlpEndpoint, "organization-1", payload)

	reader, err := NewTempoReader(queryEndpoint, 5*time.Second)
	if err != nil {
		t.Fatalf("create Tempo reader: %v", err)
	}
	query := biz.Query{
		From: now.Add(-2 * time.Minute), To: now.Add(time.Second), Limit: 10,
		ProjectID: "project-1", ApplicationID: "application-1", EnvironmentID: "production", DeploymentID: "deployment-1",
	}
	var result biz.SearchResult
	deadline := time.Now().Add(15 * time.Second)
	for {
		result, err = reader.Search(ctx, "organization-1", query)
		if err == nil && result.Status == biz.StatusAvailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("search real Tempo = %+v/%v", result, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	const traceID = "1123456789abcdef0123456789abcdef"
	if len(result.Traces) != 1 || result.Traces[0].TraceID != traceID || result.Traces[0].ProjectID != "project-1" ||
		result.Traces[0].RootServiceName != "application-1" || result.Traces[0].RootSpanName != "GET /orders" {
		t.Fatalf("real Tempo search = %+v", result)
	}
	detail, err := reader.Get(ctx, "organization-1", biz.DetailQuery{
		From: query.From, To: query.To, ProjectID: "project-1", TraceID: traceID,
	})
	if err != nil || len(detail.Spans) != 1 {
		t.Fatalf("real Tempo detail = %+v/%v", detail, err)
	}
	span := detail.Spans[0]
	if span.ApplicationID != "application-1" || span.EnvironmentID != "production" || span.ManagedHostID != "host-1" ||
		span.RuntimeTargetID != "target-1" || span.InstanceID != "instance-1" || span.ReleaseID != "release-1" ||
		span.DeploymentID != "deployment-1" || span.Name != "GET /orders" || span.Attributes["http.route"] != "/orders" {
		t.Fatalf("real Tempo span = %+v", span)
	}
	foreign, err := reader.Search(ctx, "organization-1", biz.Query{
		From: query.From, To: query.To, Limit: 10, ProjectID: "project-2",
	})
	if err != nil || foreign.Status != biz.StatusNoData {
		t.Fatalf("cross-project Tempo search = %+v/%v", foreign, err)
	}
	_, err = reader.Get(ctx, "organization-1", biz.DetailQuery{
		From: query.From, To: query.To, ProjectID: "project-2", TraceID: traceID,
	})
	if !errors.Is(err, biz.ErrInvalidResult) {
		t.Fatalf("cross-project Tempo detail error = %v", err)
	}
}

func postTempoOTLP(t *testing.T, ctx context.Context, endpoint, organizationID string, payload []byte) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/traces", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create Tempo OTLP request: %v", err)
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("X-Scope-OrgID", organizationID)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("post Tempo OTLP traces: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("post Tempo OTLP traces status = %s", response.Status)
	}
}

func tempoIntegrationRequest(at time.Time) *collectortracev1.ExportTraceServiceRequest {
	resourceAttributes := map[string]string{
		"owndock.organization.id": "organization-1", "owndock.project.id": "project-1",
		"service.name": "application-1", "deployment.environment.name": "production",
		"owndock.release.id": "release-1", "owndock.deployment.id": "deployment-1",
		"owndock.runtime_target.id": "target-1", "owndock.managed_host.id": "host-1",
		"service.instance.id": "instance-1", "container.id": "instance-1",
	}
	attributes := make([]*commonv1.KeyValue, 0, len(resourceAttributes))
	for key, value := range resourceAttributes {
		attributes = append(attributes, tempoStringAttribute(key, value))
	}
	span := &tracev1.Span{
		TraceId: []byte{0x11, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		SpanId:  []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, Name: "GET /orders", Kind: tracev1.Span_SPAN_KIND_SERVER,
		StartTimeUnixNano: uint64(at.UnixNano()), EndTimeUnixNano: uint64(at.Add(25 * time.Millisecond).UnixNano()),
		Attributes: []*commonv1.KeyValue{tempoStringAttribute("http.route", "/orders"), tempoStringAttribute("authorization", "drop-me")},
		Status:     &tracev1.Status{Code: tracev1.Status_STATUS_CODE_OK},
	}
	return &collectortracev1.ExportTraceServiceRequest{ResourceSpans: []*tracev1.ResourceSpans{{
		Resource: &resourcev1.Resource{Attributes: attributes}, ScopeSpans: []*tracev1.ScopeSpans{{Spans: []*tracev1.Span{span}}},
	}}}
}

func tempoStringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func TestTempoProviderIntegrationImageIsImmutable(t *testing.T) {
	if !strings.Contains(tempoProviderIntegrationImage, "@sha256:") || len(strings.Split(tempoProviderIntegrationImage, "@sha256:")[1]) != 64 {
		t.Fatalf("Tempo integration image is mutable: %s", tempoProviderIntegrationImage)
	}
	if strings.TrimSpace(tempoProviderIntegrationConfig) == "" {
		t.Fatal("Tempo integration config is empty")
	}
}
