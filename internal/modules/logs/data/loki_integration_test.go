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
	"github.com/owndock/owndock/internal/modules/logs/biz"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	collectorlogsv1 "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const lokiProviderIntegrationImage = "docker.io/grafana/loki:3.7.8@sha256:1107dd5274e0ada47e42472b7a7e71f3b2a2fe878878108f3e2f9e51528f0193"

const lokiProviderIntegrationConfig = `auth_enabled: true
server:
  http_listen_port: 3100
common:
  path_prefix: /tmp/loki
  storage:
    filesystem:
      chunks_directory: /tmp/loki/chunks
      rules_directory: /tmp/loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: 2024-04-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
limits_config:
  allow_structured_metadata: true
  retention_period: 1h
  otlp_config:
    resource_attributes:
      ignore_defaults: true
      attributes_config:
        - action: index_label
          attributes:
            - owndock.project.id
            - service.name
            - deployment.environment.name
        - action: structured_metadata
          regex: .*
    scope_attributes:
      - action: drop
        regex: .*
    log_attributes:
      - action: structured_metadata
        regex: .*
compactor:
  working_directory: /tmp/loki/compactor
  retention_enabled: true
  delete_request_store: filesystem
analytics:
  reporting_enabled: false
`

func TestLokiProviderIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_LOKI_INTEGRATION") != "1" {
		t.Skip("set OWNDOCK_RUN_LOKI_INTEGRATION=1 to run the pinned Loki provider integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const port = "3100/tcp"
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        lokiProviderIntegrationImage,
			ExposedPorts: []string{port},
			Cmd:          []string{"-config.file=/etc/loki/loki.yaml"},
			Files: []testcontainers.ContainerFile{{
				Reader: strings.NewReader(lokiProviderIntegrationConfig), ContainerFilePath: "/etc/loki/loki.yaml", FileMode: 0o444,
			}},
			WaitingFor: wait.ForHTTP("/ready").WithPort(port).WithStartupTimeout(45 * time.Second),
			HostConfigModifier: func(config *containertypes.HostConfig) {
				config.PortBindings = networktypes.PortMap{
					networktypes.MustParsePort(port): {{HostIP: netip.MustParseAddr("127.0.0.1")}},
				}
			},
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start pinned Loki: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		if err := container.Terminate(cleanupContext, testcontainers.StopContext(cleanupContext), testcontainers.StopTimeout(5*time.Second)); err != nil {
			t.Errorf("terminate pinned Loki: %v", err)
		}
	})
	endpoint, err := container.Endpoint(ctx, "http")
	if err != nil {
		t.Fatalf("resolve Loki endpoint: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	payload, err := proto.Marshal(lokiIntegrationRequest(now.Add(-30 * time.Second)))
	if err != nil {
		t.Fatalf("marshal OTLP logs: %v", err)
	}
	postLokiOTLP(t, ctx, endpoint, "organization-1", payload)

	reader, err := NewLokiReader(endpoint, 5*time.Second)
	if err != nil {
		t.Fatalf("create Loki reader: %v", err)
	}
	query := biz.Query{
		From: now.Add(-2 * time.Minute), To: now.Add(time.Second), Limit: 10,
		ProjectID: "project-1", ApplicationID: "application-1", EnvironmentID: "production",
		ManagedHostID: "host-1", RuntimeTargetID: "target-1", InstanceID: "instance-1",
		DeploymentID: "deployment-1", TraceID: "0123456789abcdef0123456789abcdef", Level: "ERROR",
		Text: "integration-event",
	}
	var result biz.Result
	deadline := time.Now().Add(10 * time.Second)
	for {
		result, err = reader.Query(ctx, "organization-1", []string{"project-1"}, query)
		if err == nil && result.Status == biz.StatusAvailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("query real Loki = %+v/%v", result, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(result.Events) != 1 {
		t.Fatalf("real Loki events = %+v", result.Events)
	}
	event := result.Events[0]
	if event.ProjectID != "project-1" || event.ApplicationID != "application-1" || event.EnvironmentID != "production" ||
		event.ManagedHostID != "host-1" || event.RuntimeTargetID != "target-1" || event.InstanceID != "instance-1" ||
		event.ReleaseID != "release-1" || event.DeploymentID != "deployment-1" || event.TraceID != query.TraceID ||
		event.Message != "integration-event" || event.Level != "ERROR" {
		t.Fatalf("real Loki event = %+v", event)
	}
	if _, exposed := event.Fields["authorization"]; exposed {
		t.Fatalf("real Loki event exposed a forbidden field: %+v", event.Fields)
	}
	foreign, err := reader.Query(ctx, "organization-1", []string{"project-2"}, biz.Query{
		From: query.From, To: query.To, Limit: 10, ProjectID: "project-2",
	})
	if err != nil || foreign.Status != biz.StatusNoData {
		t.Fatalf("cross-project Loki query = %+v/%v", foreign, err)
	}
}

func postLokiOTLP(t *testing.T, ctx context.Context, endpoint, organizationID string, payload []byte) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/otlp/v1/logs", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create Loki OTLP request: %v", err)
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("X-Scope-OrgID", organizationID)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("post Loki OTLP logs: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("post Loki OTLP logs status = %s", response.Status)
	}
}

func lokiIntegrationRequest(at time.Time) *collectorlogsv1.ExportLogsServiceRequest {
	resourceAttributes := map[string]string{
		"owndock.organization.id": "organization-1", "owndock.project.id": "project-1",
		"service.name": "application-1", "deployment.environment.name": "production",
		"owndock.release.id": "release-1", "owndock.deployment.id": "deployment-1",
		"owndock.runtime_target.id": "target-1", "owndock.managed_host.id": "host-1",
		"service.instance.id": "instance-1", "container.id": "container-1",
	}
	attributes := make([]*commonv1.KeyValue, 0, len(resourceAttributes))
	for key, value := range resourceAttributes {
		attributes = append(attributes, lokiStringAttribute(key, value))
	}
	record := &logsv1.LogRecord{
		TimeUnixNano: uint64(at.UnixNano()), SeverityText: "ERROR",
		Body:    &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: "integration-event"}},
		TraceId: []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		SpanId:  []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		Attributes: []*commonv1.KeyValue{
			lokiStringAttribute("http_status_code", "503"), lokiStringAttribute("authorization", "drop-me"),
		},
	}
	return &collectorlogsv1.ExportLogsServiceRequest{ResourceLogs: []*logsv1.ResourceLogs{{
		Resource: &resourcev1.Resource{Attributes: attributes}, ScopeLogs: []*logsv1.ScopeLogs{{LogRecords: []*logsv1.LogRecord{record}}},
	}}}
}

func lokiStringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}

func TestLokiProviderIntegrationImageIsImmutable(t *testing.T) {
	if !strings.Contains(lokiProviderIntegrationImage, "@sha256:") || len(strings.Split(lokiProviderIntegrationImage, "@sha256:")[1]) != 64 {
		t.Fatalf("Loki integration image is mutable: %s", lokiProviderIntegrationImage)
	}
	if strings.TrimSpace(lokiProviderIntegrationConfig) == "" {
		t.Fatal("Loki integration config is empty")
	}
}
