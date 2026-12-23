package agenttelemetry

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	containertypes "github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	collectorlogsv1 "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

const testContainerID = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"

type fakeDockerLogEngine struct {
	list          client.ContainerListResult
	listOptions   client.ContainerListOptions
	inspection    client.ContainerInspectResult
	logValue      []byte
	logOptions    client.ContainerLogsOptions
	listErr       error
	inspectionErr error
	logsErr       error
}

func (e *fakeDockerLogEngine) ContainerList(
	_ context.Context,
	options client.ContainerListOptions,
) (client.ContainerListResult, error) {
	e.listOptions = options
	return e.list, e.listErr
}

func (e *fakeDockerLogEngine) ContainerInspect(
	_ context.Context,
	_ string,
	_ client.ContainerInspectOptions,
) (client.ContainerInspectResult, error) {
	return e.inspection, e.inspectionErr
}

func (e *fakeDockerLogEngine) ContainerLogs(
	_ context.Context,
	_ string,
	options client.ContainerLogsOptions,
) (client.ContainerLogsResult, error) {
	e.logOptions = options
	if e.logsErr != nil {
		return nil, e.logsErr
	}
	return io.NopCloser(bytes.NewReader(e.logValue)), nil
}

func (*fakeDockerLogEngine) Close() error { return nil }

type memoryLogExporter struct {
	container managedLogContainer
	records   []capturedLog
	err       error
}

func (e *memoryLogExporter) Export(
	_ context.Context,
	container managedLogContainer,
	records []capturedLog,
) error {
	e.container = container
	e.records = append(e.records, records...)
	return e.err
}

type memoryCursorStore struct {
	values map[string]time.Time
	err    error
}

func (s *memoryCursorStore) Get(id string) (time.Time, bool) {
	value, exists := s.values[id]
	return value, exists
}

func (s *memoryCursorStore) Advance(id string, value time.Time) error {
	if s.err != nil {
		return s.err
	}
	s.values[id] = value
	return nil
}

func TestDiscoverForcesAndVerifiesManagedIdentity(t *testing.T) {
	engine := &fakeDockerLogEngine{
		list:       client.ContainerListResult{Items: []containertypes.Summary{{ID: testContainerID}}},
		inspection: managedInspection(testContainerID, false),
	}
	tailer := testLogTailer(engine, &memoryLogExporter{}, &memoryCursorStore{values: map[string]time.Time{}})
	containers, err := tailer.discover(context.Background())
	if err != nil || len(containers) != 1 {
		t.Fatalf("discover = %#v, %v", containers, err)
	}
	labels := engine.listOptions.Filters["label"]
	if engine.listOptions.Limit != maximumManagedContainers+1 || engine.listOptions.All {
		t.Fatalf("list options = %#v", engine.listOptions)
	}
	for _, expected := range []string{
		runtimeidentity.OrganizationIDLabel + "=org-1",
		runtimeidentity.ManagedHostIDLabel + "=host-1",
	} {
		if !labels[expected] {
			t.Fatalf("forced filters = %#v", labels)
		}
	}
	if containers[0].attributes["owndock.project.id"] != "project-1" ||
		containers[0].attributes["container.id"] != testContainerID {
		t.Fatalf("container identity = %#v", containers[0])
	}

	bad := managedInspection(testContainerID, false)
	bad.Container.Config.Labels[runtimeidentity.ManagedHostIDLabel] = "host-2"
	engine.inspection = bad
	containers, err = tailer.discover(context.Background())
	if err != nil || len(containers) != 0 {
		t.Fatalf("cross-host discover = %#v, %v", containers, err)
	}
}

func TestTailContainerExportsRedactedMuxLogsAndAdvancesCursor(t *testing.T) {
	observed := time.Date(2026, 10, 2, 4, 5, 6, 123456789, time.UTC)
	engine := &fakeDockerLogEngine{logValue: muxFrame(2,
		[]byte(observed.Format(time.RFC3339Nano)+" password=hunter2\n"))}
	exporter := &memoryLogExporter{}
	cursors := &memoryCursorStore{values: map[string]time.Time{
		testContainerID: observed.Add(-time.Second),
	}}
	tailer := testLogTailer(engine, exporter, cursors)
	tailer.now = func() time.Time { return observed.Add(time.Minute) }
	container, err := tailer.managedContainer(testContainerID, managedInspection(testContainerID, false))
	if err != nil {
		t.Fatal(err)
	}
	err, fatal := tailer.tailContainer(context.Background(), container)
	if err != nil || fatal {
		t.Fatalf("tail = %v, fatal=%t", err, fatal)
	}
	if len(exporter.records) != 1 || exporter.records[0].stream != "stderr" ||
		strings.Contains(exporter.records[0].body, "hunter2") ||
		!strings.Contains(exporter.records[0].body, "[REDACTED]") {
		t.Fatalf("exported records = %#v", exporter.records)
	}
	if engine.logOptions.Since != observed.Add(-time.Second).Format(time.RFC3339Nano) ||
		!engine.logOptions.Follow || !engine.logOptions.Timestamps {
		t.Fatalf("log options = %#v", engine.logOptions)
	}
	if cursor := cursors.values[testContainerID]; !cursor.Equal(observed) {
		t.Fatalf("cursor = %s", cursor)
	}
}

func TestTailContainerTreatsCursorPersistenceFailureAsFatal(t *testing.T) {
	observed := time.Now().UTC().Truncate(time.Nanosecond)
	engine := &fakeDockerLogEngine{logValue: muxFrame(1,
		[]byte(observed.Format(time.RFC3339Nano)+" hello\n"))}
	cursors := &memoryCursorStore{values: map[string]time.Time{}, err: errors.New("disk full")}
	tailer := testLogTailer(engine, &memoryLogExporter{}, cursors)
	container, _ := tailer.managedContainer(testContainerID, managedInspection(testContainerID, false))
	err, fatal := tailer.tailContainer(context.Background(), container)
	if err == nil || !fatal || !strings.Contains(err.Error(), "persist Agent log cursor") {
		t.Fatalf("tail = %v, fatal=%t", err, fatal)
	}
}

func TestParseDockerLogStreamBoundsOversizedTTYLine(t *testing.T) {
	timestamp := time.Now().UTC()
	value := timestamp.Format(time.RFC3339Nano) + " " + strings.Repeat("x", maximumLogBodyBytes+1024) + "\n"
	output := make(chan capturedLog, 1)
	if err := parseDockerLogStream(context.Background(), strings.NewReader(value), true, output); err != nil {
		t.Fatal(err)
	}
	record := <-output
	if record.stream != "stdout" || record.body != "[owndock: oversized container log line dropped]" ||
		!record.timestamp.Equal(timestamp) {
		t.Fatalf("record = %#v", record)
	}
}

func TestParseDockerLogStreamRejectsMalformedMuxFrame(t *testing.T) {
	value := muxFrame(3, []byte(time.Now().UTC().Format(time.RFC3339Nano)+" invalid\n"))
	if err := parseDockerLogStream(context.Background(), bytes.NewReader(value), false, make(chan capturedLog, 1)); err == nil {
		t.Fatal("malformed Docker stream was accepted")
	}
}

func testLogTailer(
	engine dockerLogEngine,
	exporter logExporter,
	cursors logCursorStore,
) *LogTailer {
	return newLogTailer(LogTailerConfig{
		DockerSocket: "/var/run/docker.sock", StateDirectory: "/var/lib/owndock-agent",
		ControlEndpoint: "https://control.example.test/api/v1/agent/connect",
		OrganizationID:  "org-1", ManagedHostID: "host-1",
		PollInterval: time.Second, InitialBackfill: 5 * time.Minute,
		BatchInterval: time.Millisecond,
	}, engine, exporter, cursors)
}

func managedInspection(id string, tty bool) client.ContainerInspectResult {
	return client.ContainerInspectResult{Container: containertypes.InspectResponse{
		ID:    id,
		State: &containertypes.State{Running: true},
		Config: &containertypes.Config{Tty: tty, Labels: map[string]string{
			runtimeidentity.OrganizationIDLabel:  "org-1",
			runtimeidentity.ProjectIDLabel:       "project-1",
			runtimeidentity.ApplicationIDLabel:   "application-1",
			runtimeidentity.EnvironmentIDLabel:   "environment-1",
			runtimeidentity.ReleaseIDLabel:       "release-1",
			runtimeidentity.DeploymentIDLabel:    "deployment-1",
			runtimeidentity.RuntimeTargetIDLabel: "target-1",
			runtimeidentity.ManagedHostIDLabel:   "host-1",
		}},
	}}
}

func muxFrame(stream byte, body []byte) []byte {
	value := make([]byte, 8+len(body))
	value[0] = stream
	binary.BigEndian.PutUint32(value[4:8], uint32(len(body)))
	copy(value[8:], body)
	return value
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func TestOTLPLogExporterUsesAgentEndpointAndExactIdentity(t *testing.T) {
	var request *http.Request
	var forwarded collectorlogsv1.ExportLogsServiceRequest
	doer := roundTripFunc(func(value *http.Request) (*http.Response, error) {
		request = value
		payload, err := io.ReadAll(value.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(payload, &forwarded); err != nil {
			t.Fatal(err)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{otlpProtobufContentType}},
			Body:       io.NopCloser(bytes.NewReader(nil)),
		}, nil
	})
	exporter, err := newOTLPLogExporter("https://control.example.test/api/v1/agent/connect", doer)
	if err != nil {
		t.Fatal(err)
	}
	container := managedLogContainer{id: testContainerID, attributes: map[string]string{}}
	for _, key := range resourceAttributeOrder {
		container.attributes[key] = "identity-1"
	}
	container.attributes["container.id"] = testContainerID
	container.attributes["service.instance.id"] = testContainerID
	when := time.Now().UTC()
	if err := exporter.Export(context.Background(), container, []capturedLog{{
		timestamp: when, body: "hello", stream: "stdout",
	}}); err != nil {
		t.Fatal(err)
	}
	if request.URL.String() != "https://control.example.test/api/v1/agent/logs" ||
		request.Header.Get("Content-Type") != otlpProtobufContentType ||
		request.Header.Get("Content-Encoding") != "identity" {
		t.Fatalf("request = %s %#v", request.URL, request.Header)
	}
	if len(forwarded.ResourceLogs) != 1 || len(forwarded.ResourceLogs[0].Resource.Attributes) != 10 ||
		len(forwarded.ResourceLogs[0].ScopeLogs[0].LogRecords) != 1 {
		t.Fatalf("OTLP resource logs = %d", len(forwarded.ResourceLogs))
	}
	record := forwarded.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if record.TimeUnixNano != uint64(when.UnixNano()) ||
		record.Body.GetStringValue() != "hello" ||
		record.Attributes[0].Value.GetStringValue() != "stdout" {
		t.Fatalf("OTLP record = %#v", record)
	}
}
