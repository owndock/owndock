package agenttelemetry

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	containertypes "github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

const logTailerIntegrationImage = "nginx@sha256:1eff5a5f3fcf8431a0abb7eddf5471fec24e5e1905a2581aeacdb07a4479b92b"

type integrationLogExporter struct {
	mu      sync.Mutex
	records map[string][]capturedLog
	ready   chan struct{}
	once    sync.Once
}

func (e *integrationLogExporter) Export(
	_ context.Context,
	container managedLogContainer,
	records []capturedLog,
) error {
	e.mu.Lock()
	e.records[container.id] = append(e.records[container.id], records...)
	e.mu.Unlock()
	e.once.Do(func() { close(e.ready) })
	return nil
}

func TestLogTailerDockerIntegration(t *testing.T) {
	if os.Getenv("OWNDOCK_RUN_DOCKER_INTEGRATION") != "1" {
		t.Skip("set OWNDOCK_RUN_DOCKER_INTEGRATION=1 to run the Agent log tailer integration test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	management, err := client.New(client.WithHost("unix:///var/run/docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close()
	pull, err := management.ImagePull(ctx, logTailerIntegrationImage, client.ImagePullOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, pull); err != nil {
		_ = pull.Close()
		t.Fatal(err)
	}
	if err := pull.Close(); err != nil {
		t.Fatal(err)
	}

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	managedID := createLogIntegrationContainer(
		t, ctx, management, "owndock-log-managed-"+suffix, "host-1", "password=managed-secret",
	)
	decoyID := createLogIntegrationContainer(
		t, ctx, management, "owndock-log-decoy-"+suffix, "host-other", "password=decoy-secret",
	)
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanupCancel()
		cleanupClient, cleanupErr := client.New(client.WithHost("unix:///var/run/docker.sock"))
		if cleanupErr != nil {
			t.Errorf("create Docker cleanup client: %v", cleanupErr)
			return
		}
		defer cleanupClient.Close()
		for _, id := range []string{managedID, decoyID} {
			_, _ = cleanupClient.ContainerRemove(
				cleanupContext,
				id,
				client.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
			)
		}
	})

	engine, err := client.New(client.WithHost("unix:///var/run/docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	stateDirectory := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	cursors, err := newFileLogCursorStore(stateDirectory, 16)
	if err != nil {
		t.Fatal(err)
	}
	exporter := &integrationLogExporter{records: make(map[string][]capturedLog), ready: make(chan struct{})}
	tailer := newLogTailer(LogTailerConfig{
		DockerSocket: "/var/run/docker.sock", StateDirectory: stateDirectory,
		ControlEndpoint: "https://control.invalid/api/v1/agent/connect",
		OrganizationID:  "org-1", ManagedHostID: "host-1",
		PollInterval: time.Second, InitialBackfill: time.Minute,
		BatchInterval: 100 * time.Millisecond,
	}, engine, exporter, cursors)
	runContext, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- tailer.Run(runContext) }()
	select {
	case <-exporter.ready:
		stop()
	case <-ctx.Done():
		t.Fatal("Agent log tailer did not export the managed container log")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	exporter.mu.Lock()
	managedRecords := append([]capturedLog(nil), exporter.records[managedID]...)
	_, decoyExported := exporter.records[decoyID]
	exporter.mu.Unlock()
	if decoyExported || len(managedRecords) == 0 {
		t.Fatalf("managed records=%d decoy exported=%t", len(managedRecords), decoyExported)
	}
	found := false
	for _, record := range managedRecords {
		if strings.Contains(record.body, "managed-secret") || strings.Contains(record.body, "decoy-secret") {
			t.Fatalf("secret escaped Agent redaction: %q", record.body)
		}
		if strings.Contains(record.body, "[REDACTED]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("redacted managed record missing: %#v", managedRecords)
	}
	if cursor, exists := cursors.Get(managedID); !exists || cursor.IsZero() {
		t.Fatalf("managed cursor = %s, exists=%t", cursor, exists)
	}
	if _, exists := cursors.Get(decoyID); exists {
		t.Fatal("cross-host decoy received a durable log cursor")
	}
}

func createLogIntegrationContainer(
	t *testing.T,
	ctx context.Context,
	docker *client.Client,
	name, hostID, message string,
) string {
	t.Helper()
	created, err := docker.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name,
		Config: &containertypes.Config{
			Image: logTailerIntegrationImage,
			Cmd:   []string{"/bin/sh", "-c", "printf '%s\\n' \"$1\"; sleep 60", "owndock-log", message},
			Labels: map[string]string{
				runtimeidentity.OrganizationIDLabel:  "org-1",
				runtimeidentity.ProjectIDLabel:       "project-1",
				runtimeidentity.ApplicationIDLabel:   "application-1",
				runtimeidentity.EnvironmentIDLabel:   "environment-1",
				runtimeidentity.ReleaseIDLabel:       "release-1",
				runtimeidentity.DeploymentIDLabel:    "deployment-1",
				runtimeidentity.RuntimeTargetIDLabel: "target-1",
				runtimeidentity.ManagedHostIDLabel:   hostID,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := docker.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		_, _ = docker.ContainerRemove(context.Background(), created.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		t.Fatal(err)
	}
	return created.ID
}
