package agentpackaging_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCollectorPackageUsesMTLSAndTrustedOwnDockIdentity(t *testing.T) {
	repository := repositoryRoot(t)
	directory := filepath.Join(repository, "packaging", "agent")
	configBytes, err := os.ReadFile(filepath.Join(directory, "owndock-collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	composeBytes, err := os.ReadFile(filepath.Join(directory, "owndock-collector.compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{"collector config": configBytes, "collector compose": composeBytes} {
		var document any
		if err := yaml.Unmarshal(value, &document); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
	}
	config := string(configBytes)
	for _, required := range []string{
		"net.owndock.organization_id", "net.owndock.project_id", "net.owndock.application_id",
		"net.owndock.environment_id", "net.owndock.release_id", "net.owndock.deployment_id",
		"net.owndock.runtime_target_id", "net.owndock.managed_host_id", "service.instance.id",
		"docker_stats:", "container.cpu.utilization", "container.memory.usage.total",
		"container.network.io.usage.rx_bytes", "container.blockio.io_service_bytes_recursive",
		"metrics_endpoint:", "resource/owndock_metrics",
		"otlp/owndock_traces", "traces_endpoint:", "metrics/application:",
		"ca_file:", "cert_file:", "key_file:", "compression: none", "file_storage",
	} {
		if !strings.Contains(config, required) {
			t.Fatalf("collector config is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"X-Scope-OrgID", "receiver_creator", "docker_observer", "filelog/",
		"logs_endpoint:", "/var/lib/docker/containers", "OWNDOCK_AGENT_LOGS_ENDPOINT",
	} {
		if strings.Contains(config, forbidden) {
			t.Fatalf("collector config contains forbidden %q", forbidden)
		}
	}
	compose := string(composeBytes)
	for _, required := range []string{
		"OWNDOCK_OTEL_COLLECTOR_IMAGE", "read_only: true",
		"/run/owndock-agent/telemetry-docker.sock:/var/run/owndock-telemetry/docker.sock:ro",
		"no-new-privileges:true", "cap_drop:", "- ALL",
		"OWNDOCK_AGENT_TRACES_ENDPOINT",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("collector compose is missing %q", required)
		}
	}
	if strings.Contains(compose, "/var/run/docker.sock") {
		t.Fatal("collector compose must not mount the privileged Docker Engine socket")
	}
	if strings.Contains(compose, "/var/lib/docker/containers") {
		t.Fatal("collector compose must not mount the host-wide Docker log directory")
	}
	if strings.Count(config, "unix:///var/run/owndock-telemetry/docker.sock") != 1 {
		t.Fatal("Docker stats must use the Agent's filtered telemetry Docker socket")
	}
	lockBytes, err := os.ReadFile(filepath.Join(repository, "deploy", "observability-images.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Images map[string]struct {
			Reference string `yaml:"reference"`
		} `yaml:"images"`
	}
	if err := yaml.Unmarshal(lockBytes, &lock); err != nil {
		t.Fatalf("parse observability image lock: %v", err)
	}
	reference := lock.Images["otel_collector_contrib"].Reference
	if reference == "" || !strings.Contains(compose, "${OWNDOCK_OTEL_COLLECTOR_IMAGE:-"+reference+"}") {
		t.Fatal("collector compose does not use the reviewed Collector image lock")
	}
}
