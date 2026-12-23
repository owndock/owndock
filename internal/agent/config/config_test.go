package agentconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

func TestLoadCheckedInAgentConfig(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test file")
	}
	path := filepath.Join(
		filepath.Dir(file),
		"..",
		"..",
		"..",
		"configs",
		"agent.yaml",
	)
	config, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Control.MaxFrameBytes != 65536 ||
		config.Control.MaxConcurrentCommands != 4 ||
		len(config.Control.Capabilities) != 15 ||
		!capabilityEnabled(config.Control.Capabilities, agentprotocol.CapabilityDiagnosticRoute) ||
		config.Runtime.ResultCacheSize != 256 ||
		config.Runtime.CutoverWatermarkSize != 16384 ||
		!config.TelemetryDockerProxy.Enabled ||
		config.TelemetryDockerProxy.SocketPath != defaultTelemetryProxySocket ||
		!config.LogCollection.Enabled ||
		config.LogCollection.PollInterval != defaultLogPollInterval.String() ||
		config.LogCollection.InitialBackfill != "5m" ||
		config.LogCollection.BatchInterval != defaultLogBatchInterval.String() ||
		config.Ingress.Enabled || config.Ingress.FenceSize != 16384 ||
		!config.HostTerminal.Enabled ||
		config.HostTerminal.User != "owndock-agent" ||
		config.Control.CACertificateFile != "/etc/owndock/agent-ca.pem" ||
		config.Control.ClientCertificateFile != "/var/lib/owndock-agent/identity/agent-identity.pem" ||
		!config.CertificateRotation.Enabled ||
		config.Control.ClientCertificateFile != config.Control.ClientPrivateKeyFile {
		t.Fatalf("config = %#v", config)
	}
}

func TestMarshalYAMLValidatesGeneratedConfig(t *testing.T) {
	config, err := Load(checkedInAgentConfigPath(t))
	if err != nil {
		t.Fatal(err)
	}
	value, err := MarshalYAML(config)
	if err != nil || len(value) == 0 {
		t.Fatalf("marshal config = %q, %v", value, err)
	}
	if _, err := MarshalYAML(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid config error = %v", err)
	}
}

func TestLoadRejectsMissingPath(t *testing.T) {
	if _, err := Load("  "); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty path error = %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("loaded a missing config file")
	}
}

func TestValidateCapabilitiesUsesRuntimeRules(t *testing.T) {
	if err := ValidateCapabilities(baselineCapabilities()); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCapabilities([]string{"unsupported"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unsupported capability error = %v", err)
	}
}

func TestLoadRejectsRotationWithSplitCertificateAndKeyFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
runtime: {}
certificate_rotation:
  enabled: true
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("split rotation identity error = %v", err)
	}
}

func TestLoadRejectsHostTerminalCapabilityWithoutFixedLocalIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
  capabilities:
    - runtime.probe
    - terminal.host
runtime: {}
host_terminal:
  enabled: true
  user: ""
  shell: /bin/sh
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("host terminal identity error = %v", err)
	}
}

func TestLoadAppliesSafeDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
runtime: {}
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Control.BootIDFile != defaultBootIDFile ||
		len(config.Control.Capabilities) != len(baselineCapabilities()) ||
		!capabilityEnabled(
			config.Control.Capabilities,
			agentprotocol.CapabilityCutoverRelease,
		) || !capabilityEnabled(
		config.Control.Capabilities,
		agentprotocol.CapabilityRuntimeRemove,
	) ||
		config.Runtime.DockerSocket != defaultDockerSocket ||
		config.Runtime.StateDirectory != defaultStateDirectory ||
		config.Runtime.ResultCacheSize != defaultResultCacheSize ||
		config.Runtime.CutoverWatermarkSize !=
			defaultCutoverWatermarkSize ||
		config.TelemetryDockerProxy.Enabled ||
		config.TelemetryDockerProxy.SocketPath != defaultTelemetryProxySocket ||
		config.LogCollection.Enabled ||
		config.LogCollection.PollInterval != defaultLogPollInterval.String() ||
		config.LogCollection.InitialBackfill != defaultLogInitialBackfill.String() ||
		config.LogCollection.BatchInterval != defaultLogBatchInterval.String() ||
		config.Ingress.Enabled || config.Ingress.FenceSize != defaultIngressFenceSize ||
		config.Ingress.RequestTimeout != defaultIngressRequestTimeout.String() {
		t.Fatalf("defaults = %#v", config)
	}
	config.TelemetryDockerProxy = TelemetryDockerProxy{}
	config.LogCollection = LogCollection{}
	if err := config.Validate(); err != nil {
		t.Fatalf("pre-telemetry disabled configuration became invalid: %v", err)
	}
}

func TestLoadRejectsUnsafeLogCollectionDurations(t *testing.T) {
	config, err := Load(checkedInAgentConfigPath(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"poll":     func(value *Config) { value.LogCollection.PollInterval = "500ms" },
		"backfill": func(value *Config) { value.LogCollection.InitialBackfill = "25h" },
		"batch":    func(value *Config) { value.LogCollection.BatchInterval = "99ms" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := config
			mutate(&candidate)
			if err := candidate.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}

func TestLoadRejectsTelemetryProxyOnAgentRuntimeSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
runtime:
  docker_socket: /var/run/docker.sock
telemetry_docker_proxy:
  enabled: true
  socket_path: /var/run/docker.sock
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("shared Docker socket error = %v", err)
	}
}

func TestLoadRejectsPartialInventoryCapabilities(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
  capabilities:
    - runtime.probe
    - runtime.inventory.prepare
runtime: {}
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("partial inventory capabilities error = %v", err)
	}
}

func TestLoadRequiresIngressCapabilityAndGatewayTogether(t *testing.T) {
	base := `
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
  capabilities:
    - runtime.probe
    - ingress.prepare
    - ingress.commit
    - ingress.abort
runtime: {}
ingress:
  enabled: %s
`
	for _, enabled := range []string{"false", "true"} {
		path := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(path, []byte(fmt.Sprintf(base, enabled)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if enabled == "false" && !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("disabled ingress with capability error = %v", err)
		}
		if enabled == "true" && err != nil {
			t.Fatalf("enabled ingress error = %v", err)
		}
	}
	partial := strings.Replace(base, "    - ingress.commit\n    - ingress.abort\n", "", 1)
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(partial, "false")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("partial ingress capability set error = %v", err)
	}
}

func TestLoadRejectsTerminalCapabilityWithSmallFrames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: https://control.example.com:8443/api/v1/agent/connect
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: /etc/owndock/agent-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
  max_frame_bytes: 32768
  capabilities:
    - runtime.probe
    - terminal.container
runtime: {}
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("terminal frame limit error = %v", err)
	}
}

func TestLoadRejectsInsecureControlURLAndPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	value := []byte(`
control:
  endpoint: http://control.example.com/api/v1/agent/connect?token=secret
  organization_id: organization-1
  managed_host_id: host-1
  identity_id: identity-1
  instance_id: instance-1
  ca_certificate_file: relative-ca.pem
  client_certificate_file: /etc/owndock/agent.pem
  client_private_key_file: /etc/owndock/agent-key.pem
runtime: {}
`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v", err)
	}
}

func TestReadBootIDUsesBoundedRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot-id")
	if err := os.WriteFile(path, []byte("boot-id-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := ReadBootID(path)
	if err != nil {
		t.Fatal(err)
	}
	if value != "boot-id-1" {
		t.Fatalf("boot ID = %q", value)
	}
	if err := os.WriteFile(path, make([]byte, 257), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBootID(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v", err)
	}
}

func checkedInAgentConfigPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "configs", "agent.yaml")
}
