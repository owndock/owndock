package architecture

import (
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestObservabilityProviderIntegrationsStayLockedAndGated(t *testing.T) {
	root := repositoryRoot(t)
	var lock struct {
		Images map[string]struct {
			Reference string `yaml:"reference"`
		} `yaml:"images"`
	}
	if err := yaml.Unmarshal([]byte(readSupportFile(t, filepath.Join(root, "deploy", "observability-images.lock.yaml"))), &lock); err != nil {
		t.Fatalf("parse observability image lock: %v", err)
	}
	providers := []struct {
		name        string
		testPath    string
		testName    string
		environment string
		target      string
	}{
		{name: "prometheus", testPath: "internal/modules/monitoring/data/prometheus_integration_test.go", testName: "TestPrometheusProviderIntegration", environment: "OWNDOCK_RUN_PROMETHEUS_INTEGRATION", target: "test-prometheus-integration"},
		{name: "loki", testPath: "internal/modules/logs/data/loki_integration_test.go", testName: "TestLokiProviderIntegration", environment: "OWNDOCK_RUN_LOKI_INTEGRATION", target: "test-loki-integration"},
		{name: "tempo", testPath: "internal/modules/traces/data/tempo_integration_test.go", testName: "TestTempoProviderIntegration", environment: "OWNDOCK_RUN_TEMPO_INTEGRATION", target: "test-tempo-integration"},
	}
	makefile := readSupportFile(t, filepath.Join(root, "Makefile"))
	composite := makeTargetDefinition(t, makefile, "test-observability-providers")
	for _, provider := range providers {
		image := lock.Images[provider.name].Reference
		if image == "" {
			t.Fatalf("observability image lock is missing %s", provider.name)
		}
		testSource := readSupportFile(t, filepath.Join(root, filepath.FromSlash(provider.testPath)))
		for _, required := range []string{image, provider.testName, provider.environment, "@sha256:"} {
			if !strings.Contains(testSource, required) {
				t.Fatalf("%s does not bind real-provider test to %q", provider.testPath, required)
			}
		}
		target := makeTargetDefinition(t, makefile, provider.target)
		if !strings.Contains(target, provider.environment+"=1") || !strings.Contains(target, provider.testName) {
			t.Fatalf("Make target %s does not run its explicit provider integration", provider.target)
		}
		if !strings.Contains(composite, "$(MAKE) "+provider.target) {
			t.Fatalf("composite observability gate omits %s", provider.target)
		}
	}
	releaseCandidate := makeTargetDefinition(t, makefile, "test-release-candidate")
	if !strings.Contains(releaseCandidate, "$(MAKE) test-observability-providers") {
		t.Fatal("release candidate gate omits real observability providers")
	}
	workflow := readSupportFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"))
	for _, required := range []string{
		"  observability-providers:", "make test-observability-providers",
		"runner: ubuntu-24.04", "goarch: amd64", "machine: x86_64",
		"runner: ubuntu-24.04-arm", "goarch: arm64", "machine: aarch64",
	} {
		if !strings.Contains(workflow, required) {
			t.Fatalf("CI observability provider gate is missing %q", required)
		}
	}
}

func makeTargetDefinition(t *testing.T, makefile, target string) string {
	t.Helper()
	marker := target + ":"
	start := strings.Index(makefile, marker)
	if start < 0 || start > 0 && makefile[start-1] != '\n' {
		t.Fatalf("Make target %s is missing", target)
	}
	rest := makefile[start:]
	if end := strings.Index(rest, "\n\n"); end >= 0 {
		return rest[:end]
	}
	return rest
}
