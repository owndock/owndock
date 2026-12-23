package deploy

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type observabilityImageLock struct {
	Schema     string `yaml:"schema"`
	ReviewedAt string `yaml:"reviewed_at"`
	Images     map[string]struct {
		Version   string   `yaml:"version"`
		Reference string   `yaml:"reference"`
		Platforms []string `yaml:"platforms"`
	} `yaml:"images"`
}

func TestCommunityObservabilityOverlayIsPrivateAndPinned(t *testing.T) {
	files := []string{"observability.compose.yaml", "community.observability.config.yaml", "observability-images.lock.yaml", "observability/loki.yaml", "observability/prometheus.yaml", "observability/tempo.yaml"}
	contents := make(map[string]string, len(files))
	for _, name := range files {
		value, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var document any
		if err := yaml.Unmarshal(value, &document); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		contents[name] = string(value)
	}
	compose := contents["observability.compose.yaml"]
	for _, required := range []string{"OWNDOCK_LOKI_IMAGE", "OWNDOCK_PROMETHEUS_IMAGE", "OWNDOCK_TEMPO_IMAGE", "OWNDOCK_LOGS_RETENTION", "OWNDOCK_METRICS_RETENTION", "OWNDOCK_TRACES_RETENTION", "observability-volume-init", "condition: service_completed_successfully", "chown 10001:10001 /var/lib/loki /var/lib/tempo", "chown 65534:65534 /var/lib/prometheus", "cap_add:", "- CHOWN", "config.expand-env=true", "read_only: true", "- data", "loki-data", "prometheus-data", "tempo-data", "--web.enable-otlp-receiver", "-config.verify=true"} {
		if !strings.Contains(compose, required) {
			t.Fatalf("observability compose is missing %q", required)
		}
	}
	if strings.Contains(compose, "ports:") || strings.Contains(strings.ToLower(compose), "latest") {
		t.Fatal("observability services must not publish a host port or use a floating image tag")
	}
	var lock observabilityImageLock
	if err := yaml.Unmarshal([]byte(contents["observability-images.lock.yaml"]), &lock); err != nil {
		t.Fatalf("parse observability image lock: %v", err)
	}
	if lock.Schema != "owndock-observability-image-lock-v1" ||
		!regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}$`).MatchString(lock.ReviewedAt) {
		t.Fatalf("invalid observability image lock metadata: %+v", lock)
	}
	expectedVariables := map[string]string{
		"loki":       "OWNDOCK_LOKI_IMAGE",
		"prometheus": "OWNDOCK_PROMETHEUS_IMAGE",
		"tempo":      "OWNDOCK_TEMPO_IMAGE",
	}
	immutableReference := regexp.MustCompile(`^docker\.io/[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	if len(lock.Images) != 4 {
		t.Fatalf("observability image lock contains %d images, want 4", len(lock.Images))
	}
	for name, image := range lock.Images {
		if image.Version == "" || !immutableReference.MatchString(image.Reference) ||
			!slices.Contains(image.Platforms, "linux/amd64") ||
			!slices.Contains(image.Platforms, "linux/arm64") {
			t.Fatalf("invalid locked %s image: %+v", name, image)
		}
		if variable, included := expectedVariables[name]; included &&
			!strings.Contains(compose, "${"+variable+":-"+image.Reference+"}") {
			t.Fatalf("observability compose does not use the locked %s image", name)
		}
	}
	config := contents["community.observability.config.yaml"]
	if !strings.Contains(config, "enabled: true") || !strings.Contains(config, "endpoint: http://loki:3100") {
		t.Fatal("observability server config does not enable the private Loki origin")
	}
	if !strings.Contains(config, "endpoint: http://prometheus:9090") {
		t.Fatal("observability server config does not enable the private Prometheus origin")
	}
	if !strings.Contains(config, "endpoint: http://tempo:3200") || !strings.Contains(config, "endpoint: tempo:4318") {
		t.Fatal("observability server config does not enable the private Tempo query and OTLP origins")
	}
	for _, required := range []string{"retention_env: OWNDOCK_LOGS_RETENTION", "retention_env: OWNDOCK_METRICS_RETENTION", "retention_env: OWNDOCK_TRACES_RETENTION"} {
		if !strings.Contains(config, required) {
			t.Fatalf("observability server config is missing %q", required)
		}
	}
	loki := contents["observability/loki.yaml"]
	for _, required := range []string{
		"auth_enabled: true", "allow_structured_metadata: true", "ignore_defaults: true",
		"owndock.project.id", "service.name", "deployment.environment.name", "retention_enabled: true",
	} {
		if !strings.Contains(loki, required) {
			t.Fatalf("Loki config is missing %q", required)
		}
	}
	prometheus := contents["observability/prometheus.yaml"]
	for _, required := range []string{
		"UnderscoreEscapingWithoutSuffixes", "owndock.organization.id", "owndock.project.id",
		"owndock.managed_host.id", "service.instance.id", "out_of_order_time_window: 30m",
	} {
		if !strings.Contains(prometheus, required) {
			t.Fatalf("Prometheus config is missing %q", required)
		}
	}
	tempo := contents["observability/tempo.yaml"]
	for _, required := range []string{"auth_enabled: true", "endpoint: 0.0.0.0:4318", "block_retention: ${OWNDOCK_TRACES_RETENTION}", "backend: local", "reporting_enabled: false"} {
		if !strings.Contains(tempo, required) {
			t.Fatalf("Tempo config is missing %q", required)
		}
	}
}

func TestProductionObservabilityS3OverlayUsesSecretFilesAndTLS(t *testing.T) {
	files := []string{
		"observability-s3.compose.yaml",
		"observability-s3-static-credentials.compose.yaml",
		"observability/loki-s3.yaml",
		"observability/tempo-s3.yaml",
	}
	contents := make(map[string]string, len(files))
	for _, name := range files {
		value, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var document any
		if err := yaml.Unmarshal(value, &document); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		contents[name] = string(value)
	}
	compose := contents["observability-s3.compose.yaml"]
	for _, required := range []string{
		"config.expand-env=true", "AWS_EC2_METADATA_DISABLED", "OWNDOCK_S3_ENDPOINT",
		"OWNDOCK_S3_REGION", "OWNDOCK_LOKI_S3_BUCKET", "OWNDOCK_TEMPO_S3_BUCKET",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("S3 compose overlay is missing %q", required)
		}
	}
	staticCredentials := contents["observability-s3-static-credentials.compose.yaml"]
	for _, required := range []string{
		"AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED: \"true\"",
		"loki_aws_credentials", "tempo_aws_credentials", "OWNDOCK_LOKI_AWS_CREDENTIALS_PATH",
		"OWNDOCK_TEMPO_AWS_CREDENTIALS_PATH",
	} {
		if !strings.Contains(staticCredentials, required) {
			t.Fatalf("static S3 credential overlay is missing %q", required)
		}
	}
	combined := compose + staticCredentials + contents["observability/loki-s3.yaml"] + contents["observability/tempo-s3.yaml"]
	for _, forbidden := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "access_key_id:", "secret_access_key:",
		"access_key:", "secret_key:", "insecure: true", "tls_insecure_skip_verify: true",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("S3 deployment embeds or weakens credentials/TLS with %q", forbidden)
		}
	}
	loki := contents["observability/loki-s3.yaml"]
	for _, required := range []string{
		"object_store: s3", "delete_request_store: s3", "deletion_marker_object_store_prefix:",
		"type: SSE-S3", "insecure_skip_verify: false", "retention_period: ${OWNDOCK_LOGS_RETENTION}",
	} {
		if !strings.Contains(loki, required) {
			t.Fatalf("production Loki config is missing %q", required)
		}
	}
	tempo := contents["observability/tempo-s3.yaml"]
	for _, required := range []string{
		"backend: s3", "type: SSE-S3", "tls_insecure_skip_verify: false",
		"tls_min_version: VersionTLS13", "block_retention: ${OWNDOCK_TRACES_RETENTION}",
	} {
		if !strings.Contains(tempo, required) {
			t.Fatalf("production Tempo config is missing %q", required)
		}
	}
}
