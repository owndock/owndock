package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type registryImageLock struct {
	Schema     string `yaml:"schema"`
	ReviewedAt string `yaml:"reviewed_at"`
	Images     map[string]struct {
		Version   string   `yaml:"version"`
		Reference string   `yaml:"reference"`
		Platforms []string `yaml:"platforms"`
	} `yaml:"images"`
}

func TestInternalRegistryOverlayIsScopedHardenedAndPinned(t *testing.T) {
	files := []string{
		"registry.compose.yaml", "community.registry.config.yaml", "community.registry.override.yaml",
		"registry/config.yaml", "registry/config-s3.yaml", "registry-tls.compose.yaml", "registry-s3.compose.yaml",
		"registry-s3-static-credentials.compose.yaml", "registry-images.lock.yaml",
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

	var lock registryImageLock
	if err := yaml.Unmarshal([]byte(contents["registry-images.lock.yaml"]), &lock); err != nil {
		t.Fatalf("parse Registry image lock: %v", err)
	}
	if lock.Schema != "owndock-registry-image-lock-v1" ||
		!regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}$`).MatchString(lock.ReviewedAt) || len(lock.Images) != 2 {
		t.Fatalf("invalid Registry image lock metadata: %+v", lock)
	}
	immutableReference := regexp.MustCompile(`^docker\.io/[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	compose := contents["registry.compose.yaml"]
	for name, image := range lock.Images {
		if image.Version == "" || !immutableReference.MatchString(image.Reference) ||
			!slices.Contains(image.Platforms, "linux/amd64") || !slices.Contains(image.Platforms, "linux/arm64") {
			t.Fatalf("invalid locked %s image: %+v", name, image)
		}
		if !strings.Contains(compose, image.Reference) {
			t.Fatalf("Registry compose does not use locked %s image", name)
		}
	}
	for _, required := range []string{
		"127.0.0.1:5000", "read_only: true", "no-new-privileges:true", "cap_drop:", "- ALL",
		"REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE", "token-signing.crt", "http-secret", "registry-data",
		"notification-token", "OWNDOCK_REGISTRY_EVENT_TOKEN",
	} {
		if !strings.Contains(compose, required) {
			t.Fatalf("Registry compose is missing %q", required)
		}
	}
	if strings.Contains(strings.ToLower(compose), ":latest") {
		t.Fatal("Registry services must not use floating image tags")
	}
	tlsCompose := contents["registry-tls.compose.yaml"]
	for _, required := range []string{
		"OWNDOCK_REGISTRY_DOMAIN:?", "OWNDOCK_REGISTRY_TLS_DIRECTORY:?",
		"Caddyfile.production:/etc/caddy/Caddyfile:ro", "0.0.0.0:443}:5443",
		"REGISTRY_AUTH_TOKEN_REALM: https://", "/api/v1/registry/token",
	} {
		if !strings.Contains(tlsCompose, required) {
			t.Fatalf("Registry TLS compose override is missing %q", required)
		}
	}

	caddy, err := os.ReadFile("registry/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	edge := string(caddy)
	for _, required := range []string{"auto_https off", "admin off", "/api/v1/registry/token", "/api/v1/registry/events", ":5002", "header_up Authorization", "/v2/", "respond 404"} {
		if !strings.Contains(edge, required) {
			t.Fatalf("Registry edge config is missing %q", required)
		}
	}
	productionCaddy, err := os.ReadFile("registry/Caddyfile.production")
	if err != nil {
		t.Fatal(err)
	}
	productionEdge := string(productionCaddy)
	for _, required := range []string{
		":5443", "tls /run/owndock-registry-tls/tls.crt /run/owndock-registry-tls/tls.key",
		"protocols tls1.2 tls1.3", "@expected_host host {$OWNDOCK_REGISTRY_DOMAIN}",
		"/api/v1/registry/token", "/v2/", ":5002", "header_up Authorization",
	} {
		if !strings.Contains(productionEdge, required) {
			t.Fatalf("production Registry edge config is missing %q", required)
		}
	}
	if strings.Contains(productionEdge, "\n:5000 {") {
		t.Fatal("production Registry edge must not listen on the development HTTP port")
	}
	registryConfig := contents["registry/config.yaml"]
	if !strings.Contains(registryConfig, "delete:\n    enabled: false") ||
		!strings.Contains(registryConfig, "rootdirectory: /var/lib/registry") ||
		!strings.Contains(registryConfig, "owndock-artifact-inbox") ||
		!strings.Contains(registryConfig, "http://registry-edge:5002/api/v1/registry/events") ||
		strings.Contains(registryConfig, "Authorization:") ||
		!strings.Contains(registryConfig, "actions: [pull, delete, mount]") {
		t.Fatal("Registry storage must be persistent and deletion-disabled")
	}
	communityConfig := contents["community.registry.config.yaml"]
	for _, required := range []string{
		"internal_registry:", "enabled: true", "public_url: http://127.0.0.1:5000",
		"signing_certificate_file: /run/owndock-registry/token-signing.crt",
		"signing_private_key_file: /run/owndock-registry/token-signing.key",
		"notification_token_file: /run/owndock-registry/notification-token",
	} {
		if !strings.Contains(communityConfig, required) {
			t.Fatalf("community Registry config is missing %q", required)
		}
	}
	if !strings.Contains(contents["community.registry.override.yaml"], "OWNDOCK_REGISTRY_API_UPSTREAM: server:8000") {
		t.Fatal("community Registry edge is not wired to the private API service")
	}
	s3Config := contents["registry/config-s3.yaml"]
	for _, required := range []string{
		"s3:", "region: required-by-compose", "bucket: required-by-compose",
		"encrypt: true", "secure: true", "skipverify: false", "v4auth: true",
		"objectacl: private", "delete:\n    enabled: false", "owndock-artifact-inbox",
	} {
		if !strings.Contains(s3Config, required) {
			t.Fatalf("Registry S3 config is missing %q", required)
		}
	}
	for _, forbidden := range []string{"filesystem:", "accesskey:", "secretkey:"} {
		if strings.Contains(s3Config, forbidden) {
			t.Fatalf("Registry S3 config must not contain %q", forbidden)
		}
	}
	s3Compose := contents["registry-s3.compose.yaml"]
	for _, required := range []string{
		"config-s3.yaml:/etc/distribution/config.yml:ro",
		"OWNDOCK_REGISTRY_S3_REGION:?", "OWNDOCK_REGISTRY_S3_BUCKET:?",
		"REGISTRY_STORAGE_S3_ENCRYPT: \"true\"", "REGISTRY_STORAGE_S3_SECURE: \"true\"",
		"REGISTRY_STORAGE_S3_SKIPVERIFY: \"false\"", "REGISTRY_STORAGE_S3_OBJECTACL: private",
	} {
		if !strings.Contains(s3Compose, required) {
			t.Fatalf("Registry S3 compose override is missing %q", required)
		}
	}
	if strings.Contains(s3Compose, "ACCESSKEY") || strings.Contains(s3Compose, "SECRETKEY") {
		t.Fatal("workload-identity S3 override must not configure static credentials")
	}
	staticCredentials := contents["registry-s3-static-credentials.compose.yaml"]
	for _, required := range []string{
		"OWNDOCK_REGISTRY_S3_CREDENTIAL_DIRECTORY:?", "/run/owndock-registry-s3:ro",
		"access-key-id", "secret-access-key", "REGISTRY_STORAGE_S3_ACCESSKEY",
		"REGISTRY_STORAGE_S3_SECRETKEY", "unset access_key secret_key",
	} {
		if !strings.Contains(staticCredentials, required) {
			t.Fatalf("Registry static S3 credential override is missing %q", required)
		}
	}

	setup, err := os.Stat("prepare-registry-signing-key.sh")
	if err != nil {
		t.Fatal(err)
	}
	if setup.Mode().Perm()&0o111 == 0 {
		t.Fatal("Registry signing-material preparation script is not executable")
	}
	rotation, err := os.Stat("prepare-registry-signing-rotation.sh")
	if err != nil {
		t.Fatal(err)
	}
	if rotation.Mode().Perm()&0o111 == 0 {
		t.Fatal("Registry signing-key rotation preparation script is not executable")
	}
}

func TestRegistrySigningRotationCreatesOverlapBundleWithoutReplacingCurrentKey(t *testing.T) {
	root := t.TempDir()
	current, rotation := filepath.Join(root, "current"), filepath.Join(root, "rotation")
	prepare := exec.Command("sh", "prepare-registry-signing-key.sh", current)
	if output, err := prepare.CombinedOutput(); err != nil {
		t.Fatalf("prepare current Registry signing material: %v\n%s", err, output)
	}
	currentKeyBefore, err := os.ReadFile(filepath.Join(current, "token-signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	rotate := exec.Command("sh", "prepare-registry-signing-rotation.sh", current, rotation)
	if output, err := rotate.CombinedOutput(); err != nil {
		t.Fatalf("prepare Registry signing rotation: %v\n%s", err, output)
	}
	currentKeyAfter, err := os.ReadFile(filepath.Join(current, "token-signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(currentKeyAfter) != string(currentKeyBefore) {
		t.Fatal("rotation preparation modified the active Registry signing key")
	}
	bundle, err := os.ReadFile(filepath.Join(rotation, "token-root-bundle.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(bundle), "-----BEGIN CERTIFICATE-----") != 2 {
		t.Fatal("rotation trust bundle must contain current and next certificates")
	}
	certificateModulus, err := exec.Command("openssl", "x509", "-noout", "-modulus",
		"-in", filepath.Join(rotation, "token-signing-next.crt")).Output()
	if err != nil {
		t.Fatal(err)
	}
	privateKeyModulus, err := exec.Command("openssl", "rsa", "-noout", "-modulus",
		"-in", filepath.Join(rotation, "token-signing-next.key")).Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(certificateModulus) != string(privateKeyModulus) {
		t.Fatal("next Registry signing certificate and key do not match")
	}
	if output, err := exec.Command("sh", "prepare-registry-signing-rotation.sh", current, rotation).CombinedOutput(); err == nil {
		t.Fatalf("rotation preparation replaced existing material:\n%s", output)
	}
}
