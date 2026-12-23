package releasepackaging_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestVerifierBindsSignatureIdentityVersionAndArtifact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release verifier is a POSIX script")
	}
	directory := t.TempDir()
	version := "1.2.3"
	archiveName := "owndock-agent_" + version + "_linux_amd64.tar.gz"
	archive := filepath.Join(directory, archiveName)
	writeFile(t, archive, "release archive", 0o644)
	checksums := filepath.Join(directory, "SHA256SUMS")
	writeManifest(t, checksums, version, map[string]string{
		archiveName: "release archive",
		"owndock-agent_" + version + "_linux_arm64.tar.gz": "arm64 archive",
		"RELEASE.txt":                  "release metadata",
		"verify-owndock-agent-release": "verification script",
	})
	bundle := filepath.Join(directory, "SHA256SUMS.sigstore.json")
	writeFile(t, bundle, "signed bundle", 0o644)
	argumentLog := filepath.Join(directory, "cosign-arguments")
	cosign := filepath.Join(directory, "cosign")
	writeFile(t, cosign, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OWNDOCK_TEST_ARGUMENT_LOG\"\n", 0o755)

	output, err := runVerifier(t, version, archive, checksums, bundle, cosign, argumentLog)
	if err != nil {
		t.Fatalf("verify valid release: %v\n%s", err, output)
	}
	arguments := readFile(t, argumentLog)
	for _, expected := range []string{
		"verify-blob\n",
		"--offline\n",
		"--certificate-identity\nhttps://github.com/owndock/owndock/.github/workflows/release.yml@refs/tags/v1.2.3\n",
		"--certificate-oidc-issuer\nhttps://token.actions.githubusercontent.com\n",
	} {
		if !strings.Contains(arguments, expected) {
			t.Fatalf("cosign arguments are missing %q:\n%s", expected, arguments)
		}
	}
	if !strings.Contains(string(output), "Verified OwnDock Agent 1.2.3") {
		t.Fatalf("unexpected verifier output: %s", output)
	}
}

func TestVerifierRejectsTamperingWrongVersionAndBadSignature(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release verifier is a POSIX script")
	}
	for _, testCase := range []struct {
		name          string
		requested     string
		archiveName   string
		archiveBefore string
		archiveAfter  string
		cosignExit    string
	}{
		{
			name: "tampered artifact", requested: "2.0.0",
			archiveName:   "owndock-agent_2.0.0_linux_amd64.tar.gz",
			archiveBefore: "original", archiveAfter: "tampered", cosignExit: "0",
		},
		{
			name: "wrong version", requested: "2.0.1",
			archiveName:   "owndock-agent_2.0.0_linux_amd64.tar.gz",
			archiveBefore: "original", archiveAfter: "original", cosignExit: "0",
		},
		{
			name: "wrong signer", requested: "2.0.0",
			archiveName:   "owndock-agent_2.0.0_linux_amd64.tar.gz",
			archiveBefore: "original", archiveAfter: "original", cosignExit: "7",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			directory := t.TempDir()
			archive := filepath.Join(directory, testCase.archiveName)
			writeFile(t, archive, testCase.archiveBefore, 0o644)
			checksums := filepath.Join(directory, "SHA256SUMS")
			writeManifest(t, checksums, "2.0.0", map[string]string{
				"owndock-agent_2.0.0_linux_amd64.tar.gz": testCase.archiveBefore,
				"owndock-agent_2.0.0_linux_arm64.tar.gz": "arm64",
				"RELEASE.txt":                            "metadata",
				"verify-owndock-agent-release":           "script",
			})
			writeFile(t, archive, testCase.archiveAfter, 0o644)
			bundle := filepath.Join(directory, "SHA256SUMS.sigstore.json")
			writeFile(t, bundle, "bundle", 0o644)
			cosign := filepath.Join(directory, "cosign")
			writeFile(t, cosign, "#!/bin/sh\nexit "+testCase.cosignExit+"\n", 0o755)
			if output, err := runVerifier(t, testCase.requested, archive, checksums, bundle, cosign, ""); err == nil {
				t.Fatalf("invalid release unexpectedly passed:\n%s", output)
			}
		})
	}
}

func TestReleaseVerifiersRejectNonSemanticVersionsBeforeInputs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release verifiers are POSIX scripts")
	}
	root := repositoryRoot(t)
	verifiers := []struct {
		path string
		args func(string) []string
		want string
	}{
		{
			path: filepath.Join(root, "packaging/release/verify-agent-release"),
			args: func(version string) []string {
				return []string{version, "/missing/archive", "/missing/checksums", "/missing/bundle"}
			},
			want: "invalid version",
		},
		{
			path: filepath.Join(root, "packaging/release/verify-community-release"),
			args: func(version string) []string { return []string{version, "/missing/artifacts"} },
			want: "version must be SemVer",
		},
	}
	for _, verifier := range verifiers {
		for _, version := range []string{"1.2.3-01", "1.2.3-rc..1", "01.2.3"} {
			output, err := exec.Command("sh", append([]string{verifier.path}, verifier.args(version)...)...).CombinedOutput()
			if err == nil || !strings.Contains(string(output), verifier.want) {
				t.Errorf("%s accepted %q or failed too late: %v\n%s", verifier.path, version, err, output)
			}
		}
	}
}

func TestVerifierRejectsUnsafeChecksumManifest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release verifier is a POSIX script")
	}
	directory := t.TempDir()
	version := "3.0.0"
	archive := filepath.Join(directory, "owndock-agent_3.0.0_linux_amd64.tar.gz")
	writeFile(t, archive, "archive", 0o644)
	checksums := filepath.Join(directory, "SHA256SUMS")
	digest := strings.Repeat("a", 64)
	writeFile(t, checksums, digest+"  ../../unexpected\n", 0o644)
	bundle := filepath.Join(directory, "SHA256SUMS.sigstore.json")
	writeFile(t, bundle, "bundle", 0o644)
	cosign := filepath.Join(directory, "cosign")
	writeFile(t, cosign, "#!/bin/sh\nexit 0\n", 0o755)
	if output, err := runVerifier(t, version, archive, checksums, bundle, cosign, ""); err == nil {
		t.Fatalf("unsafe manifest unexpectedly passed:\n%s", output)
	}
}

func TestCommunityVerifierBindsReportsImagesAndReleaseIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release verifier is a POSIX script")
	}
	directory := t.TempDir()
	version := "1.2.3"
	files := map[string]string{
		"owndock-community_1.2.3.tar.gz":          "community archive",
		"CONTAINER_IMAGES.txt":                    communityImageManifest(),
		"COMMUNITY_COMPATIBILITY_amd64.txt":       communityReport(version, "amd64"),
		"COMMUNITY_COMPATIBILITY_arm64.txt":       communityReport(version, "arm64"),
		"generate-container-manifest":             "container manifest generator",
		"generate-community-package":              "community package generator",
		"generate-production-attachment-manifest": "production attachment manifest generator",
		"generate-production-evidence":            "production evidence generator",
		"generate-production-report":              "production report generator",
		"generate-release-checksums":              "community checksum generator",
		"verify-production-evidence":              "production evidence verifier",
		"verify-community-release": readFile(
			t, filepath.Join(repositoryRoot(t), "packaging/release/verify-community-release"),
		),
	}
	for name, value := range files {
		mode := os.FileMode(0o644)
		if name == "verify-community-release" || name == "generate-container-manifest" || name == "generate-community-package" ||
			name == "generate-production-report" ||
			name == "generate-production-attachment-manifest" || name == "generate-production-evidence" || name == "generate-release-checksums" {
			mode = 0o755
		}
		writeFile(t, filepath.Join(directory, name), value, mode)
	}
	var checksums strings.Builder
	for _, name := range []string{
		"owndock-community_1.2.3.tar.gz",
		"CONTAINER_IMAGES.txt",
		"COMMUNITY_COMPATIBILITY_amd64.txt",
		"COMMUNITY_COMPATIBILITY_arm64.txt",
		"generate-container-manifest",
		"generate-community-package",
		"generate-production-attachment-manifest",
		"generate-production-evidence",
		"generate-production-report",
		"generate-release-checksums",
		"verify-production-evidence",
		"verify-community-release",
	} {
		digest := sha256.Sum256([]byte(files[name]))
		checksums.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	writeFile(t, filepath.Join(directory, "COMMUNITY_SHA256SUMS"), checksums.String(), 0o644)
	writeFile(t, filepath.Join(directory, "COMMUNITY_SHA256SUMS.sigstore.json"), "bundle", 0o644)
	writeFile(t, filepath.Join(directory, "CONTAINER_IMAGES.sigstore.json"), "bundle", 0o644)
	argumentLog := filepath.Join(directory, "cosign-arguments")
	cosign := filepath.Join(directory, "cosign")
	writeFile(t, cosign, "#!/bin/sh\nprintf '%s\\n' \"$@\" >>\"$OWNDOCK_TEST_ARGUMENT_LOG\"\n", 0o755)

	run := func() ([]byte, error) {
		command := exec.Command("sh", filepath.Join(directory, "verify-community-release"), version, directory)
		command.Env = append(os.Environ(),
			"OWNDOCK_COSIGN_BINARY="+cosign,
			"OWNDOCK_TEST_ARGUMENT_LOG="+argumentLog,
		)
		return command.CombinedOutput()
	}
	if output, err := run(); err != nil {
		t.Fatalf("verify community release: %v: %s", err, output)
	}
	arguments := readFile(t, argumentLog)
	if strings.Count(arguments, "verify-blob\n") != 2 ||
		!strings.Contains(arguments,
			"--certificate-identity\nhttps://github.com/owndock/owndock/.github/workflows/release.yml@refs/tags/v1.2.3\n") {
		t.Fatalf("unexpected Cosign arguments:\n%s", arguments)
	}

	writeFile(t, filepath.Join(directory, "COMMUNITY_COMPATIBILITY_arm64.txt"),
		communityReport(version, "amd64"), 0o644)
	rewriteChecksumEntry(t, filepath.Join(directory, "COMMUNITY_SHA256SUMS"),
		"COMMUNITY_COMPATIBILITY_arm64.txt",
		readFile(t, filepath.Join(directory, "COMMUNITY_COMPATIBILITY_arm64.txt")))
	if output, err := run(); err == nil || !strings.Contains(string(output), "compatibility report is invalid") {
		t.Fatalf("tampered compatibility report passed: %s", output)
	}

	unsafeReport := communityReport(version, "arm64") + "unexpected_field=value\n"
	writeFile(t, filepath.Join(directory, "COMMUNITY_COMPATIBILITY_arm64.txt"), unsafeReport, 0o644)
	rewriteChecksumEntry(t, filepath.Join(directory, "COMMUNITY_SHA256SUMS"),
		"COMMUNITY_COMPATIBILITY_arm64.txt", unsafeReport)
	if output, err := run(); err == nil || !strings.Contains(string(output), "compatibility report is invalid") {
		t.Fatalf("compatibility report with an unknown field passed: %s", output)
	}

	invalidPrevious := strings.ReplaceAll(communityReport(version, "arm64"), "previous_tag=v1.2.2", "previous_tag=v1.2.3-01")
	invalidPrevious = strings.ReplaceAll(invalidPrevious, "previous_version=1.2.2", "previous_version=1.2.3-01")
	writeFile(t, filepath.Join(directory, "COMMUNITY_COMPATIBILITY_arm64.txt"), invalidPrevious, 0o644)
	rewriteChecksumEntry(t, filepath.Join(directory, "COMMUNITY_SHA256SUMS"),
		"COMMUNITY_COMPATIBILITY_arm64.txt", invalidPrevious)
	if output, err := run(); err == nil || !strings.Contains(string(output), "previous version is invalid") {
		t.Fatalf("compatibility report with invalid previous SemVer passed: %s", output)
	}
}

func TestCommunityArchiveIncludesOperationalStacks(t *testing.T) {
	workflow := readFile(t, filepath.Join(repositoryRoot(t), ".github/workflows/release.yml"))
	if !strings.Contains(workflow, "./internal/tools/communitypackage") ||
		!strings.Contains(workflow, "dist/generate-community-package") {
		t.Fatal("release workflow does not build and execute the community package generator")
	}
	archive := readFile(t, filepath.Join(repositoryRoot(t), "internal/tools/communitypackage/main.go"))
	requiredFiles := []string{
		"deploy/backup-community.sh",
		"deploy/buildkitd.toml",
		"deploy/check-mongodb-kernel.sh",
		"deploy/community-online",
		"deploy/community-ops.js",
		"deploy/community-platform.sh",
		"deploy/community-recovery.sh",
		"deploy/community-upload.sh",
		"deploy/community.agent.Caddyfile",
		"deploy/community.agent.compose.yaml",
		"deploy/community.build.yaml",
		"deploy/community.ca.compose.yaml",
		"deploy/community.config.yaml",
		"deploy/community.credentials.compose.yaml",
		"deploy/community.full.compose.yaml",
		"deploy/community.https.compose.yaml",
		"deploy/community.offsite.compose.yaml",
		"deploy/community.ops.compose.yaml",
		"deploy/communityctl",
		"deploy/empty-ca.crt",
		"deploy/generate-buildkit-certs.sh",
		"deploy/mongodb/init-replica-set.sh",
		"deploy/observability/community-prometheus.yaml",
		"deploy/observability/loki.yaml",
		"deploy/offsite-community.sh",
		"deploy/owndock-buildkit.apparmor",
		"deploy/package-community.sh",
		"deploy/preflight-community.sh",
		"deploy/prepare-community-secrets.sh",
		"deploy/registry/Caddyfile.community",
		"deploy/restore-community.sh",
		"docs/local-ops-validation.md",
		"deploy/community.compose.yaml",
		"deploy/observability.compose.yaml",
		"deploy/verify-observability-images.sh",
		"deploy/community.registry.config.yaml",
		"deploy/community.registry.override.yaml",
		"deploy/registry.compose.yaml",
		"deploy/registry-tls.compose.yaml",
		"deploy/registry-s3.compose.yaml",
		"deploy/registry-s3-static-credentials.compose.yaml",
		"deploy/registry-images.lock.yaml",
		"deploy/registry/Caddyfile",
		"deploy/registry/Caddyfile.production",
		"deploy/registry/config.yaml",
		"deploy/registry/config-s3.yaml",
		"deploy/prepare-registry-signing-key.sh",
		"deploy/prepare-registry-signing-rotation.sh",
		"deploy/verify-registry-images.sh",
		"docs/internal-registry.md",
		"docs/observability-acceptance.md",
		"docs/production-evidence.md",
	}
	for _, required := range requiredFiles {
		if info, err := os.Stat(filepath.Join(repositoryRoot(t), required)); err != nil || !info.Mode().IsRegular() {
			t.Errorf("community archive source %s is missing or not a regular file", required)
		}
		if !strings.Contains(archive, `"`+required+`"`) {
			t.Errorf("community archive is missing %s", required)
		}
	}
}

func TestPublishJobRestoresReleaseToolModes(t *testing.T) {
	workflow := readFile(t, filepath.Join(repositoryRoot(t), ".github/workflows/release.yml"))
	start := strings.Index(workflow, "- name: Restore fixed release-tool modes")
	if start < 0 {
		t.Fatal("publish workflow does not explicitly restore executable tool modes")
	}
	end := strings.Index(workflow[start+1:], "- name:")
	if end < 0 {
		t.Fatal("release-tool mode step has no bounded workflow block")
	}
	block := workflow[start : start+1+end]
	for _, tool := range []string{
		"generate-container-manifest",
		"generate-community-package",
		"generate-production-attachment-manifest",
		"generate-production-evidence",
		"generate-production-report",
		"generate-release-checksums",
		"verify-production-evidence",
		"verify-community-release",
		"verify-owndock-agent-release",
	} {
		if !strings.Contains(block, "dist/"+tool) {
			t.Errorf("publish workflow does not restore executable mode for %s", tool)
		}
	}
	if !strings.Contains(block, "chmod 0755") {
		t.Fatal("release-tool mode step does not use fixed executable permissions")
	}
}

func TestProductionEvidenceGeneratorIsSignedReleaseArtifact(t *testing.T) {
	workflow := readFile(t, filepath.Join(repositoryRoot(t), ".github/workflows/release.yml"))
	for _, expected := range []string{
		"go build -trimpath -o dist/generate-production-evidence",
		"./internal/tools/productionevidence",
		"dist/generate-production-evidence",
	} {
		if !strings.Contains(workflow, expected) {
			t.Errorf("release workflow is missing %q", expected)
		}
	}
	compatibility := readFile(t, filepath.Join(repositoryRoot(t), ".github/workflows/community-release-compatibility.yml"))
	if strings.Count(compatibility, "--pattern generate-production-evidence") != 2 {
		t.Fatal("community compatibility workflow must fetch the current and previous signed production evidence generator")
	}
}

func communityImageManifest() string {
	images := []string{
		"ghcr.io/owndock/owndock",
		"ghcr.io/owndock/owndock-build-worker",
		"ghcr.io/owndock/owndock-egress-gateway",
		"ghcr.io/owndock/owndock-evidence-worker",
		"ghcr.io/owndock/owndock-vulnerability-db-updater",
	}
	var value strings.Builder
	for index, image := range images {
		value.WriteString(image + "@sha256:" + strings.Repeat(string(rune('a'+index)), 64) + "\n")
	}
	return value.String()
}

func communityReport(version, architecture string) string {
	machine := "x86_64"
	if architecture == "arm64" {
		machine = "aarch64"
	}
	digest := strings.Repeat("a", 64)
	return "schema=owndock-community-compatibility-v2\n" +
		"result=passed\ncurrent_tag=v" + version + "\ncurrent_version=" + version +
		"\ncurrent_commit=" + strings.Repeat("b", 40) + "\narchitecture=" + architecture +
		"\nmachine=" + machine + "\nkernel=6.8.0-test\noperating_system=ubuntu\n" +
		"operating_system_version=24.04\nsystemd=true\ncgroup_v2=true\n" +
		"docker_engine=29.6.1\ndocker_api=1.55\ndocker_architecture=" + machine +
		"\ndocker_cgroup=2\ndocker_storage=overlay2\nworkspace_filesystem=ext4\n" +
		"previous_tag=v1.2.2\nprevious_version=1.2.2\nprevious_image=ghcr.io/owndock/owndock@sha256:" + digest +
		"\ncurrent_image=ghcr.io/owndock/owndock@sha256:" + digest + "\n"
}

func runVerifier(
	t *testing.T,
	version, archive, checksums, bundle, cosign, argumentLog string,
) ([]byte, error) {
	t.Helper()
	script := filepath.Join(repositoryRoot(t), "packaging/release/verify-agent-release")
	command := exec.Command("sh", script, version, archive, checksums, bundle)
	command.Env = append(
		os.Environ(),
		"OWNDOCK_COSIGN_BINARY="+cosign,
		"OWNDOCK_TEST_ARGUMENT_LOG="+argumentLog,
	)
	return command.CombinedOutput()
}

func writeManifest(t *testing.T, path, version string, files map[string]string) {
	t.Helper()
	ordered := []string{
		"RELEASE.txt",
		"owndock-agent_" + version + "_linux_amd64.tar.gz",
		"owndock-agent_" + version + "_linux_arm64.tar.gz",
		"verify-owndock-agent-release",
	}
	var value strings.Builder
	for _, name := range ordered {
		digest := sha256.Sum256([]byte(files[name]))
		value.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	writeFile(t, path, value.String(), 0o644)
}

func rewriteChecksumEntry(t *testing.T, path, name, value string) {
	t.Helper()
	digest := sha256.Sum256([]byte(value))
	replacement := hex.EncodeToString(digest[:]) + "  " + name
	lines := strings.Split(strings.TrimSuffix(readFile(t, path), "\n"), "\n")
	found := false
	for index, line := range lines {
		if strings.HasSuffix(line, "  "+name) {
			lines[index] = replacement
			found = true
		}
	}
	if !found {
		t.Fatalf("checksum entry %s is missing", name)
	}
	writeFile(t, path, strings.Join(lines, "\n")+"\n", 0o644)
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "../.."))
}

func writeFile(t *testing.T, path, value string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}
