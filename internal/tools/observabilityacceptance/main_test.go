package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateConfigRequiresHTTPSOutsideLoopback(t *testing.T) {
	base := config{BaseURL: "http://owndock.example", ProjectID: "project-1", Phase: "healthy", Duration: time.Second, Concurrency: 1, RequestTimeout: time.Second, MaximumP95: time.Second, MaximumError: 0.01, MinimumSamples: 1, MetadataFile: "metadata.json"}
	if _, err := validateConfig(base); err == nil {
		t.Fatal("insecure remote origin accepted")
	}
	base.BaseURL = "http://127.0.0.1:8000"
	if _, err := validateConfig(base); err != nil {
		t.Fatalf("loopback origin rejected: %v", err)
	}
	base.BaseURL = "https://user:secret@owndock.example"
	if _, err := validateConfig(base); err == nil {
		t.Fatal("origin credentials accepted")
	}
}

func TestReadMetadataBindsReviewedCandidateAndTopology(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "metadata.json")
	metadata := validMetadata()
	payload, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, digest, err := readMetadata(path)
	if err != nil || loaded.RunID != metadata.RunID || !sha256Pattern.MatchString(digest) {
		t.Fatalf("readMetadata() = %+v, %q, %v", loaded, digest, err)
	}
	metadata.ComponentImages["loki"] = "grafana/loki:latest"
	payload, _ = json.Marshal(metadata)
	invalidPath := filepath.Join(directory, "invalid.json")
	if err := os.WriteFile(invalidPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readMetadata(invalidPath); err == nil {
		t.Fatal("mutable component image accepted")
	}
}

func TestVerifyEvidenceSetRequiresMatchingThreePhaseRun(t *testing.T) {
	directory := t.TempDir()
	metadata := validMetadata()
	canonical, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	metadataDigest := "sha256:" + fmtSHA256(canonical)
	paths := make([]string, 0, 3)
	for _, phase := range []string{"healthy", "outage", "recovery"} {
		item := evidence{
			SchemaVersion: "1.1.0", GeneratedAt: time.Now().UTC(), BaseOrigin: "https://owndock.example",
			ProjectID: "project-1", Phase: phase, DurationMS: 60000, Concurrency: 8,
			MaximumP95MS: 2000, MaximumError: 0.01, MinimumSamples: 20,
			MetadataSHA256: metadataDigest, Metadata: metadata, Passed: true,
			Endpoints: map[string]endpointEvidence{
				"monitoring": {Requests: 20, Passed: true}, "logs": {Requests: 20, Passed: true},
				"traces": {Requests: 20, Passed: true}, "alerts": {Requests: 20, Passed: true},
			},
		}
		path := filepath.Join(directory, phase+".json")
		payload, marshalErr := json.Marshal(item)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	result, err := verifyEvidenceSet(paths)
	if err != nil || !result.Passed || len(result.Phases) != 3 || result.MetadataSHA256 != metadataDigest {
		t.Fatalf("verifyEvidenceSet() = %+v, %v", result, err)
	}
}

func TestReadTokenRejectsLoosePermissionsAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "token")
	if err := os.WriteFile(path, []byte("0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken(path); err == nil {
		t.Fatal("loosely permissioned token accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if token, err := readToken(path); err != nil || len(token) != 32 {
		t.Fatalf("valid token = %q, %v", token, err)
	}
	link := filepath.Join(directory, "token-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken(link); err == nil {
		t.Fatal("token symlink accepted")
	}
}

func TestPreflightValidatesRunAndRestoreInputsWithoutNetwork(t *testing.T) {
	directory := t.TempDir()
	metadataPath := filepath.Join(directory, "metadata.json")
	metadataPayload, _ := json.Marshal(validMetadata())
	if err := os.WriteFile(metadataPath, metadataPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(directory, "token")
	if err := os.WriteFile(tokenPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{BaseURL: "https://127.0.0.1:1", TokenFile: tokenPath, ProjectID: "project-1", Phase: "healthy",
		Duration: time.Second, Concurrency: 1, RequestTimeout: time.Second, MaximumP95: time.Second,
		MaximumError: 0.01, MinimumSamples: 1, MetadataFile: metadataPath, Output: filepath.Join(directory, "evidence.json")}
	if err := preflight(cfg); err != nil {
		t.Fatalf("run preflight: %v", err)
	}

	manifest := restoreManifest{SchemaVersion: "1.0.0", RestoreRunID: "restore-1", ProviderID: "s3-production",
		SourceBackupID: "backup-1", LokiRestoreTarget: "loki-restore-1", TempoRestoreTarget: "tempo-restore-1",
		From: "2026-10-01T00:00:00Z", To: "2026-10-01T01:00:00Z",
		ExpectedLogs: []restoreExpectedLog{{EventID: strings.Repeat("c", 64), Query: "restore-canary"}}, ExpectedTraceIDs: []string{strings.Repeat("d", 32)}}
	manifestPayload, _ := json.Marshal(manifest)
	cfg.RestoreManifest = filepath.Join(directory, "restore.json")
	if err := os.WriteFile(cfg.RestoreManifest, manifestPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflight(cfg); err != nil {
		t.Fatalf("restore preflight: %v", err)
	}
	cfg.VerifyEvidence = "healthy.json,outage.json,recovery.json"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted verify-evidence mode")
	}
}

func TestSummarizeEnforcesSampleErrorAndLatencyBounds(t *testing.T) {
	cfg := config{MinimumSamples: 3, MaximumError: 0.34, MaximumP95: 200 * time.Millisecond}
	passed := summarize([]sample{{Latency: 10 * time.Millisecond}, {Latency: 20 * time.Millisecond}, {Latency: 30 * time.Millisecond, Failure: "transport"}}, cfg)
	if !passed.Passed || passed.Requests != 3 || passed.Failures != 1 || passed.P95MS != 30 {
		t.Fatalf("passing summary = %+v", passed)
	}
	failed := summarize([]sample{{Latency: 10 * time.Millisecond}, {Latency: 250 * time.Millisecond}, {Latency: 300 * time.Millisecond}}, cfg)
	if failed.Passed {
		t.Fatalf("slow summary passed = %+v", failed)
	}
}

func TestBuildTargetsAlwaysScopesEveryEndpointToProject(t *testing.T) {
	for _, item := range buildTargets("project-a") {
		if !contains(item.Path, "project_id=project-a") {
			t.Fatalf("target is not project scoped: %+v", item)
		}
	}
}

func TestRunRestoreVerifiesKnownSamplesWithoutExposingIdentifiers(t *testing.T) {
	eventID := strings.Repeat("c", 64)
	traceID := strings.Repeat("d", 32)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer 0123456789abcdef0123456789abcdef" || request.URL.Query().Get("project_id") != "project-1" {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case request.URL.Path == "/api/v1/logs" && request.URL.Query().Get("q") == "restore-canary-1":
			_, _ = fmt.Fprintf(writer, `{"status":"available","events":[{"id":%q}]}`, eventID)
		case request.URL.Path == "/api/v1/traces/"+traceID:
			_, _ = fmt.Fprintf(writer, `{"status":"available","trace":{"summary":{"trace_id":%q}}}`, traceID)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	directory := t.TempDir()
	metadataPath := filepath.Join(directory, "metadata.json")
	metadataPayload, _ := json.Marshal(validMetadata())
	if err := os.WriteFile(metadataPath, metadataPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(directory, "token")
	if err := os.WriteFile(tokenPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := restoreManifest{
		SchemaVersion: "1.0.0", RestoreRunID: "restore-1", ProviderID: "s3-production",
		SourceBackupID: "backup-1", LokiRestoreTarget: "loki-restore-1", TempoRestoreTarget: "tempo-restore-1",
		From: "2026-10-01T00:00:00Z", To: "2026-10-01T01:00:00Z",
		ExpectedLogs: []restoreExpectedLog{{EventID: eventID, Query: "restore-canary-1"}}, ExpectedTraceIDs: []string{traceID},
	}
	manifestPayload, _ := json.Marshal(manifest)
	manifestPath := filepath.Join(directory, "restore.json")
	if err := os.WriteFile(manifestPath, manifestPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{
		BaseURL: server.URL, TokenFile: tokenPath, ProjectID: "project-1", Phase: "healthy",
		Duration: time.Second, Concurrency: 1, RequestTimeout: time.Second, MaximumP95: time.Second,
		MaximumError: 0.01, MinimumSamples: 1, MetadataFile: metadataPath, RestoreManifest: manifestPath,
	}
	result, err := runRestore(t.Context(), cfg)
	if err != nil || !result.Passed || !result.Logs[0].Found || !result.Traces[0].Found {
		t.Fatalf("runRestore() = %+v, %v", result, err)
	}
	evidencePayload, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(evidencePayload), eventID) || strings.Contains(string(evidencePayload), traceID) || strings.Contains(string(evidencePayload), "restore-canary-1") {
		t.Fatal("restore evidence exposed a raw sample identity or query")
	}
}

func TestValidateRestoreManifestRejectsDuplicateOrUnboundedSamples(t *testing.T) {
	eventID := strings.Repeat("c", 64)
	traceID := strings.Repeat("d", 32)
	manifest := restoreManifest{
		SchemaVersion: "1.0.0", RestoreRunID: "restore-1", ProviderID: "s3-production",
		SourceBackupID: "backup-1", LokiRestoreTarget: "loki-restore-1", TempoRestoreTarget: "tempo-restore-1",
		From: "2026-10-01T00:00:00Z", To: "2026-10-01T01:00:00Z",
		ExpectedLogs:     []restoreExpectedLog{{EventID: eventID, Query: "canary"}, {EventID: eventID, Query: "canary"}},
		ExpectedTraceIDs: []string{traceID},
	}
	if _, _, err := validateRestoreManifest(manifest); err == nil {
		t.Fatal("duplicate log sample accepted")
	}
	manifest.ExpectedLogs = manifest.ExpectedLogs[:1]
	manifest.To = "2026-10-03T00:00:01Z"
	if _, _, err := validateRestoreManifest(manifest); err == nil {
		t.Fatal("restore window longer than 24 hours accepted")
	}
}

func contains(value, fragment string) bool {
	for index := 0; index+len(fragment) <= len(value); index++ {
		if value[index:index+len(fragment)] == fragment {
			return true
		}
	}
	return false
}

func validMetadata() runMetadata {
	digest := strings.Repeat("a", 64)
	return runMetadata{
		SchemaVersion: "1.0.0", RunID: "release-v0.1.0-acceptance-1", CandidateVersion: "v0.1.0",
		CandidateCommit: strings.Repeat("b", 40), TopologyID: "customer-equivalent-a", TopologySHA256: "sha256:" + digest,
		ComponentImages: map[string]string{
			"server": "ghcr.io/owndock/server@sha256:" + digest, "agent": "ghcr.io/owndock/agent@sha256:" + digest,
			"collector": "otel/opentelemetry-collector@sha256:" + digest, "prometheus": "prom/prometheus@sha256:" + digest,
			"loki": "grafana/loki@sha256:" + digest, "tempo": "grafana/tempo@sha256:" + digest,
		},
	}
}

func fmtSHA256(payload []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(payload))
}
