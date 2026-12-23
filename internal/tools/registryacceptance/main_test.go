package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testProject    = "project-1"
	testRepository = "platform/api"
)

var testDigest = "sha256:" + strings.Repeat("a", 64)

func TestRunVerifiesControlPlaneTokenExchangeAndExactDigest(t *testing.T) {
	for _, phase := range []string{"healthy", "outage", "recovery", "restore"} {
		t.Run(phase, func(t *testing.T) {
			server := newRegistryFixture(t, phase == "outage", false)
			defer server.Close()
			cfg := testConfig(t, server.URL, phase)
			result, err := run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Passed || result.ImageIdentity != identityHash("projects/"+testProject+"/"+testRepository, testDigest) {
				t.Fatalf("unexpected evidence: %+v", result)
			}
			if result.Endpoints["control_plane_images"].Requests < 1 || result.Endpoints["registry_auth"].Requests < 1 || result.Endpoints["registry_manifest"].Requests < 1 {
				t.Fatal("Registry control, authentication, and data planes must all be sampled")
			}
			want := "available"
			if phase == "outage" {
				want = "unavailable"
			}
			if result.Endpoints["registry_manifest"].Statuses[want] != result.Endpoints["registry_manifest"].Requests {
				t.Fatalf("manifest statuses = %+v", result.Endpoints["registry_manifest"].Statuses)
			}
		})
	}
}

func TestExchangeTokenParsesDistributionChallenge(t *testing.T) {
	server := newRegistryFixture(t, false, false)
	defer server.Close()
	registry, _ := url.Parse(server.URL)
	credential := registryCredential{Repository: "projects/" + testProject + "/" + testRepository, Username: "grant-1", Password: "one-time-password"}
	client := newClient(config{Concurrency: 1, RequestTimeout: time.Second})
	token, ttl, err := exchangeToken(context.Background(), client, registry, credential)
	if err != nil || token != "registry-bearer" || ttl != time.Minute {
		t.Fatalf("token = %q, ttl = %s, err = %v", token, ttl, err)
	}
}

func TestRunFailsClosedOnDigestMismatch(t *testing.T) {
	server := newRegistryFixture(t, false, true)
	defer server.Close()
	result, err := run(context.Background(), testConfig(t, server.URL, "healthy"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Passed || result.Endpoints["registry_manifest"].FailureKinds["digest_mismatch"] == 0 {
		t.Fatalf("digest mismatch was accepted: %+v", result.Endpoints["registry_manifest"])
	}
}

func TestValidateOriginRequiresHTTPSExceptLoopback(t *testing.T) {
	for _, value := range []string{"http://registry.example.com", "https://user@registry.example.com", "https://registry.example.com/path"} {
		if _, err := validateOrigin(value); err == nil {
			t.Fatalf("accepted unsafe origin %q", value)
		}
	}
	for _, value := range []string{"https://registry.example.com", "http://127.0.0.1:5000", "http://localhost:5000"} {
		if _, err := validateOrigin(value); err != nil {
			t.Fatalf("rejected valid origin %q: %v", value, err)
		}
	}
}

func TestParseBearerChallengePreservesQuotedCommasAndRejectsWrongScheme(t *testing.T) {
	challenge := `Bearer realm="https://registry.example.com/token?hint=a,b",service="owndock-registry",scope="repository:projects/project-1/platform/api:pull"`
	params, err := parseBearerChallenge(challenge)
	if err != nil || params["realm"] != "https://registry.example.com/token?hint=a,b" {
		t.Fatalf("params = %+v, err = %v", params, err)
	}
	for _, invalid := range []string{
		`Basic realm="registry"`,
		`Bearer realm="https://registry.example.com/token",service="owndock-registry",scope="unterminated`,
		`Bearer realm="https://registry.example.com/token",realm="https://other.example.com/token",service="owndock-registry",scope="repository:x:pull"`,
	} {
		if _, err := parseBearerChallenge(invalid); err == nil {
			t.Fatalf("accepted invalid challenge %q", invalid)
		}
	}
}

func TestReadSecretFileRejectsBroadPermissionsAndSymlink(t *testing.T) {
	directory := t.TempDir()
	broad := filepath.Join(directory, "broad")
	if err := os.WriteFile(broad, []byte("token"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(broad); err == nil {
		t.Fatal("broadly readable token file was accepted")
	}
	secure := filepath.Join(directory, "secure")
	if err := os.WriteFile(secure, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(secure, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("token symlink was accepted")
	}
	if value, err := readSecretFile(secure); err != nil || value != "token" {
		t.Fatalf("secure token = %q, %v", value, err)
	}
}

func TestReadMetadataRequiresPinnedMultiReplicaTopology(t *testing.T) {
	path := writeMetadata(t, 2)
	metadata, digest, err := readMetadata(path)
	if err != nil || metadata.RegistryReplicas != 2 || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("metadata = %+v, %q, %v", metadata, digest, err)
	}
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var metadataValue runMetadata
	if err := json.Unmarshal(value, &metadataValue); err != nil {
		t.Fatal(err)
	}
	metadataValue.RegistryReplicas = 1
	singlePath := filepath.Join(t.TempDir(), "single.json")
	writeJSONFile(t, singlePath, metadataValue)
	if _, _, err := readMetadata(singlePath); err == nil {
		t.Fatal("single-replica topology was accepted")
	}
	mutable := metadataValue
	mutable.RegistryReplicas = 2
	mutable.ComponentImages["edge"] = "docker.io/library/caddy:latest"
	mutablePath := filepath.Join(t.TempDir(), "mutable.json")
	writeJSONFile(t, mutablePath, mutable)
	if _, _, err := readMetadata(mutablePath); err == nil {
		t.Fatal("mutable component image was accepted")
	}
}

func TestPreflightValidatesRegistryInputsWithoutNetworkOrCredentials(t *testing.T) {
	cfg := testConfig(t, "https://127.0.0.1:1", "healthy")
	if err := preflight(cfg); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	cfg.VerifyEvidence = "healthy.json,outage.json,recovery.json"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted verify-evidence mode")
	}
	cfg.VerifyEvidence = ""
	cfg.Digest = "sha256:invalid"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted an invalid digest")
	}
}

func TestVerifyEvidenceSetRejectsTamperedPass(t *testing.T) {
	metadata := validMetadata(2)
	canonical, _ := json.Marshal(metadata)
	metadataHash := sha256.Sum256(canonical)
	metadataDigest := "sha256:" + hex.EncodeToString(metadataHash[:])
	paths := make([]string, 0, 3)
	for _, phase := range []string{"healthy", "outage", "recovery"} {
		statuses := map[string]int{"available": 2}
		if phase == "outage" {
			statuses = map[string]int{"unavailable": 2}
		}
		item := evidence{
			SchemaVersion: "1.0.0", BaseOrigin: "https://api.example.com", RegistryOrigin: "https://registry.example.com",
			ProjectID: testProject, ImageIdentity: identityHash("projects/"+testProject+"/"+testRepository, testDigest),
			Phase: phase, DurationMS: 1000, Concurrency: 2, MaximumP95MS: 2000, MaximumError: .01, MinimumSamples: 1,
			MetadataSHA256: metadataDigest, Metadata: metadata, Passed: true,
			Endpoints: map[string]endpointEvidence{
				"control_plane_images": passingEndpoint(map[string]int{"available": 2}),
				"registry_auth":        passingEndpoint(map[string]int{"available": 2}),
				"registry_manifest":    passingEndpoint(statuses),
			},
		}
		path := filepath.Join(t.TempDir(), phase+".json")
		writeJSONFile(t, path, item)
		paths = append(paths, path)
	}
	if result, err := verifyEvidenceSet(paths); err != nil || !result.Passed {
		t.Fatalf("valid evidence set failed: %+v, %v", result, err)
	}
	var tampered evidence
	value, _ := os.ReadFile(paths[0])
	if err := json.Unmarshal(value, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered.Endpoints["registry_manifest"] = endpointEvidence{Requests: 2, Failures: 2, ErrorRate: 0, P95MS: 1, Statuses: map[string]int{"available": 2}, Passed: true}
	writeJSONFile(t, paths[0], tampered)
	if _, err := verifyEvidenceSet(paths); err == nil {
		t.Fatal("tampered pass result was accepted")
	}
}

func newRegistryFixture(t *testing.T, outage, mismatch bool) *httptest.Server {
	t.Helper()
	var origin string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fullRepository := "projects/" + testProject + "/" + testRepository
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+testProject+"/internal-registry":
			jsonResponse(w, registryInfo{Enabled: true, Server: strings.TrimPrefix(origin, "http://"), Namespace: "projects/" + testProject, TokenTTLSeconds: 60})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+testProject+"/internal-registry/credentials":
			jsonResponseStatus(w, http.StatusCreated, registryCredential{Repository: fullRepository, Username: "grant-1", Password: "one-time-password"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+testProject+"/internal-registry/images":
			jsonResponse(w, map[string]any{"items": []any{}})
		case r.Method == http.MethodHead && strings.HasPrefix(r.URL.Path, "/v2/"+fullRepository+"/manifests/") && r.Header.Get("Authorization") == "Basic Z3JhbnQtMTpvbmUtdGltZS1wYXNzd29yZA==":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="owndock-registry",scope=%q`, origin+"/api/v1/registry/token", "repository:"+fullRepository+":pull"))
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/registry/token":
			jsonResponse(w, tokenResponse{Token: "registry-bearer", ExpiresIn: 60})
		case r.Method == http.MethodHead && r.URL.Path == "/v2/"+fullRepository+"/manifests/"+testDigest:
			if outage {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			digest := testDigest
			if mismatch {
				digest = "sha256:" + strings.Repeat("b", 64)
			}
			w.Header().Set("Docker-Content-Digest", digest)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
	server := httptest.NewServer(handler)
	origin = server.URL
	return server
}

func testConfig(t *testing.T, origin, phase string) config {
	t.Helper()
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("owndock-bearer"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config{
		BaseURL: origin, RegistryURL: origin, TokenFile: tokenPath, MetadataFile: writeMetadata(t, 2),
		ProjectID: testProject, Repository: testRepository, Digest: testDigest, Phase: phase,
		Duration: time.Second, RequestTimeout: time.Second, MaximumP95: time.Second,
		Concurrency: 2, MinimumSamples: 1, MaximumError: 0, Output: filepath.Join(t.TempDir(), "evidence.json"),
	}
}

func validMetadata(replicas int) runMetadata {
	image := func(name string, value byte) string {
		return "docker.io/owndock/" + name + ":v0.1.0@sha256:" + strings.Repeat(string(value), 64)
	}
	return runMetadata{
		SchemaVersion: "1.0.0", RunID: "v0.1.0-customer-a-20261003", CandidateVersion: "v0.1.0",
		CandidateCommit: strings.Repeat("a", 40), TopologyID: "customer-a-registry-v1", TopologySHA256: "sha256:" + strings.Repeat("b", 64),
		StorageProvider: "customer-a-s3", RegistryReplicas: replicas,
		ComponentImages: map[string]string{"server": image("server", 'c'), "distribution": image("distribution", 'd'), "edge": image("edge", 'e')},
	}
}

func writeMetadata(t *testing.T, replicas int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "metadata.json")
	writeJSONFile(t, path, validMetadata(replicas))
	return path
}

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

func passingEndpoint(statuses map[string]int) endpointEvidence {
	return endpointEvidence{Requests: 2, ErrorRate: 0, P95MS: 1, Statuses: statuses, Passed: true}
}

func jsonResponse(w http.ResponseWriter, value any) { jsonResponseStatus(w, http.StatusOK, value) }

func jsonResponseStatus(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func TestSameRegistryHost(t *testing.T) {
	parsed, _ := url.Parse("https://registry.example.com")
	if !sameRegistryHost("registry.example.com", parsed.Host) || sameRegistryHost("other.example.com", parsed.Host) {
		t.Fatal("Registry host comparison failed")
	}
}
