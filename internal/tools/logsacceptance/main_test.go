package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunSteadyVerifiesSSECursorExportAndAuditWithoutEvidencePayload(t *testing.T) {
	slowConsumerDelay = 0
	t.Cleanup(func() { slowConsumerDelay = 12 * time.Second })
	now := time.Now().UTC().Truncate(time.Second)
	line := []byte(`{"id":"secret-event-id","timestamp":"2026-10-03T00:00:00Z","message":"secret-body","project_id":"project-1"}` + "\n")
	var compressed bytes.Buffer
	zipper := gzip.NewWriter(&compressed)
	_, _ = zipper.Write(line)
	_ = zipper.Close()
	digest := fmt.Sprintf("%x", sha256.Sum256(compressed.Bytes()))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("t", 32) {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case request.URL.Path == "/api/v1/logs/stream":
			cursor := request.URL.Query().Get("cursor")
			if strings.HasSuffix(cursor, "A") {
				writeJSON(writer, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "invalid_log_cursor", "message": "invalid", "request_id": "request-1"}})
				return
			}
			writer.Header().Set("Content-Type", "text/event-stream")
			writer.WriteHeader(http.StatusOK)
			if cursor == "" {
				_, _ = writer.Write([]byte("event: log\nid: signed-cursor\ndata: {\"id\":\"secret-event-id\",\"project_id\":\"project-1\",\"message\":\"secret-body\"}\n\n"))
			}
			_, _ = writer.Write([]byte(": heartbeat\n\nevent: reconnect\ndata: {\"code\":\"reauthenticate\"}\n\n"))
		case request.URL.Path == "/api/v1/log-exports" && request.Method == http.MethodPost:
			writeJSON(writer, http.StatusAccepted, testExportJob(now, compressed.Len(), len(line), digest))
		case request.URL.Path == "/api/v1/log-exports/export-1":
			writeJSON(writer, http.StatusOK, testExportJob(now, compressed.Len(), len(line), digest))
		case request.URL.Path == "/api/v1/log-exports/export-1/content":
			writer.Header().Set("Content-Type", "application/gzip")
			writer.Header().Set("Content-Disposition", `attachment; filename="owndock-logs-export-1.ndjson.gz"`)
			writer.Header().Set("X-Content-SHA256", digest)
			writer.Header().Set("Cache-Control", "private, no-store")
			writer.Header().Set("X-Content-Type-Options", "nosniff")
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(compressed.Bytes())
		case request.URL.Path == "/api/v1/audit-events":
			writeJSON(writer, http.StatusOK, map[string]any{"items": []map[string]any{{
				"id": "audit-1", "organization_id": "org-1", "project_id": "project-1", "actor_id": "user-1",
				"action": "log_export.download", "resource_type": "log_export", "resource_id": "export-1", "created_at": now,
			}}})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	metadataPath, planPath, tokenPath := writeInputs(t, now, "")
	result, err := run(t.Context(), config{
		BaseURL: server.URL, TokenFile: tokenPath, MetadataFile: metadataPath, PlanFile: planPath,
		ProjectID: "project-1", Phase: "steady", Concurrency: 2, SessionTimeout: 22 * time.Second, ExportTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Passed || result.Stream == nil || !result.Stream.Passed || result.Export == nil || !result.Export.Passed {
		t.Fatalf("result = %+v", result)
	}
	payload, _ := json.Marshal(result)
	if bytes.Contains(payload, []byte("secret-event-id")) || bytes.Contains(payload, []byte("secret-body")) || bytes.Contains(payload, []byte(strings.Repeat("t", 32))) {
		t.Fatalf("evidence leaked log or token material: %s", payload)
	}
}

func TestRunExportLimitRequiresExplicitTerminalFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		job := testExportJob(now, 0, 0, "")
		job["status"] = "failed"
		job["failure_code"] = "export_limit_exceeded"
		job["record_count"] = 0
		job["completed_at"] = now
		if request.URL.Path == "/api/v1/log-exports" {
			writeJSON(writer, http.StatusAccepted, job)
			return
		}
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	metadataPath, planPath, tokenPath := writeInputs(t, now, "export_limit_exceeded")
	result, err := run(t.Context(), config{
		BaseURL: server.URL, TokenFile: tokenPath, MetadataFile: metadataPath, PlanFile: planPath,
		ProjectID: "project-1", Phase: "export_limit", Concurrency: 2, SessionTimeout: 22 * time.Second, ExportTimeout: 10 * time.Second,
	})
	if err != nil || !result.Passed || result.Export == nil || !result.Export.Passed {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestRunOverflowRequiresEveryClientToReceiveBoundedOverflow(t *testing.T) {
	slowConsumerDelay = 0
	t.Cleanup(func() { slowConsumerDelay = 12 * time.Second })
	now := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("event: overflow\ndata: {\"code\":\"log_stream_overflow\"}\n\n"))
	}))
	defer server.Close()
	metadataPath, planPath, tokenPath := writeInputs(t, now, "")
	var plan acceptancePlan
	payload, _ := os.ReadFile(planPath)
	_ = json.Unmarshal(payload, &plan)
	plan.ExpectedOverflow = true
	planPath = writeJSONFile(t, plan, 0o600)
	result, err := run(t.Context(), config{BaseURL: server.URL, TokenFile: tokenPath, MetadataFile: metadataPath, PlanFile: planPath,
		ProjectID: "project-1", Phase: "overflow", Concurrency: 2, SessionTimeout: 22 * time.Second, ExportTimeout: 10 * time.Second})
	if err != nil || !result.Passed || result.Stream == nil || result.Stream.OverflowEvents != 2 || result.Export != nil {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestVerifyEvidenceSetRejectsTamperedPhasePayload(t *testing.T) {
	now := time.Now().UTC()
	metadata := validMetadata()
	canonical, _ := json.Marshal(metadata)
	digestBytes := sha256.Sum256(canonical)
	digest := fmt.Sprintf("sha256:%x", digestBytes)
	base := evidence{SchemaVersion: "1.0.0", GeneratedAt: now, BaseOrigin: "https://owndock.example", ProjectID: "project-1",
		PlanID: "plan-1", PlanSHA256: "sha256:" + strings.Repeat("a", 64), MetadataSHA256: digest, Metadata: metadata, Passed: true}
	steady := base
	steady.Phase = "steady"
	steady.Stream = &streamEvidence{Passed: true}
	steady.Export = &exportEvidence{Passed: true, Status: "ready"}
	revocation := base
	revocation.Phase = "revocation"
	revocation.Stream = &streamEvidence{Passed: false}
	overflow := base
	overflow.Phase = "overflow"
	overflow.Stream = &streamEvidence{Passed: true, OverflowEvents: 2}
	limit := base
	limit.Phase = "export_limit"
	limit.Export = &exportEvidence{Passed: true, Status: "failed", FailureCode: "export_limit_exceeded"}
	paths := []string{writeJSONFile(t, steady, 0o600), writeJSONFile(t, overflow, 0o600), writeJSONFile(t, revocation, 0o600), writeJSONFile(t, limit, 0o600)}
	if _, err := verifyEvidenceSet(paths); err == nil {
		t.Fatal("tampered phase payload was accepted")
	}
}

func TestReadPlanRejectsUnknownFieldsAndLoosePermissions(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "plan.json")
	payload := fmt.Sprintf(`{"schema_version":"1.0.0","plan_id":"plan-1","from":%q,"to":%q,"minimum_stream_events":1,"expected_export_records":1,"unknown":true}`, now.Add(-time.Hour).Format(time.RFC3339), now.Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPlan(path); err == nil {
		t.Fatal("unknown plan field was accepted")
	}
	path = filepath.Join(t.TempDir(), "loose.json")
	payload = strings.Replace(payload, `,"unknown":true`, "", 1)
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPlan(path); err == nil {
		t.Fatal("loose plan permissions were accepted")
	}
}

func TestPreflightValidatesLogPlanWithoutNetwork(t *testing.T) {
	now := time.Now().UTC()
	metadataPath, planPath, tokenPath := writeInputs(t, now, "")
	cfg := config{BaseURL: "https://127.0.0.1:1", TokenFile: tokenPath, MetadataFile: metadataPath, PlanFile: planPath,
		ProjectID: "project-1", Phase: "steady", Concurrency: 2, SessionTimeout: 22 * time.Second,
		ExportTimeout: 10 * time.Second, Output: filepath.Join(t.TempDir(), "evidence.json")}
	if err := preflight(cfg); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	cfg.Phase = "overflow"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted an overflow phase without expected_overflow")
	}
	cfg.VerifyEvidence = "steady.json,overflow.json,revocation.json,export.json"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted verify-evidence mode")
	}
}

func testExportJob(now time.Time, compressedSize, rawSize int, digest string) map[string]any {
	return map[string]any{
		"id": "export-1", "project_id": "project-1", "query": map[string]any{
			"from": now.Add(-time.Hour), "to": now, "project_id": "project-1", "q": "acceptance-canary",
		},
		"status": "ready", "record_count": 1, "uncompressed_size": rawSize, "compressed_size": compressedSize,
		"sha256": digest, "created_by": "user-1", "created_at": now, "completed_at": now, "expires_at": now.Add(24 * time.Hour),
	}
}

func writeInputs(t *testing.T, now time.Time, failure string) (string, string, string) {
	t.Helper()
	metadataPath := writeJSONFile(t, validMetadata(), 0o600)
	planPath := writeJSONFile(t, acceptancePlan{
		SchemaVersion: "1.0.0", PlanID: "plan-1", From: now.Add(-time.Hour).Format(time.RFC3339), To: now.Format(time.RFC3339),
		Text: "acceptance-canary", MinimumStreamEvents: 1, ExpectedExportRecords: 1, ExpectedExportFailure: failure,
	}, 0o600)
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("t", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	return metadataPath, planPath, tokenPath
}

func validMetadata() runMetadata {
	images := map[string]string{}
	for _, name := range []string{"server", "agent", "collector", "prometheus", "loki", "tempo"} {
		images[name] = "example.com/owndock/" + name + "@sha256:" + strings.Repeat("a", 64)
	}
	return runMetadata{SchemaVersion: "1.0.0", RunID: "run-1", CandidateVersion: "v1.0.0",
		CandidateCommit: strings.Repeat("b", 40), TopologyID: "topology-1", TopologySHA256: "sha256:" + strings.Repeat("c", 64), ComponentImages: images}
}

func writeJSONFile(t *testing.T, value any, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.json")
	payload, _ := json.Marshal(value)
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func TestRunRevocationObservesEveryEstablishedClient(t *testing.T) {
	now := time.Now().UTC()
	var revoked bool
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		for {
			mu.Lock()
			value := revoked
			mu.Unlock()
			if value {
				_, _ = writer.Write([]byte("event: error\ndata: {\"code\":\"forbidden\"}\n\n"))
				return
			}
			select {
			case <-request.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}))
	defer server.Close()
	metadataPath, planPath, tokenPath := writeInputs(t, now, "")
	signal := filepath.Join(t.TempDir(), "revoked.signal")
	go func() {
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		revoked = true
		mu.Unlock()
		_ = os.WriteFile(signal, nil, 0o600)
	}()
	result, err := run(context.Background(), config{BaseURL: server.URL, TokenFile: tokenPath, MetadataFile: metadataPath,
		PlanFile: planPath, ProjectID: "project-1", Phase: "revocation", Concurrency: 2,
		SessionTimeout: 22 * time.Second, ExportTimeout: 10 * time.Second, RevocationSignalFile: signal})
	if err != nil || !result.Passed || result.Stream == nil || result.Stream.ForbiddenEvents != 2 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
