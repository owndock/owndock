package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunOpenedProducesRedactedEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rule, channel, current := validState(now)
	deliveredAt := now.Add(4 * time.Second)
	deliveries := []delivery{{ID: "delivery-sensitive", IncidentID: current.ID, Event: "opened", ChannelID: channel.ID,
		Status: "delivered", Attempts: 1, HTTPStatus: http.StatusNoContent, DeliveredAt: &deliveredAt}}
	server := stateServer(t, rule, channel, current, deliveries)
	defer server.Close()

	cfg := testConfig(t, server.URL, "opened", acceptancePlan{SchemaVersion: "1.0.0", PlanID: "plan-opened", RuleID: rule.ID, ChannelID: channel.ID, IncidentID: current.ID})
	result, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Passed || !validPhaseEvidence(result) {
		t.Fatalf("opened phase did not pass: %+v", result)
	}
	payload, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"rule-sensitive", "channel-sensitive", "incident-sensitive", "delivery-sensitive", "Rule secret name", "token-secret"} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("evidence leaked %q: %s", secret, payload)
		}
	}
}

func TestRunRetryCrossMatchesWebhookEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rule, channel, current := validState(now)
	deliveredAt := now.Add(4 * time.Second)
	deliveries := []delivery{{ID: "delivery-retry", IncidentID: current.ID, Event: "opened", ChannelID: channel.ID,
		Status: "delivered", Attempts: 3, HTTPStatus: http.StatusNoContent, DeliveredAt: &deliveredAt}}
	server := stateServer(t, rule, channel, current, deliveries)
	defer server.Close()

	plan := acceptancePlan{SchemaVersion: "1.0.0", PlanID: "plan-retry", RuleID: rule.ID, ChannelID: channel.ID, IncidentID: current.ID, Event: "opened", ExpectedRetryFailures: 2}
	cfg := testConfig(t, server.URL, "retry", plan)
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		t.Fatal(err)
	}
	started := now.Add(-time.Minute)
	attempts := []webhookAttempt{
		{At: started, ResponseStatus: http.StatusServiceUnavailable, PayloadConsistent: true},
		{At: started.Add(time.Minute), SincePreviousMS: int64(time.Minute / time.Millisecond), ResponseStatus: http.StatusServiceUnavailable, PayloadConsistent: true},
		{At: started.Add(3 * time.Minute), SincePreviousMS: int64(2 * time.Minute / time.Millisecond), ResponseStatus: http.StatusNoContent, PayloadConsistent: true},
	}
	webhook := webhookEvidence{SchemaVersion: "1.1.0", GeneratedAt: now, StartedAt: started, CompletedAt: started.Add(3*time.Minute + time.Second),
		Mode: "retry", FailFirst: 2, StopAfterRequests: 4, TLSCertificateSHA256: shaValue("b"), MetadataSHA256: metadataDigest,
		Metadata: metadata, VerificationRequests: 1, TotalRequests: 4, ValidRequests: 4, Deliveries: []webhookDelivery{{IdentitySHA256: fixtureIdentityDigest("delivery-retry"), Event: "opened", Attempts: attempts}}, Passed: true}
	cfg.WebhookEvidence = writeJSONFile(t, "webhook.json", webhook, 0o600)

	result, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Passed || result.ExpectedRetryFailures != 2 || !validPhaseEvidence(result) {
		t.Fatalf("retry phase did not pass: %+v", result)
	}
	webhook.Deliveries[0].IdentitySHA256 = shaValue("c")
	cfg.WebhookEvidence = writeJSONFile(t, "webhook-tampered.json", webhook, 0o600)
	tampered, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tampered.Passed {
		t.Fatal("retry phase accepted a webhook delivery identity from another request")
	}
}

func TestRunBindingChangeRequiresZeroRequestWebhookEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rule, channel, current := validState(now)
	deliveries := []delivery{{ID: "delivery-binding", IncidentID: current.ID, Event: "opened", ChannelID: channel.ID,
		Status: "failed", Attempts: 1, ErrorCode: "endpoint_verification_required"}}
	server := stateServer(t, rule, channel, current, deliveries)
	defer server.Close()

	plan := acceptancePlan{SchemaVersion: "1.0.0", PlanID: "plan-binding", RuleID: rule.ID, ChannelID: channel.ID, IncidentID: current.ID, Event: "opened"}
	cfg := testConfig(t, server.URL, "binding_change", plan)
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		t.Fatal(err)
	}
	started := now.Add(-31 * time.Second)
	quiet := webhookEvidence{SchemaVersion: "1.1.0", GeneratedAt: now, StartedAt: started, CompletedAt: now,
		Mode: "quiet", ObservationDurationMS: 30_000, TLSCertificateSHA256: shaValue("b"), MetadataSHA256: metadataDigest,
		Metadata: metadata, Passed: true}
	cfg.WebhookEvidence = writeJSONFile(t, "webhook-quiet.json", quiet, 0o600)

	result, err := run(context.Background(), cfg)
	if err != nil || !result.Passed || !validPhaseEvidence(result) || result.WebhookEvidenceSHA256 == "" {
		t.Fatalf("binding phase = %+v/%v", result, err)
	}
	quiet.TotalRequests, quiet.ValidRequests = 1, 1
	cfg.WebhookEvidence = writeJSONFile(t, "webhook-not-quiet.json", quiet, 0o600)
	if _, err := run(context.Background(), cfg); err == nil {
		t.Fatal("binding phase accepted receiver evidence containing a request")
	}
}

func TestVerifyEvidenceSetRejectsDifferentWebhookCertificate(t *testing.T) {
	metadata := validMetadata()
	metadataPayload, _ := json.Marshal(metadata)
	metadataHash := sha256Bytes(metadataPayload)
	base := phaseEvidence{SchemaVersion: "1.0.0", GeneratedAt: time.Now().UTC(), BaseOrigin: "https://api.example.test", ProjectID: "project-one",
		PlanID: "plan-one", PlanSHA256: shaValue("1"), MetadataSHA256: metadataHash, Metadata: metadata,
		RuleIdentitySHA256: shaValue("2"), ChannelIdentitySHA256: shaValue("3"), IncidentIdentitySHA256: shaValue("4"), IncidentVersion: 1, Passed: true}
	phases := make([]string, 0, 6)
	opened := base
	opened.Phase, opened.IncidentStatus, opened.EvidencePoints = "opened", "open", 1
	opened.TimelineActions = []string{"opened"}
	opened.Deliveries = []deliveryEvidence{{IdentitySHA256: shaValue("5"), Event: "opened", Status: "delivered", Attempts: 1, HTTPStatus: http.StatusNoContent}}
	phases = append(phases, writeJSONFile(t, "opened.json", opened, 0o600))
	outage := base
	outage.Phase, outage.IncidentStatus, outage.ProviderSamples, outage.ProviderUnavailable = "provider_outage", "open", 2, 2
	phases = append(phases, writeJSONFile(t, "outage.json", outage, 0o600))
	recovered := base
	recovered.Phase, recovered.IncidentStatus = "recovered", "resolved"
	recovered.TimelineActions = []string{"opened", "recovered"}
	recovered.WebhookEvidenceSHA256, recovered.WebhookTLSCertificateSHA256 = shaValue("6"), shaValue("7")
	recovered.Deliveries = []deliveryEvidence{
		{IdentitySHA256: shaValue("8"), Event: "opened", Status: "delivered", Attempts: 1, HTTPStatus: http.StatusNoContent},
		{IdentitySHA256: shaValue("9"), Event: "recovered", Status: "delivered", Attempts: 1, HTTPStatus: http.StatusNoContent},
	}
	phases = append(phases, writeJSONFile(t, "recovered.json", recovered, 0o600))
	retry := base
	retry.Phase, retry.IncidentStatus, retry.ExpectedEvent, retry.ExpectedRetryFailures = "retry", "open", "opened", 2
	retry.WebhookEvidenceSHA256, retry.WebhookTLSCertificateSHA256 = shaValue("a"), shaValue("7")
	retry.Deliveries = []deliveryEvidence{{IdentitySHA256: shaValue("b"), Event: "opened", Status: "delivered", Attempts: 3, HTTPStatus: http.StatusNoContent}}
	phases = append(phases, writeJSONFile(t, "retry.json", retry, 0o600))
	dead := base
	dead.Phase, dead.IncidentStatus, dead.ExpectedEvent = "dead", "open", "opened"
	dead.WebhookEvidenceSHA256, dead.WebhookTLSCertificateSHA256 = shaValue("c"), shaValue("d")
	dead.Deliveries = []deliveryEvidence{{IdentitySHA256: shaValue("e"), Event: "opened", Status: "failed", Attempts: 8, HTTPStatus: http.StatusServiceUnavailable, ErrorCode: "endpoint_rejected"}}
	phases = append(phases, writeJSONFile(t, "dead.json", dead, 0o600))
	binding := base
	binding.Phase, binding.IncidentStatus, binding.ExpectedEvent = "binding_change", "open", "opened"
	binding.WebhookEvidenceSHA256, binding.WebhookTLSCertificateSHA256 = shaValue("0"), shaValue("7")
	binding.Deliveries = []deliveryEvidence{{IdentitySHA256: shaValue("f"), Event: "opened", Status: "failed", Attempts: 1, ErrorCode: "endpoint_verification_required"}}
	phases = append(phases, writeJSONFile(t, "binding.json", binding, 0o600))

	if _, err := verifyEvidenceSet(phases); err == nil || !strings.Contains(err.Error(), "TLS certificate") {
		t.Fatalf("expected certificate mismatch, got %v", err)
	}
	dead.WebhookTLSCertificateSHA256 = shaValue("7")
	phases[4] = writeJSONFile(t, "dead-corrected.json", dead, 0o600)
	result, err := verifyEvidenceSet(phases)
	if err != nil || !result.Passed || len(result.Phases) != 6 {
		t.Fatalf("valid evidence set was rejected: result=%+v err=%v", result, err)
	}
}

func TestPreflightValidatesAlertPlanWithoutNetwork(t *testing.T) {
	plan := acceptancePlan{SchemaVersion: "1.0.0", PlanID: "plan-opened", RuleID: "rule-sensitive", ChannelID: "channel-sensitive", IncidentID: "incident-sensitive"}
	cfg := testConfig(t, "https://127.0.0.1:1", "opened", plan)
	cfg.Output = filepath.Join(t.TempDir(), "evidence.json")
	if err := preflight(cfg); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	cfg.Phase = "retry"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted retry inputs without webhook evidence")
	}
	cfg.VerifyEvidence = "opened.json,outage.json,recovered.json,retry.json,dead.json,binding.json"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted verify-evidence mode")
	}
}

func validState(now time.Time) (alertRule, notificationChannel, incident) {
	verifiedAt := now.Add(-time.Hour)
	rule := alertRule{ID: "rule-sensitive", ProjectID: "project-one", Name: "Rule secret name", Enabled: true, Metric: "request_error_rate", Threshold: 0.1, Version: 1}
	channel := notificationChannel{ID: "channel-sensitive", ProjectID: "project-one", Kind: "webhook", Enabled: true, EndpointConfigured: true,
		SigningSecretConfigured: true, Verified: true, VerifiedAt: &verifiedAt, Version: 1}
	current := incident{ID: "incident-sensitive", ProjectID: "project-one", RuleID: rule.ID, Status: "open", Version: 1, OpenedAt: now.Add(2 * time.Second)}
	current.Evidence.CapturedAt, current.Evidence.WindowFrom, current.Evidence.WindowTo = now, now.Add(-time.Minute), now
	current.Evidence.Metric, current.Evidence.Threshold = rule.Metric, rule.Threshold
	current.Evidence.Points = []evidencePoint{{Timestamp: now, Value: 0.2}}
	current.Timeline = []timelineEntry{{ID: "timeline-sensitive", Action: "opened", CreatedAt: current.OpenedAt}}
	return rule, channel, current
}

func stateServer(t *testing.T, rule alertRule, channel notificationChannel, current incident, deliveries []delivery) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/projects/project-one/alert-rules/rule-sensitive", jsonHandler(t, rule))
	mux.HandleFunc("/api/v1/projects/project-one/alert-channels", jsonHandler(t, map[string]any{"items": []notificationChannel{channel}}))
	mux.HandleFunc("/api/v1/alerts/incident-sensitive", jsonHandler(t, current))
	mux.HandleFunc("/api/v1/alerts/incident-sensitive/deliveries", jsonHandler(t, map[string]any{"items": deliveries}))
	return httptest.NewServer(mux)
}

func jsonHandler(t *testing.T, value any) http.HandlerFunc {
	t.Helper()
	return func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer token-secret-token-secret-token-secret" {
			t.Errorf("missing bearer token")
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(response).Encode(value); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}
}

func testConfig(t *testing.T, baseURL, phase string, plan acceptancePlan) config {
	t.Helper()
	metadataFile := writeJSONFile(t, "metadata.json", validMetadata(), 0o600)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("token-secret-token-secret-token-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config{BaseURL: baseURL, TokenFile: tokenFile, MetadataFile: metadataFile, PlanFile: writeJSONFile(t, "plan.json", plan, 0o600),
		ProjectID: "project-one", Phase: phase, Duration: 30 * time.Second, PollInterval: time.Second, RequestTimeout: time.Second}
}

func validMetadata() runMetadata {
	images := map[string]string{}
	for _, name := range []string{"server", "agent", "collector", "prometheus", "loki", "tempo"} {
		images[name] = "registry.example/owndock/" + name + "@" + shaValue("a")
	}
	return runMetadata{SchemaVersion: "1.0.0", RunID: "run-one", CandidateVersion: "v1.0.0", CandidateCommit: strings.Repeat("a", 40),
		TopologyID: "topology-one", TopologySHA256: shaValue("b"), ComponentImages: images}
}

func writeJSONFile(t *testing.T, name string, value any, mode os.FileMode) string {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, name)
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func shaValue(character string) string { return "sha256:" + strings.Repeat(character, 64) }

func sha256Bytes(payload []byte) string {
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func TestValidOrigin(t *testing.T) {
	for _, raw := range []string{"https://api.example.test", "http://127.0.0.1:8000", "http://localhost:8000"} {
		if !validOrigin(raw) {
			t.Fatalf("expected origin %q to be valid", raw)
		}
	}
	for _, raw := range []string{"http://api.example.test", "https://api.example.test/path", "https://user@api.example.test"} {
		if validOrigin(raw) {
			t.Fatalf("expected origin %q to be invalid", raw)
		}
	}
}
