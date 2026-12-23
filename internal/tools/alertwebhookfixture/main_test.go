package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReceiverVerifiesChallengeAndDoesNotPersistPayload(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	receiver := newReceiver(secret, "success", 0, 3, func() {})
	challenge := strings.Repeat("A", 43)
	body := []byte(`{"version":"v1","type":"owndock.alert_notification_channel.verification","channel_id":"secret-channel","project_id":"secret-project","challenge":"` + challenge + `"}`)
	request := signedRequest(body, "verification", "", secret)
	response := httptest.NewRecorder()
	receiver.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), challenge) {
		t.Fatalf("response=%d %s", response.Code, response.Body.String())
	}
	result := receiver.evidence(validMetadata(), "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), 0)
	payload, _ := json.Marshal(result)
	for _, forbidden := range []string{challenge, "secret-channel", "secret-project", strings.Repeat("s", 32)} {
		if bytes.Contains(payload, []byte(forbidden)) {
			t.Fatalf("evidence leaked request material %q: %s", forbidden, payload)
		}
	}
}

func TestSuccessModeRequiresSignedOpenedAndRecoveredDeliveries(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	receiver := newReceiver(secret, "success", 0, 3, func() {})
	sendVerification(t, receiver, secret)
	for _, event := range []string{"opened", "recovered"} {
		body := notificationBody(t, event, "delivery-"+event)
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, signedRequest(body, event, "delivery-"+event, secret))
		if response.Code != http.StatusNoContent {
			t.Fatalf("%s response=%d", event, response.Code)
		}
	}
	result := receiver.evidence(validMetadata(), "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), 0)
	if !result.Passed || len(result.Deliveries) != 2 {
		t.Fatalf("evidence=%+v", result)
	}
	payload, _ := json.Marshal(result)
	if bytes.Contains(payload, []byte("secret-incident")) || bytes.Contains(payload, []byte("secret-rule-name")) {
		t.Fatalf("evidence leaked notification body: %s", payload)
	}
}

func TestRetryModeRejectsPayloadMutationAndUsesConfiguredResponses(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	receiver := newReceiver(secret, "retry", 2, 4, func() {})
	sendVerification(t, receiver, secret)
	body := notificationBody(t, "opened", "delivery-1")
	for attempt, expected := range []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusNoContent} {
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, signedRequest(body, "opened", "delivery-1", secret))
		if response.Code != expected {
			t.Fatalf("attempt %d response=%d want=%d", attempt, response.Code, expected)
		}
	}
	mutated := bytes.Replace(body, []byte(`"observed":95`), []byte(`"observed":96`), 1)
	response := httptest.NewRecorder()
	receiver.ServeHTTP(response, signedRequest(mutated, "opened", "delivery-1", secret))
	if response.Code != http.StatusConflict {
		t.Fatalf("mutated retry response=%d", response.Code)
	}
}

func TestReceiverRejectsInvalidSignatureAndOversizedBody(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	receiver := newReceiver(secret, "success", 0, 3, func() {})
	request := httptest.NewRequest(http.MethodPost, webhookPath, strings.NewReader(`{}`))
	request.Header.Set("X-OwnDock-Event", "verification")
	request.Header.Set("X-OwnDock-Signature", "sha256="+strings.Repeat("0", 64))
	response := httptest.NewRecorder()
	receiver.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature response=%d", response.Code)
	}
	large := bytes.Repeat([]byte("x"), maximumBodyBytes+1)
	response = httptest.NewRecorder()
	receiver.ServeHTTP(response, signedRequest(large, "verification", "", secret))
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized response=%d", response.Code)
	}
}

func TestEvaluateRequiresExponentialBackoff(t *testing.T) {
	start := time.Now().UTC()
	attempts := make([]attemptEvidence, 8)
	for index := range attempts {
		attempts[index] = attemptEvidence{At: start, ResponseStatus: http.StatusServiceUnavailable, PayloadConsistent: true}
		if index > 0 {
			delay := time.Minute << min(index-1, 6)
			if delay > time.Hour {
				delay = time.Hour
			}
			attempts[index].SincePreviousMS = delay.Milliseconds()
		}
	}
	result := evidence{Mode: "dead", VerificationRequests: 1, TotalRequests: 9, ValidRequests: 9, StopAfterRequests: 9,
		Deliveries: []deliveryEvidence{{IdentitySHA256: "sha256:" + strings.Repeat("a", 64), Event: "opened", Attempts: attempts}}}
	if !evaluate(result) {
		t.Fatal("valid exponential backoff was rejected")
	}
	result.Deliveries[0].Attempts[2].SincePreviousMS--
	if evaluate(result) {
		t.Fatal("early retry was accepted")
	}
}

func TestVerifyEvidenceSetAcceptsExactModesAndRejectsTampering(t *testing.T) {
	metadata := validMetadata()
	canonical, _ := json.Marshal(metadata)
	metadataDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	certificateDigest := "sha256:" + strings.Repeat("d", 64)
	start := time.Now().UTC().Truncate(time.Millisecond)
	makeEvidence := func(mode string) evidence {
		item := evidence{SchemaVersion: "1.1.0", GeneratedAt: start.Add(4 * time.Hour), StartedAt: start, CompletedAt: start.Add(4 * time.Hour),
			Mode: mode, TLSCertificateSHA256: certificateDigest, MetadataSHA256: metadataDigest, Metadata: metadata,
			VerificationRequests: 1, InvalidRequests: 0, OversizedRequests: 0, Passed: true}
		switch mode {
		case "success":
			item.StopAfterRequests, item.ValidRequests, item.TotalRequests = 3, 3, 3
			item.Deliveries = []deliveryEvidence{
				{IdentitySHA256: "sha256:" + strings.Repeat("1", 64), Event: "opened", Attempts: []attemptEvidence{{At: start, ResponseStatus: 204, PayloadConsistent: true}}},
				{IdentitySHA256: "sha256:" + strings.Repeat("2", 64), Event: "recovered", Attempts: []attemptEvidence{{At: start, ResponseStatus: 204, PayloadConsistent: true}}},
			}
		case "retry":
			item.FailFirst, item.StopAfterRequests, item.ValidRequests, item.TotalRequests = 2, 4, 4, 4
			item.Deliveries = []deliveryEvidence{{IdentitySHA256: "sha256:" + strings.Repeat("3", 64), Event: "opened", Attempts: timedAttempts(start, []time.Duration{0, time.Minute, 2 * time.Minute}, []int{503, 503, 204})}}
		case "dead":
			item.StopAfterRequests, item.ValidRequests, item.TotalRequests = 9, 9, 9
			delays := []time.Duration{0, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour}
			item.Deliveries = []deliveryEvidence{{IdentitySHA256: "sha256:" + strings.Repeat("4", 64), Event: "opened", Attempts: timedAttempts(start, delays, []int{503, 503, 503, 503, 503, 503, 503, 503})}}
		case "quiet":
			item.VerificationRequests = 0
			item.ObservationDurationMS = int64(30 * time.Second / time.Millisecond)
		}
		return item
	}
	paths := []string{writeEvidenceFile(t, makeEvidence("success")), writeEvidenceFile(t, makeEvidence("retry")), writeEvidenceFile(t, makeEvidence("dead")), writeEvidenceFile(t, makeEvidence("quiet"))}
	result, err := verifyEvidenceSet(paths)
	if err != nil || !result.Passed || len(result.Modes) != 4 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	tampered := makeEvidence("dead")
	tampered.Deliveries[0].Attempts[2].SincePreviousMS--
	paths[2] = writeEvidenceFile(t, tampered)
	if _, err := verifyEvidenceSet(paths); err == nil {
		t.Fatal("tampered retry interval was accepted")
	}
}

func TestQuietEvidenceRequiresACompleteZeroRequestWindow(t *testing.T) {
	receiver := newReceiver([]byte(strings.Repeat("s", 32)), "quiet", 0, 0, func() {})
	receiver.startedAt = time.Now().UTC().Add(-31 * time.Second)
	result := receiver.evidence(validMetadata(), "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), 30*time.Second)
	if !result.Passed || result.TotalRequests != 0 || result.ObservationDurationMS != 30_000 {
		t.Fatalf("quiet evidence = %+v", result)
	}
	request := httptest.NewRequest(http.MethodGet, "/unexpected", nil)
	response := httptest.NewRecorder()
	receiver.ServeHTTP(response, request)
	result = receiver.evidence(validMetadata(), "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), 30*time.Second)
	if result.Passed || result.TotalRequests != 1 {
		t.Fatalf("quiet evidence accepted a request: %+v", result)
	}
}

func TestPreflightValidatesWebhookInputsWithoutListening(t *testing.T) {
	directory := t.TempDir()
	metadataPath := filepath.Join(directory, "metadata.json")
	metadataPayload, _ := json.Marshal(validMetadata())
	if err := os.WriteFile(metadataPath, metadataPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	certificatePath, keyPath := writeTestCertificate(t, directory)
	secretPath := filepath.Join(directory, "signing-secret")
	if err := os.WriteFile(secretPath, []byte(strings.Repeat("s", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{ListenAddress: "127.0.0.1:1", TLSCertFile: certificatePath, TLSKeyFile: keyPath,
		SigningSecret: secretPath, MetadataFile: metadataPath, Mode: "success", StopAfter: 3,
		Observation: 30 * time.Second, MaximumRuntime: time.Minute, ShutdownTimeout: time.Second,
		Output: filepath.Join(directory, "evidence.json")}
	if err := preflight(cfg); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	cfg.VerifyEvidence = "success.json,retry.json,dead.json,quiet.json"
	if err := preflight(cfg); err == nil {
		t.Fatal("preflight accepted verify-evidence mode")
	}
}

func timedAttempts(start time.Time, delays []time.Duration, statuses []int) []attemptEvidence {
	result := make([]attemptEvidence, len(delays))
	current := start
	for index, delay := range delays {
		if index > 0 {
			current = current.Add(delay)
		}
		result[index] = attemptEvidence{At: current, ResponseStatus: statuses[index], PayloadConsistent: true}
		if index > 0 {
			result[index].SincePreviousMS = delay.Milliseconds()
		}
	}
	return result
}

func writeEvidenceFile(t *testing.T, item evidence) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.json")
	payload, _ := json.Marshal(item)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sendVerification(t *testing.T, receiver *receiver, secret []byte) {
	t.Helper()
	body := []byte(`{"version":"v1","type":"owndock.alert_notification_channel.verification","channel_id":"channel-1","project_id":"project-1","challenge":"` + strings.Repeat("A", 43) + `"}`)
	response := httptest.NewRecorder()
	receiver.ServeHTTP(response, signedRequest(body, "verification", "", secret))
	if response.Code != http.StatusOK {
		t.Fatalf("verification response=%d", response.Code)
	}
}

func signedRequest(body []byte, event, delivery string, secret []byte) *http.Request {
	request := httptest.NewRequest(http.MethodPost, webhookPath, bytes.NewReader(body))
	request.Header.Set("X-OwnDock-Event", event)
	if delivery != "" {
		request.Header.Set("X-OwnDock-Delivery", delivery)
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	request.Header.Set("X-OwnDock-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	return request
}

func notificationBody(t *testing.T, event, delivery string) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	payload := notificationPayload{Version: "v1", DeliveryID: delivery, Event: event,
		IncidentID: "secret-incident", ProjectID: "secret-project", RuleID: "secret-rule", RuleName: "secret-rule-name",
		Severity: "critical", Status: "open", Metric: "error_rate", Observed: 95, Threshold: 10, OpenedAt: now, UpdatedAt: now}
	if event == "recovered" {
		payload.Status = "resolved"
		payload.ResolvedAt = &now
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func validMetadata() runMetadata {
	images := map[string]string{}
	for _, name := range []string{"server", "agent", "collector", "prometheus", "loki", "tempo"} {
		images[name] = "example.com/owndock/" + name + "@sha256:" + strings.Repeat("a", 64)
	}
	return runMetadata{SchemaVersion: "1.0.0", RunID: "run-1", CandidateVersion: "v1.0.0", CandidateCommit: strings.Repeat("b", 40),
		TopologyID: "topology-1", TopologySHA256: "sha256:" + strings.Repeat("c", 64), ComponentImages: images}
}

func writeTestCertificate(t *testing.T, directory string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(directory, "tls.crt")
	keyPath := filepath.Join(directory, "tls.key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}
