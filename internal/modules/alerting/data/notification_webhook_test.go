package data

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

type notificationSecretResolverStub struct{ endpoint string }

func (r notificationSecretResolverStub) ResolveEndpoint(context.Context, string) (string, error) {
	if r.endpoint != "" {
		return r.endpoint, nil
	}
	return "https://hooks.example.com/verify", nil
}

func (notificationSecretResolverStub) ResolveSigningSecret(context.Context, string) ([]byte, error) {
	return []byte("test-signing-secret"), nil
}

func TestValidateWebhookURLRequiresPublicHTTPSDomain(t *testing.T) {
	valid, authority, err := validateWebhookURL("https://hooks.example.com/owndock?tenant=one")
	if err != nil || valid.Host != "hooks.example.com:443" || authority != "hooks.example.com:443" {
		t.Fatalf("valid endpoint = %v %q %v", valid, authority, err)
	}
	for _, value := range []string{
		"http://hooks.example.com/owndock",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://user:secret@hooks.example.com/hook",
		"https://hooks.example.com./hook",
		" https://hooks.example.com/hook",
	} {
		if _, _, err := validateWebhookURL(value); err == nil {
			t.Errorf("accepted endpoint %q", value)
		}
	}
}

func TestValidateSlackURLRequiresOfficialIncomingWebhook(t *testing.T) {
	valid, authority, err := validateNotificationURL(biz.ChannelKindSlack, "https://hooks.slack.com/services/T000/B000/token_1")
	if err != nil || valid.Host != "hooks.slack.com:443" || authority != "hooks.slack.com:443" {
		t.Fatalf("valid Slack endpoint = %v %q %v", valid, authority, err)
	}
	for _, value := range []string{
		"https://example.com/services/T000/B000/token",
		"https://hooks.slack.com/services/T000/B000/token?redirect=1",
		"https://hooks.slack.com/api/chat.postMessage",
		"https://hooks.slack.com/services/T000/B000",
	} {
		if _, _, err := validateNotificationURL(biz.ChannelKindSlack, value); err == nil {
			t.Errorf("accepted invalid Slack endpoint %q", value)
		}
	}
}

func TestValidateTeamsURLRequiresOfficialWorkflowEndpoint(t *testing.T) {
	validURL := "https://prod-00.westeurope.logic.azure.com/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-10-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=0123456789abcdef0123456789abcdef"
	valid, authority, err := validateNotificationURL(biz.ChannelKindTeams, validURL)
	if err != nil || valid.Host != "prod-00.westeurope.logic.azure.com:443" || authority != "prod-00.westeurope.logic.azure.com:443" {
		t.Fatalf("valid Teams endpoint = %v %q %v", valid, authority, err)
	}
	powerPlatformURL := "https://default123.westus.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=0123456789abcdef0123456789abcdef"
	if _, _, err := validateNotificationURL(biz.ChannelKindTeams, powerPlatformURL); err != nil {
		t.Fatalf("valid Power Platform Teams endpoint rejected: %v", err)
	}
	for _, value := range []string{
		strings.Replace(validURL, "logic.azure.com", "example.com", 1),
		strings.Replace(validURL, "&sig=0123456789abcdef0123456789abcdef", "", 1),
		validURL + "&redirect=https://example.com",
		strings.Replace(validURL, "/triggers/manual/paths/invoke", "/triggers/other/paths/invoke", 1),
		strings.Replace(validURL, "logic.azure.com/", "logic.azure.com:8443/", 1),
		strings.Replace(validURL, "sig=0123456789abcdef0123456789abcdef", "sig=../../invalid-signature", 1),
	} {
		if _, _, err := validateNotificationURL(biz.ChannelKindTeams, value); err == nil {
			t.Errorf("accepted invalid Microsoft Teams endpoint %q", value)
		}
	}
}

func TestWebhookAddressPolicyRejectsNonPublicNetworks(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fe80::1"} {
		if !prohibitedWebhookAddress(netip.MustParseAddr(value)) {
			t.Errorf("accepted prohibited address %s", value)
		}
	}
	if prohibitedWebhookAddress(netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("rejected public documentation address")
	}
}

func TestEnvironmentNotificationSecretResolverUsesBoundedAlias(t *testing.T) {
	resolver := &EnvironmentNotificationSecretResolver{lookup: func(name string) (string, bool) {
		values := map[string]string{
			"OWNDOCK_ALERT_PRIMARY_HOOK_ENDPOINT":          "https://hooks.example.com/notify",
			"OWNDOCK_ALERT_PRIMARY_SIGNING_SIGNING_SECRET": "signing-value",
		}
		value, ok := values[name]
		return value, ok
	}}
	endpoint, err := resolver.ResolveEndpoint(context.Background(), "secret://primary-hook")
	if err != nil || endpoint != "https://hooks.example.com/notify" {
		t.Fatalf("endpoint = %q, %v", endpoint, err)
	}
	secret, err := resolver.ResolveSigningSecret(context.Background(), "secret://primary-signing")
	if err != nil || string(secret) != "signing-value" {
		t.Fatalf("signing secret = %q, %v", secret, err)
	}
	if _, err := resolver.ResolveEndpoint(context.Background(), "secret://../invalid"); err == nil {
		t.Fatal("accepted invalid secret reference")
	}
}

func TestWebhookVerificationRequiresExactChallengeAndSignsRequest(t *testing.T) {
	sender, err := NewWebhookSender(notificationSecretResolverStub{}, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	sender.random = strings.NewReader(strings.Repeat("n", 32))
	sender.do = func(request *http.Request, parsed *url.URL, authority string) (*http.Response, error) {
		if parsed.Hostname() != "hooks.example.com" || authority != "hooks.example.com:443" ||
			request.Header.Get("X-OwnDock-Event") != "verification" {
			t.Fatalf("unexpected request target or headers: %s %s %v", parsed, authority, request.Header)
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		var payload webhookVerificationPayload
		if json.Unmarshal(body, &payload) != nil || payload.ChannelID != "channel-1" ||
			payload.ProjectID != "project-1" || payload.Challenge == "" {
			t.Fatalf("unexpected verification payload: %s", body)
		}
		mac := hmac.New(sha256.New, []byte("test-signing-secret"))
		_, _ = mac.Write(body)
		if request.Header.Get("X-OwnDock-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Fatal("verification request signature is missing or invalid")
		}
		response, _ := json.Marshal(map[string]string{"challenge": payload.Challenge})
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
			Body: io.NopCloser(bytes.NewReader(response)),
		}, nil
	}
	channel := biz.NotificationChannel{
		ID: "channel-1", ProjectID: "project-1", Kind: biz.ChannelKindWebhook, EndpointRef: "secret://primary",
		SigningSecretRef: "secret://primary",
	}
	binding, err := sender.Verify(t.Context(), channel)
	if err != nil || binding == "" {
		t.Fatalf("Verify() binding = %q, error = %v", binding, err)
	}
	channel.VerificationBinding = "stale-binding"
	result := sender.Send(t.Context(), biz.NotificationMessage{EventID: "event-1", Event: biz.NotificationEventOpened, Channel: channel})
	if result.ErrorCode != "endpoint_verification_required" || result.Retryable {
		t.Fatalf("stale binding delivery result = %+v", result)
	}

	sender.do = func(*http.Request, *url.URL, string) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"challenge":"wrong"}`)),
		}, nil
	}
	sender.random = strings.NewReader(strings.Repeat("m", 32))
	if _, err := sender.Verify(t.Context(), channel); err != biz.ErrNotificationVerificationFailed {
		t.Fatalf("challenge mismatch error = %v", err)
	}
}

func TestSlackVerificationSendsTestMessageAndDeliveryUsesSlackPayload(t *testing.T) {
	resolver := notificationSecretResolverStub{endpoint: "https://hooks.slack.com/services/T000/B000/token_1"}
	sender, err := NewWebhookSender(resolver, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	sender.do = func(request *http.Request, parsed *url.URL, authority string) (*http.Response, error) {
		requests++
		if parsed.Hostname() != "hooks.slack.com" || authority != "hooks.slack.com:443" ||
			request.Header.Get("X-OwnDock-Signature") != "" || request.Header.Get("X-OwnDock-Delivery") != "" {
			t.Fatalf("unexpected Slack request: %s %q %v", parsed, authority, request.Header)
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		var payload slackPayload
		if json.Unmarshal(body, &payload) != nil || payload.Text == "" {
			t.Fatalf("invalid Slack payload: %s", body)
		}
		if requests == 1 && !strings.Contains(payload.Text, "notification test") {
			t.Fatalf("verification payload = %q", payload.Text)
		}
		if requests == 2 && (!strings.Contains(payload.Text, "OwnDock alert OPENED") ||
			!strings.Contains(payload.Text, "Rule: CPU &lt;@U123&gt;") || strings.Contains(payload.Text, "<@U123>")) {
			t.Fatalf("delivery payload = %q", payload.Text)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}
	channel := biz.NotificationChannel{
		ID: "channel-slack", ProjectID: "project-1", Name: "Primary Slack",
		Kind: biz.ChannelKindSlack, EndpointRef: "secret://slack",
	}
	binding, err := sender.Verify(t.Context(), channel)
	if err != nil || binding == "" {
		t.Fatalf("Verify() binding = %q, error = %v", binding, err)
	}
	channel.VerificationBinding = binding
	result := sender.Send(t.Context(), biz.NotificationMessage{
		EventID: "event-1", Event: biz.NotificationEventOpened, Channel: channel,
		Incident: biz.Incident{ID: "incident-1", ProjectID: "project-1", RuleName: "CPU <@U123>",
			Severity: biz.SeverityCritical, Status: biz.IncidentOpen,
			Evidence: biz.Evidence{Metric: biz.MetricCPUUsage, Observed: 0.9, Threshold: 0.8}},
	})
	if result.ErrorCode != "" || result.HTTPStatus != http.StatusOK || requests != 2 {
		t.Fatalf("Send() = %+v, requests = %d", result, requests)
	}
}

func TestTeamsVerificationSendsAdaptiveCardAndDeliveryUsesBoundEndpoint(t *testing.T) {
	endpoint := "https://prod-00.westeurope.logic.azure.com/workflows/0123456789abcdef0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-10-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=0123456789abcdef0123456789abcdef"
	sender, err := NewWebhookSender(notificationSecretResolverStub{endpoint: endpoint}, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	sender.do = func(request *http.Request, parsed *url.URL, authority string) (*http.Response, error) {
		requests++
		if parsed.Hostname() != "prod-00.westeurope.logic.azure.com" || authority != "prod-00.westeurope.logic.azure.com:443" ||
			request.Header.Get("X-OwnDock-Signature") != "" || request.Header.Get("X-OwnDock-Delivery") != "" {
			t.Fatalf("unexpected Microsoft Teams request: %s %q %v", parsed, authority, request.Header)
		}
		var payload teamsPayload
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil || payload.Type != "message" || len(payload.Attachments) != 1 ||
			payload.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" ||
			payload.Attachments[0].Content.Type != "AdaptiveCard" || len(payload.Attachments[0].Content.Body) != 2 {
			t.Fatalf("invalid Microsoft Teams payload: %+v error=%v", payload, err)
		}
		card := payload.Attachments[0].Content
		if requests == 1 && card.Body[0].Text != "OwnDock notification test" {
			t.Fatalf("verification card = %+v", card)
		}
		if requests == 2 {
			if card.Body[0].Text != "OwnDock alert OPENED" || card.Body[0].Color != "Attention" ||
				len(card.Body[1].Facts) < 6 || !strings.Contains(card.Body[1].Facts[0].Value, `\[CPU\]`) ||
				strings.Contains(card.Body[1].Facts[0].Value, "https://malicious.example") == false {
				t.Fatalf("delivery card = %+v", card)
			}
		}
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader("accepted"))}, nil
	}
	channel := biz.NotificationChannel{
		ID: "channel-teams", ProjectID: "project-1", Name: "Primary Teams",
		Kind: biz.ChannelKindTeams, EndpointRef: "secret://teams",
	}
	binding, err := sender.Verify(t.Context(), channel)
	if err != nil || binding == "" {
		t.Fatalf("Verify() binding = %q, error = %v", binding, err)
	}
	channel.VerificationBinding = binding
	result := sender.Send(t.Context(), biz.NotificationMessage{
		EventID: "event-1", Event: biz.NotificationEventOpened, Channel: channel,
		Incident: biz.Incident{ID: "incident-1", ProjectID: "project-1", RuleName: "[CPU](https://malicious.example)",
			Severity: biz.SeverityCritical, Status: biz.IncidentOpen,
			Evidence: biz.Evidence{Metric: biz.MetricCPUUsage, Observed: 0.9, Threshold: 0.8}},
	})
	if result.ErrorCode != "" || result.HTTPStatus != http.StatusAccepted || requests != 2 {
		t.Fatalf("Send() = %+v, requests = %d", result, requests)
	}

	channel.VerificationBinding = sender.binding(channel.Kind, endpoint+"changed", nil)
	result = sender.Send(t.Context(), biz.NotificationMessage{EventID: "event-2", Event: biz.NotificationEventOpened, Channel: channel})
	if result.ErrorCode != "endpoint_verification_required" || result.Retryable || requests != 2 {
		t.Fatalf("changed endpoint binding result = %+v, requests = %d", result, requests)
	}
}

func TestPagerDutyVerificationAndIncidentLifecycleUseStableDedupKey(t *testing.T) {
	routingKey := strings.Repeat("A", 32)
	sender, err := NewWebhookSender(notificationSecretResolverStub{endpoint: routingKey}, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	sender.random = strings.NewReader(strings.Repeat("p", 32))
	requests := make([]pagerDutyPayload, 0, 4)
	sender.do = func(request *http.Request, parsed *url.URL, authority string) (*http.Response, error) {
		if parsed.String() != "https://events.pagerduty.com:443/v2/enqueue" || authority != "events.pagerduty.com:443" ||
			request.Header.Get("X-OwnDock-Signature") != "" {
			t.Fatalf("unexpected PagerDuty request: %s %q %v", parsed, authority, request.Header)
		}
		var payload pagerDutyPayload
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil {
			t.Fatalf("decode PagerDuty payload: %v", err)
		}
		requests = append(requests, payload)
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(`{"status":"success"}`))}, nil
	}
	channel := biz.NotificationChannel{
		ID: "channel-pagerduty", ProjectID: "project-1", Name: "Primary on-call",
		Kind: biz.ChannelKindPagerDuty, EndpointRef: "secret://pagerduty",
	}
	binding, err := sender.Verify(t.Context(), channel)
	if err != nil || binding == "" || len(requests) != 2 || requests[0].EventAction != "trigger" ||
		requests[1].EventAction != "resolve" || requests[0].DedupKey != requests[1].DedupKey ||
		requests[0].Payload == nil || requests[0].Payload.Severity != "info" || requests[1].Payload != nil {
		t.Fatalf("Verify() binding=%q error=%v requests=%+v", binding, err, requests)
	}
	channel.VerificationBinding = binding
	incident := biz.Incident{
		ID: "incident-1", ProjectID: "project-1", RuleID: "rule-1", RuleName: "API latency",
		Severity: biz.SeverityCritical, Status: biz.IncidentOpen,
		Scope:    biz.Scope{ApplicationID: "checkout", EnvironmentID: "production"},
		Evidence: biz.Evidence{Metric: biz.MetricLatencyP95, Observed: 1.2, Threshold: 0.8},
	}
	opened := sender.Send(t.Context(), biz.NotificationMessage{
		EventID: "event-open", Event: biz.NotificationEventOpened, Channel: channel, Incident: incident,
	})
	recovered := sender.Send(t.Context(), biz.NotificationMessage{
		EventID: "event-recovered", Event: biz.NotificationEventRecovered, Channel: channel, Incident: incident,
	})
	if opened.ErrorCode != "" || recovered.ErrorCode != "" || opened.HTTPStatus != http.StatusAccepted ||
		recovered.HTTPStatus != http.StatusAccepted || len(requests) != 4 || requests[2].EventAction != "trigger" ||
		requests[3].EventAction != "resolve" || requests[2].DedupKey != requests[3].DedupKey ||
		requests[2].Payload == nil || requests[2].Payload.Severity != "critical" || requests[3].Payload != nil {
		t.Fatalf("delivery opened=%+v recovered=%+v requests=%+v", opened, recovered, requests)
	}
	if requests[2].RoutingKey != routingKey || requests[2].Payload.Summary != "[OwnDock] API latency" ||
		requests[2].Payload.Component != "checkout" || requests[2].Payload.Group != "production" {
		t.Fatalf("unexpected trigger payload: %+v", requests[2])
	}
}

func TestPagerDutyRoutingKeyValidation(t *testing.T) {
	if !validPagerDutyRoutingKey("R015DM1NF3UYE4NSWN8WBF6FS062ZZZZ") {
		t.Fatal("rejected valid PagerDuty routing key")
	}
	for _, value := range []string{"", "short", strings.Repeat("x", 31), strings.Repeat("x", 33), strings.Repeat("x", 31) + "-", strings.Repeat("x", 31) + "\n"} {
		if validPagerDutyRoutingKey(value) {
			t.Errorf("accepted invalid PagerDuty routing key %q", value)
		}
	}
}

func TestMissingTelemetryNotificationDoesNotInventObservedValue(t *testing.T) {
	message := biz.NotificationMessage{EventID: "event-1", Event: biz.NotificationEventOpened,
		Channel: biz.NotificationChannel{ID: "channel-1", Kind: biz.ChannelKindWebhook},
		Incident: biz.Incident{ID: "incident-1", ProjectID: "project-1", RuleID: "rule-1", RuleName: "CPU visibility",
			Evidence: biz.Evidence{Metric: biz.MetricCPUUsage, Threshold: 80, DataStatus: biz.EvidenceUnavailable}},
	}
	body, _, err := notificationBody(message)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["data_status"] != "unavailable" || payload["observed"] != nil {
		t.Fatalf("missing telemetry payload = %s", body)
	}
	if text := string(slackNotificationBody(message)); !strings.Contains(text, "data unavailable") || strings.Contains(text, "threshold 80") {
		t.Fatalf("missing telemetry Slack payload = %s", text)
	}
}

func TestEmailVerificationSendsVisibleTestAndDeliveryUsesVerifiedSMTPBinding(t *testing.T) {
	resolver := notificationSecretResolverStub{endpoint: "ops@example.com"}
	sender, err := NewWebhookSender(resolver, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	configuration := smtpConfiguration{
		Address: "smtp.example.com:587", Host: "smtp.example.com", From: "alerts@example.com",
		Username: "owndock", Password: []byte("secret"), TLSMode: "starttls",
	}
	sender.smtpConfig = func(context.Context) (smtpConfiguration, error) {
		copyOfConfiguration := configuration
		copyOfConfiguration.Password = append([]byte(nil), configuration.Password...)
		return copyOfConfiguration, nil
	}
	messages := 0
	sender.smtpSend = func(_ context.Context, current smtpConfiguration, recipient, subject, body string) error {
		messages++
		if current.identity() != configuration.identity() || recipient != "ops@example.com" ||
			!strings.Contains(subject, "OwnDock") || body == "" {
			t.Fatalf("unexpected email: configuration=%+v recipient=%q subject=%q body=%q", current, recipient, subject, body)
		}
		if messages == 1 && !strings.Contains(body, "notification test") {
			t.Fatalf("verification body = %q", body)
		}
		if messages == 2 && (!strings.Contains(body, "OwnDock alert OPENED") || !strings.Contains(body, "Rule: CPU alert forged")) {
			t.Fatalf("delivery body = %q", body)
		}
		return nil
	}
	channel := biz.NotificationChannel{
		ID: "channel-email", ProjectID: "project-1", Name: "Primary email",
		Kind: biz.ChannelKindEmail, EndpointRef: "secret://email",
	}
	binding, err := sender.Verify(t.Context(), channel)
	if err != nil || binding == "" {
		t.Fatalf("Verify() binding = %q, error = %v", binding, err)
	}
	channel.VerificationBinding = binding
	result := sender.Send(t.Context(), biz.NotificationMessage{
		EventID: "event-1", Event: biz.NotificationEventOpened, Channel: channel,
		Incident: biz.Incident{ID: "incident-1", ProjectID: "project-1", RuleName: "CPU alert\r\nforged",
			Severity: biz.SeverityCritical, Status: biz.IncidentOpen,
			Evidence: biz.Evidence{Metric: biz.MetricCPUUsage, Observed: 0.9, Threshold: 0.8}},
	})
	if result.ErrorCode != "" || result.Retryable || messages != 2 {
		t.Fatalf("Send() = %+v, messages = %d", result, messages)
	}

	changed := configuration
	changed.From = "other@example.com"
	sender.smtpConfig = func(context.Context) (smtpConfiguration, error) { return changed, nil }
	result = sender.Send(t.Context(), biz.NotificationMessage{EventID: "event-2", Event: biz.NotificationEventOpened, Channel: channel})
	if result.ErrorCode != "endpoint_verification_required" || result.Retryable || messages != 2 {
		t.Fatalf("changed SMTP binding result = %+v, messages = %d", result, messages)
	}
}

func TestEnvironmentSMTPConfigurationRequiresTLSAndFileSecret(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "smtp-password")
	if err := os.WriteFile(secretPath, []byte("smtp-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OWNDOCK_ALERT_SMTP_ADDRESS", "smtp.example.com:587")
	t.Setenv("OWNDOCK_ALERT_SMTP_FROM", "alerts@example.com")
	t.Setenv("OWNDOCK_ALERT_SMTP_USERNAME", "owndock")
	t.Setenv("OWNDOCK_ALERT_SMTP_PASSWORD_FILE", secretPath)
	t.Setenv("OWNDOCK_ALERT_SMTP_TLS_MODE", "starttls")
	configuration, err := environmentSMTPConfiguration(t.Context())
	if err != nil || configuration.Host != "smtp.example.com" || string(configuration.Password) != "smtp-secret" {
		t.Fatalf("SMTP configuration = %+v, %v", configuration, err)
	}
	clear(configuration.Password)

	t.Setenv("OWNDOCK_ALERT_SMTP_TLS_MODE", "plain")
	if _, err := environmentSMTPConfiguration(t.Context()); err == nil {
		t.Fatal("accepted plaintext SMTP transport")
	}
}

func TestEmailAddressAndMessageHeaderValidation(t *testing.T) {
	for _, value := range []string{"", "Ops <ops@example.com>", "ops@example.com\r\nBcc: victim@example.com", "not-an-address"} {
		if _, err := validateEmailAddress(value); err == nil {
			t.Errorf("accepted invalid email address %q", value)
		}
	}
	message := buildEmailMessage("alerts@example.com", "ops@example.com", "Alert\r\nBcc: victim@example.com", "line one\nline two")
	if strings.Contains(message, "\r\nBcc:") || !strings.Contains(message, "line one\r\nline two") {
		t.Fatalf("unsafe or malformed email = %q", message)
	}
}
