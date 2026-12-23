package data

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
	"github.com/owndock/owndock/internal/shared/secretref"
)

var ErrNotificationSecretUnavailable = errors.New("alert notification secret is unavailable")

type NotificationSecretResolver interface {
	ResolveEndpoint(context.Context, string) (string, error)
	ResolveSigningSecret(context.Context, string) ([]byte, error)
}

type EnvironmentNotificationSecretResolver struct{ lookup func(string) (string, bool) }

func NewEnvironmentNotificationSecretResolver() *EnvironmentNotificationSecretResolver {
	return &EnvironmentNotificationSecretResolver{lookup: os.LookupEnv}
}

func (r *EnvironmentNotificationSecretResolver) ResolveEndpoint(ctx context.Context, reference string) (string, error) {
	return r.resolve(ctx, reference, "_ENDPOINT")
}

func (r *EnvironmentNotificationSecretResolver) ResolveSigningSecret(ctx context.Context, reference string) ([]byte, error) {
	value, err := r.resolve(ctx, reference, "_SIGNING_SECRET")
	if err != nil {
		return nil, err
	}
	return []byte(value), nil
}

func (r *EnvironmentNotificationSecretResolver) resolve(ctx context.Context, reference, suffix string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	alias, err := secretref.Alias(reference)
	if err != nil || r == nil || r.lookup == nil {
		return "", ErrNotificationSecretUnavailable
	}
	name := "OWNDOCK_ALERT_" + strings.ToUpper(strings.ReplaceAll(alias, "-", "_")) + suffix
	value, ok := r.lookup(name)
	if !ok || strings.TrimSpace(value) == "" {
		return "", ErrNotificationSecretUnavailable
	}
	return value, nil
}

type webhookResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type WebhookSender struct {
	secrets         NotificationSecretResolver
	resolver        webhookResolver
	dialer          *net.Dialer
	random          io.Reader
	verificationKey []byte
	do              func(*http.Request, *url.URL, string) (*http.Response, error)
	smtpConfig      func(context.Context) (smtpConfiguration, error)
	smtpSend        func(context.Context, smtpConfiguration, string, string, string) error
}

func NewWebhookSender(secrets NotificationSecretResolver, verificationKey []byte) (*WebhookSender, error) {
	if secrets == nil || len(verificationKey) < 32 {
		return nil, errors.New("alert webhook sender is unavailable")
	}
	return &WebhookSender{
		secrets: secrets, resolver: net.DefaultResolver, dialer: &net.Dialer{Timeout: 5 * time.Second},
		random: rand.Reader, verificationKey: append([]byte(nil), verificationKey...),
		smtpConfig: environmentSMTPConfiguration, smtpSend: sendSMTPMessage,
	}, nil
}

type webhookPayload struct {
	Version         string                    `json:"version"`
	DeliveryID      string                    `json:"delivery_id"`
	Event           biz.NotificationEventKind `json:"event"`
	IncidentID      string                    `json:"incident_id"`
	ProjectID       string                    `json:"project_id"`
	RuleID          string                    `json:"rule_id"`
	RuleName        string                    `json:"rule_name"`
	Severity        biz.Severity              `json:"severity"`
	Status          biz.IncidentStatus        `json:"status"`
	ApplicationID   string                    `json:"application_id,omitempty"`
	EnvironmentID   string                    `json:"environment_id,omitempty"`
	RuntimeTargetID string                    `json:"runtime_target_id,omitempty"`
	InstanceID      string                    `json:"instance_id,omitempty"`
	Metric          biz.Metric                `json:"metric"`
	Observed        *float64                  `json:"observed,omitempty"`
	Threshold       float64                   `json:"threshold"`
	DataStatus      biz.EvidenceDataStatus    `json:"data_status,omitempty"`
	SLOBurnRate     *webhookSLOBurnRate       `json:"slo_burn_rate,omitempty"`
	OpenedAt        time.Time                 `json:"opened_at"`
	UpdatedAt       time.Time                 `json:"updated_at"`
	ResolvedAt      *time.Time                `json:"resolved_at,omitempty"`
}

type webhookSLOBurnRate struct {
	SLOID         string  `json:"slo_id"`
	ShortWindow   string  `json:"short_window"`
	LongWindow    string  `json:"long_window"`
	ShortBurnRate float64 `json:"short_burn_rate"`
	LongBurnRate  float64 `json:"long_burn_rate"`
}

type slackPayload struct {
	Text string `json:"text"`
}

type teamsPayload struct {
	Type        string            `json:"type"`
	Attachments []teamsAttachment `json:"attachments"`
}

type teamsAttachment struct {
	ContentType string            `json:"contentType"`
	ContentURL  *string           `json:"contentUrl"`
	Content     teamsAdaptiveCard `json:"content"`
}

type teamsAdaptiveCard struct {
	Schema  string             `json:"$schema"`
	Type    string             `json:"type"`
	Version string             `json:"version"`
	Body    []teamsCardElement `json:"body"`
}

type teamsCardElement struct {
	Type   string      `json:"type"`
	Text   string      `json:"text,omitempty"`
	Weight string      `json:"weight,omitempty"`
	Size   string      `json:"size,omitempty"`
	Color  string      `json:"color,omitempty"`
	Wrap   bool        `json:"wrap,omitempty"`
	Facts  []teamsFact `json:"facts,omitempty"`
}

type teamsFact struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

const pagerDutyEventsURL = "https://events.pagerduty.com/v2/enqueue"

type pagerDutyPayload struct {
	RoutingKey  string                   `json:"routing_key"`
	EventAction string                   `json:"event_action"`
	DedupKey    string                   `json:"dedup_key"`
	Payload     *pagerDutyTriggerPayload `json:"payload,omitempty"`
	Client      string                   `json:"client,omitempty"`
}

type pagerDutyTriggerPayload struct {
	Summary       string            `json:"summary"`
	Source        string            `json:"source"`
	Severity      string            `json:"severity"`
	Timestamp     string            `json:"timestamp,omitempty"`
	Component     string            `json:"component,omitempty"`
	Group         string            `json:"group,omitempty"`
	Class         string            `json:"class,omitempty"`
	CustomDetails map[string]string `json:"custom_details,omitempty"`
}

func (s *WebhookSender) Send(ctx context.Context, message biz.NotificationMessage) biz.NotificationSendResult {
	if s == nil || s.secrets == nil || !message.Channel.Kind.Valid() {
		return biz.NotificationSendResult{ErrorCode: "invalid_payload", Retryable: false}
	}
	endpoint, err := s.secrets.ResolveEndpoint(ctx, message.Channel.EndpointRef)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "endpoint_secret_unavailable", Retryable: true}
	}
	if message.Channel.Kind == biz.ChannelKindEmail {
		return s.sendEmail(ctx, message, endpoint)
	}
	if message.Channel.Kind == biz.ChannelKindPagerDuty {
		return s.sendPagerDuty(ctx, message, endpoint)
	}
	parsed, authority, err := validateNotificationURL(message.Channel.Kind, endpoint)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	var signingSecret []byte
	if (message.Channel.Kind == biz.ChannelKindSlack || message.Channel.Kind == biz.ChannelKindTeams || message.Channel.Kind.ChatRobot()) &&
		message.Channel.SigningSecretRef != "" {
		return biz.NotificationSendResult{ErrorCode: "invalid_payload", Retryable: false}
	}
	if message.Channel.SigningSecretRef != "" {
		signingSecret, err = s.secrets.ResolveSigningSecret(ctx, message.Channel.SigningSecretRef)
		if err != nil {
			return biz.NotificationSendResult{ErrorCode: "signing_secret_unavailable", Retryable: true}
		}
		defer clear(signingSecret)
	}
	if !hmac.Equal([]byte(message.Channel.VerificationBinding), []byte(s.binding(message.Channel.Kind, endpoint, signingSecret))) {
		return biz.NotificationSendResult{ErrorCode: "endpoint_verification_required", Retryable: false}
	}
	body, deliveryID, err := notificationBody(message)
	maximumBody := 32 * 1024
	if message.Channel.Kind == biz.ChannelKindTeams {
		maximumBody = 28 * 1024
	}
	if err != nil || len(body) > maximumBody {
		return biz.NotificationSendResult{ErrorCode: "invalid_payload", Retryable: false}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "OwnDock-Alert-Notifier/1")
	if message.Channel.Kind == biz.ChannelKindWebhook {
		request.Header.Set("X-OwnDock-Delivery", deliveryID)
		request.Header.Set("X-OwnDock-Event", string(message.Event))
		if len(signingSecret) > 0 {
			signWebhookBody(signingSecret, body, request.Header)
		}
	}
	response, err := s.execute(request, parsed, authority)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "delivery_unavailable", Retryable: true}
	}
	defer response.Body.Close()
	if message.Channel.Kind.ChatRobot() && response.StatusCode >= 200 && response.StatusCode < 300 {
		if response.StatusCode != 200 || !chatAccepted(message.Channel.Kind, response.Body) {
			return biz.NotificationSendResult{HTTPStatus: response.StatusCode, ErrorCode: "endpoint_rejected"}
		}
		return biz.NotificationSendResult{HTTPStatus: response.StatusCode}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return biz.NotificationSendResult{HTTPStatus: response.StatusCode}
	}
	retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	return biz.NotificationSendResult{HTTPStatus: response.StatusCode, ErrorCode: "endpoint_rejected", Retryable: retryable}
}

func (s *WebhookSender) sendPagerDuty(ctx context.Context, message biz.NotificationMessage, routingKey string) biz.NotificationSendResult {
	if message.Channel.SigningSecretRef != "" || !validPagerDutyRoutingKey(routingKey) {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	if !hmac.Equal([]byte(message.Channel.VerificationBinding), []byte(s.binding(message.Channel.Kind, routingKey, nil))) {
		return biz.NotificationSendResult{ErrorCode: "endpoint_verification_required", Retryable: false}
	}
	payload := pagerDutyNotification(message, routingKey)
	return s.sendPagerDutyPayload(ctx, payload)
}

func pagerDutyNotification(message biz.NotificationMessage, routingKey string) pagerDutyPayload {
	dedupKey := pagerDutyDedupKey(message.Incident.ProjectID, message.Incident.ID)
	payload := pagerDutyPayload{RoutingKey: routingKey, DedupKey: dedupKey, Client: "OwnDock"}
	if message.Event == biz.NotificationEventRecovered {
		payload.EventAction = "resolve"
		return payload
	}
	incident := message.Incident
	payload.EventAction = "trigger"
	payload.Payload = &pagerDutyTriggerPayload{
		Summary:  singleLine("[OwnDock] "+incident.RuleName, 1024),
		Source:   singleLine("OwnDock project "+incident.ProjectID, 1024),
		Severity: string(incident.Severity), Timestamp: incident.UpdatedAt.UTC().Format(time.RFC3339Nano),
		Component: singleLine(incident.Scope.ApplicationID, 255), Group: singleLine(incident.Scope.EnvironmentID, 255),
		Class:         singleLine(string(incident.Evidence.Metric), 255),
		CustomDetails: map[string]string{"incident_id": incident.ID, "rule_id": incident.RuleID},
	}
	if incident.Evidence.DataStatus.Valid() {
		payload.Payload.CustomDetails["data_status"] = string(incident.Evidence.DataStatus)
	} else {
		payload.Payload.CustomDetails["observed"] = strconv.FormatFloat(incident.Evidence.Observed, 'g', -1, 64)
		payload.Payload.CustomDetails["threshold"] = strconv.FormatFloat(incident.Evidence.Threshold, 'g', -1, 64)
	}
	return payload
}

func pagerDutyDedupKey(projectID, incidentID string) string {
	digest := sha256.Sum256([]byte(projectID + "\x00" + incidentID))
	return "owndock-" + hex.EncodeToString(digest[:])
}

func validPagerDutyRoutingKey(value string) bool {
	if len(value) != 32 || value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func (s *WebhookSender) sendPagerDutyPayload(ctx context.Context, payload pagerDutyPayload) biz.NotificationSendResult {
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 32*1024 {
		return biz.NotificationSendResult{ErrorCode: "invalid_payload", Retryable: false}
	}
	parsed, authority, err := validateWebhookURL(pagerDutyEventsURL)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "OwnDock-Alert-Notifier/1")
	response, err := s.execute(request, parsed, authority)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "delivery_unavailable", Retryable: true}
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return biz.NotificationSendResult{HTTPStatus: response.StatusCode}
	}
	retryable := response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	return biz.NotificationSendResult{HTTPStatus: response.StatusCode, ErrorCode: "endpoint_rejected", Retryable: retryable}
}

func (s *WebhookSender) sendEmail(ctx context.Context, message biz.NotificationMessage, recipient string) biz.NotificationSendResult {
	if message.Channel.SigningSecretRef != "" || s.smtpConfig == nil || s.smtpSend == nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_payload", Retryable: false}
	}
	if _, err := validateEmailAddress(recipient); err != nil {
		return biz.NotificationSendResult{ErrorCode: "invalid_endpoint", Retryable: false}
	}
	configuration, err := s.smtpConfig(ctx)
	if err != nil {
		return biz.NotificationSendResult{ErrorCode: "email_configuration_unavailable", Retryable: true}
	}
	defer clear(configuration.Password)
	if !hmac.Equal([]byte(message.Channel.VerificationBinding), []byte(s.binding(message.Channel.Kind, recipient, []byte(configuration.identity())))) {
		return biz.NotificationSendResult{ErrorCode: "endpoint_verification_required", Retryable: false}
	}
	subject, body := emailNotification(message)
	if err := s.smtpSend(ctx, configuration, recipient, subject, body); err != nil {
		return biz.NotificationSendResult{ErrorCode: "delivery_unavailable", Retryable: retryableSMTPError(err)}
	}
	return biz.NotificationSendResult{}
}

func notificationBody(message biz.NotificationMessage) ([]byte, string, error) {
	deliveryID := message.EventID + ":" + message.Channel.ID
	if message.Channel.Kind.ChatRobot() {
		body, e := chatPayload(message.Channel.Kind, chatText(message))
		return body, deliveryID, e
	}
	if message.Channel.Kind == biz.ChannelKindSlack {
		return slackNotificationBody(message), deliveryID, nil
	}
	if message.Channel.Kind == biz.ChannelKindTeams {
		return teamsNotificationBody(message), deliveryID, nil
	}
	payload := webhookPayload{
		Version: "v1", DeliveryID: deliveryID, Event: message.Event,
		IncidentID: message.Incident.ID, ProjectID: message.Incident.ProjectID,
		RuleID: message.Incident.RuleID, RuleName: message.Incident.RuleName,
		Severity: message.Incident.Severity, Status: message.Incident.Status,
		ApplicationID: message.Incident.Scope.ApplicationID, EnvironmentID: message.Incident.Scope.EnvironmentID,
		RuntimeTargetID: message.Incident.Scope.RuntimeTargetID, InstanceID: message.Incident.Scope.InstanceID,
		Metric: message.Incident.Evidence.Metric, DataStatus: message.Incident.Evidence.DataStatus,
		Threshold: message.Incident.Evidence.Threshold, OpenedAt: message.Incident.OpenedAt,
		UpdatedAt: message.Incident.UpdatedAt, ResolvedAt: message.Incident.ResolvedAt,
	}
	if !message.Incident.Evidence.DataStatus.Valid() {
		observed := message.Incident.Evidence.Observed
		payload.Observed = &observed
	}
	if message.Incident.Evidence.SLOBurnRate != nil {
		payload.SLOBurnRate = &webhookSLOBurnRate{SLOID: message.Incident.Evidence.SLOBurnRate.SLOID,
			ShortWindow:   biz.FormatSLOBurnWindow(message.Incident.Evidence.SLOBurnRate.ShortWindow),
			LongWindow:    biz.FormatSLOBurnWindow(message.Incident.Evidence.SLOBurnRate.LongWindow),
			ShortBurnRate: message.Incident.Evidence.SLOBurnRate.ShortBurnRate,
			LongBurnRate:  message.Incident.Evidence.SLOBurnRate.LongBurnRate}
	}
	body, err := json.Marshal(payload)
	return body, deliveryID, err
}

func slackNotificationBody(message biz.NotificationMessage) []byte {
	incident := message.Incident
	lines := []string{
		fmt.Sprintf("OwnDock alert %s", strings.ToUpper(string(message.Event))),
		"Rule: " + slackEscapeText(incident.RuleName),
		"Severity: " + strings.ToUpper(string(incident.Severity)),
		"Status: " + string(incident.Status),
		notificationEvidenceText(incident.Evidence),
		"Project: " + slackEscapeText(incident.ProjectID),
		"Incident: " + slackEscapeText(incident.ID),
	}
	if incident.Scope.ApplicationID != "" {
		lines = append(lines, "Application: "+slackEscapeText(incident.Scope.ApplicationID))
	}
	if incident.Scope.EnvironmentID != "" {
		lines = append(lines, "Environment: "+slackEscapeText(incident.Scope.EnvironmentID))
	}
	if incident.Evidence.SLOBurnRate != nil {
		evidence := incident.Evidence.SLOBurnRate
		lines = append(lines, fmt.Sprintf("SLO burn: %s=%s×, %s=%s×",
			biz.FormatSLOBurnWindow(evidence.ShortWindow), strconv.FormatFloat(evidence.ShortBurnRate, 'g', -1, 64),
			biz.FormatSLOBurnWindow(evidence.LongWindow), strconv.FormatFloat(evidence.LongBurnRate, 'g', -1, 64)))
	}
	body, _ := json.Marshal(slackPayload{Text: strings.Join(lines, "\n")})
	return body
}

func slackEscapeText(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	return strings.ReplaceAll(value, ">", "&gt;")
}

func teamsNotificationBody(message biz.NotificationMessage) []byte {
	incident := message.Incident
	facts := []teamsFact{
		{Title: "Rule", Value: teamsEscapeText(incident.RuleName)},
		{Title: "Severity", Value: strings.ToUpper(string(incident.Severity))},
		{Title: "Status", Value: string(incident.Status)},
		{Title: "Evidence", Value: teamsEscapeText(notificationEvidenceText(incident.Evidence))},
		{Title: "Project", Value: teamsEscapeText(incident.ProjectID)},
		{Title: "Incident", Value: teamsEscapeText(incident.ID)},
	}
	if incident.Scope.ApplicationID != "" {
		facts = append(facts, teamsFact{Title: "Application", Value: teamsEscapeText(incident.Scope.ApplicationID)})
	}
	if incident.Scope.EnvironmentID != "" {
		facts = append(facts, teamsFact{Title: "Environment", Value: teamsEscapeText(incident.Scope.EnvironmentID)})
	}
	if incident.Evidence.SLOBurnRate != nil {
		evidence := incident.Evidence.SLOBurnRate
		facts = append(facts, teamsFact{Title: "SLO burn", Value: teamsEscapeText(fmt.Sprintf("%s=%s×, %s=%s×",
			biz.FormatSLOBurnWindow(evidence.ShortWindow), strconv.FormatFloat(evidence.ShortBurnRate, 'g', -1, 64),
			biz.FormatSLOBurnWindow(evidence.LongWindow), strconv.FormatFloat(evidence.LongBurnRate, 'g', -1, 64)))})
	}
	color := "Attention"
	if message.Event == biz.NotificationEventRecovered {
		color = "Good"
	}
	return marshalTeamsCard("OwnDock alert "+strings.ToUpper(string(message.Event)), color, facts)
}

func notificationEvidenceText(evidence biz.Evidence) string {
	if evidence.DataStatus.Valid() {
		return fmt.Sprintf("Metric: %s (data %s)", evidence.Metric, evidence.DataStatus)
	}
	return fmt.Sprintf("Metric: %s %s (threshold %s)", evidence.Metric,
		strconv.FormatFloat(evidence.Observed, 'g', -1, 64),
		strconv.FormatFloat(evidence.Threshold, 'g', -1, 64))
}

func teamsVerificationBody(channelName string) []byte {
	return marshalTeamsCard("OwnDock notification test", "Accent", []teamsFact{{
		Title: "Channel", Value: teamsEscapeText(channelName),
	}})
}

func marshalTeamsCard(title, color string, facts []teamsFact) []byte {
	payload := teamsPayload{Type: "message", Attachments: []teamsAttachment{{
		ContentType: "application/vnd.microsoft.card.adaptive",
		Content: teamsAdaptiveCard{
			Schema: "https://adaptivecards.io/schemas/adaptive-card.json", Type: "AdaptiveCard", Version: "1.2",
			Body: []teamsCardElement{
				{Type: "TextBlock", Text: title, Weight: "Bolder", Size: "Medium", Color: color, Wrap: true},
				{Type: "FactSet", Facts: facts},
			},
		},
	}}}
	body, _ := json.Marshal(payload)
	return body
}

func teamsEscapeText(value string) string {
	value = singleLine(value, 1024)
	replacer := strings.NewReplacer(
		"\\", "\\\\", "*", "\\*", "_", "\\_", "`", "\\`",
		"[", "\\[", "]", "\\]", "<", "\\<", ">", "\\>",
	)
	return replacer.Replace(value)
}

type webhookVerificationPayload struct {
	Version   string `json:"version"`
	Type      string `json:"type"`
	ChannelID string `json:"channel_id"`
	ProjectID string `json:"project_id"`
	Challenge string `json:"challenge"`
}

func (s *WebhookSender) Verify(ctx context.Context, channel biz.NotificationChannel) (string, error) {
	if s == nil || s.secrets == nil || s.random == nil || len(s.verificationKey) < 32 || !channel.Kind.Valid() {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	verificationContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoint, err := s.secrets.ResolveEndpoint(verificationContext, channel.EndpointRef)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	if channel.Kind == biz.ChannelKindEmail {
		return s.verifyEmail(verificationContext, channel, endpoint)
	}
	if channel.Kind == biz.ChannelKindPagerDuty {
		return s.verifyPagerDuty(verificationContext, channel, endpoint)
	}
	parsed, authority, err := validateNotificationURL(channel.Kind, endpoint)
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	if channel.Kind.ChatRobot() {
		return s.verifyChat(verificationContext, channel, endpoint, parsed, authority)
	}
	if channel.Kind == biz.ChannelKindSlack {
		if channel.SigningSecretRef != "" {
			return "", biz.ErrNotificationVerificationFailed
		}
		return s.verifySlack(verificationContext, channel, endpoint, parsed, authority)
	}
	if channel.Kind == biz.ChannelKindTeams {
		if channel.SigningSecretRef != "" {
			return "", biz.ErrNotificationVerificationFailed
		}
		return s.verifyTeams(verificationContext, channel, endpoint, parsed, authority)
	}
	var signingSecret []byte
	if channel.SigningSecretRef != "" {
		signingSecret, err = s.secrets.ResolveSigningSecret(verificationContext, channel.SigningSecretRef)
		if err != nil {
			return "", biz.ErrNotificationVerificationUnavailable
		}
		defer clear(signingSecret)
	}
	binding := s.binding(channel.Kind, endpoint, signingSecret)
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	challenge := base64.RawURLEncoding.EncodeToString(nonce)
	clear(nonce)
	payload := webhookVerificationPayload{
		Version: "v1", Type: "owndock.alert_notification_channel.verification",
		ChannelID: channel.ID, ProjectID: channel.ProjectID, Challenge: challenge,
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 4096 {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	request, err := http.NewRequestWithContext(verificationContext, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "OwnDock-Alert-Notifier/1")
	request.Header.Set("X-OwnDock-Event", "verification")
	if len(signingSecret) > 0 {
		signWebhookBody(signingSecret, body, request.Header)
	}
	response, err := s.execute(request, parsed, authority)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return "", biz.ErrNotificationVerificationFailed
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return "", biz.ErrNotificationVerificationFailed
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(responseBody) > 4096 {
		return "", biz.ErrNotificationVerificationFailed
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	var reply struct {
		Challenge string `json:"challenge"`
	}
	if decoder.Decode(&reply) != nil || reply.Challenge != challenge {
		return "", biz.ErrNotificationVerificationFailed
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", biz.ErrNotificationVerificationFailed
	}
	return binding, nil
}

func (s *WebhookSender) verifyPagerDuty(ctx context.Context, channel biz.NotificationChannel, routingKey string) (string, error) {
	if channel.SigningSecretRef != "" || !validPagerDutyRoutingKey(routingKey) {
		return "", biz.ErrNotificationVerificationFailed
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	dedupKey := pagerDutyDedupKey(channel.ID, base64.RawURLEncoding.EncodeToString(nonce))
	clear(nonce)
	trigger := pagerDutyPayload{
		RoutingKey: routingKey, EventAction: "trigger", DedupKey: dedupKey, Client: "OwnDock",
		Payload: &pagerDutyTriggerPayload{
			Summary: "[OwnDock] Notification test: " + singleLine(channel.Name, 900),
			Source:  "OwnDock notification channel verification", Severity: "info",
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Class: "notification_test",
		},
	}
	triggerResult := s.sendPagerDutyPayload(ctx, trigger)
	if triggerResult.ErrorCode != "" {
		if triggerResult.Retryable {
			return "", biz.ErrNotificationVerificationUnavailable
		}
		return "", biz.ErrNotificationVerificationFailed
	}
	resolveResult := s.sendPagerDutyPayload(ctx, pagerDutyPayload{
		RoutingKey: routingKey, EventAction: "resolve", DedupKey: dedupKey, Client: "OwnDock",
	})
	if resolveResult.ErrorCode != "" {
		if resolveResult.Retryable {
			return "", biz.ErrNotificationVerificationUnavailable
		}
		return "", biz.ErrNotificationVerificationFailed
	}
	return s.binding(channel.Kind, routingKey, nil), nil
}

func (s *WebhookSender) verifyEmail(ctx context.Context, channel biz.NotificationChannel, recipient string) (string, error) {
	if channel.SigningSecretRef != "" || s.smtpConfig == nil || s.smtpSend == nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	if _, err := validateEmailAddress(recipient); err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	configuration, err := s.smtpConfig(ctx)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	defer clear(configuration.Password)
	subject := "[OwnDock] Notification test"
	body := "OwnDock notification test for channel: " + singleLine(channel.Name, 300) + "\n\nIf you received this message, return to OwnDock and enable the channel."
	if err := s.smtpSend(ctx, configuration, recipient, subject, body); err != nil {
		if retryableSMTPError(err) {
			return "", biz.ErrNotificationVerificationUnavailable
		}
		return "", biz.ErrNotificationVerificationFailed
	}
	return s.binding(channel.Kind, recipient, []byte(configuration.identity())), nil
}

func (s *WebhookSender) verifySlack(ctx context.Context, channel biz.NotificationChannel, endpoint string, parsed *url.URL, authority string) (string, error) {
	body, err := json.Marshal(slackPayload{Text: "OwnDock notification test for channel: " + slackEscapeText(channel.Name)})
	if err != nil || len(body) > 4096 {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "OwnDock-Alert-Notifier/1")
	response, err := s.execute(request, parsed, authority)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	defer response.Body.Close()
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
	if readErr != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", biz.ErrNotificationVerificationFailed
	}
	return s.binding(channel.Kind, endpoint, nil), nil
}

func (s *WebhookSender) verifyTeams(ctx context.Context, channel biz.NotificationChannel, endpoint string, parsed *url.URL, authority string) (string, error) {
	body := teamsVerificationBody(channel.Name)
	if len(body) == 0 || len(body) > 28*1024 {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return "", biz.ErrNotificationVerificationFailed
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "OwnDock-Alert-Notifier/1")
	response, err := s.execute(request, parsed, authority)
	if err != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	defer response.Body.Close()
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
	if readErr != nil {
		return "", biz.ErrNotificationVerificationUnavailable
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", biz.ErrNotificationVerificationFailed
	}
	return s.binding(channel.Kind, endpoint, nil), nil
}

func signWebhookBody(secret, body []byte, header http.Header) {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	header.Set("X-OwnDock-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
}

func (s *WebhookSender) binding(kind biz.ChannelKind, endpoint string, signingSecret []byte) string {
	mac := hmac.New(sha256.New, s.verificationKey)
	domain := "owndock.alert.webhook.binding.v1"
	if kind.ChatRobot() {
		domain = "owndock.alert." + string(kind) + ".binding.v1"
	}
	if kind == biz.ChannelKindSlack {
		domain = "owndock.alert.slack.binding.v1"
	} else if kind == biz.ChannelKindEmail {
		domain = "owndock.alert.email.binding.v1"
	} else if kind == biz.ChannelKindPagerDuty {
		domain = "owndock.alert.pagerduty.binding.v1"
	} else if kind == biz.ChannelKindTeams {
		domain = "owndock.alert.teams.binding.v1"
	}
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(endpoint))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(signingSecret)
	return hex.EncodeToString(mac.Sum(nil))
}

func validateNotificationURL(kind biz.ChannelKind, value string) (*url.URL, string, error) {
	parsed, authority, err := validateWebhookURL(value)
	if err != nil || kind == biz.ChannelKindWebhook {
		return parsed, authority, err
	}
	if kind.ChatRobot() && validChatEndpoint(kind, parsed) {
		return parsed, authority, nil
	}
	if kind == biz.ChannelKindSlack {
		if parsed.RawQuery != "" ||
			(parsed.Hostname() != "hooks.slack.com" && parsed.Hostname() != "hooks.slack-gov.com") ||
			!validSlackWebhookPath(parsed.Path) {
			return nil, "", errors.New("invalid Slack endpoint")
		}
		return parsed, authority, nil
	}
	if kind == biz.ChannelKindTeams {
		if !validTeamsWorkflowURL(parsed) {
			return nil, "", errors.New("invalid Microsoft Teams Workflow endpoint")
		}
		return parsed, authority, nil
	}
	return nil, "", errors.New("invalid notification endpoint kind")
}

func validSlackWebhookPath(value string) bool {
	parts := strings.Split(strings.TrimPrefix(value, "/services/"), "/")
	if !strings.HasPrefix(value, "/services/") || len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 128 {
			return false
		}
		for _, character := range part {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
				(character < '0' || character > '9') && character != '-' && character != '_' {
				return false
			}
		}
	}
	return true
}

func validTeamsWorkflowURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Port() != "443" || parsed.RawQuery == "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if !(strings.HasSuffix(host, ".logic.azure.com") ||
		strings.HasSuffix(host, ".environment.api.powerplatform.com")) {
		return false
	}
	segments := strings.Split(strings.Trim(parsed.EscapedPath(), "/"), "/")
	workflowIndex := -1
	for index, segment := range segments {
		if segment == "workflows" {
			workflowIndex = index
		}
	}
	if workflowIndex < 0 || len(segments) != workflowIndex+6 || segments[workflowIndex+2] != "triggers" ||
		segments[workflowIndex+3] != "manual" || segments[workflowIndex+4] != "paths" ||
		segments[workflowIndex+5] != "invoke" || !validTeamsWorkflowID(segments[workflowIndex+1]) {
		return false
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query) != 4 {
		return false
	}
	for _, key := range []string{"api-version", "sp", "sv", "sig"} {
		if len(query[key]) != 1 || query.Get(key) == "" {
			return false
		}
	}
	if len(query.Get("api-version")) > 32 || len(query.Get("sp")) > 128 || len(query.Get("sv")) > 16 {
		return false
	}
	signature := query.Get("sig")
	if len(signature) < 20 || len(signature) > 512 {
		return false
	}
	for _, character := range signature {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func validTeamsWorkflowID(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func (s *WebhookSender) execute(request *http.Request, parsed *url.URL, authority string) (*http.Response, error) {
	if s.do != nil {
		return s.do(request, parsed, authority)
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false,
		DialTLSContext: func(dialContext context.Context, network, address string) (net.Conn, error) {
			if address != authority {
				return nil, errors.New("destination denied")
			}
			addresses, lookupErr := s.resolver.LookupNetIP(dialContext, "ip", parsed.Hostname())
			if lookupErr != nil || len(addresses) == 0 {
				return nil, errors.New("destination unavailable")
			}
			for _, address := range addresses {
				if prohibitedWebhookAddress(address) {
					return nil, errors.New("destination denied")
				}
			}
			connection, dialErr := s.dialer.DialContext(dialContext, "tcp", net.JoinHostPort(addresses[0].String(), parsed.Port()))
			if dialErr != nil {
				return nil, errors.New("destination unavailable")
			}
			tlsConnection := tls.Client(connection, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()})
			if handshakeErr := tlsConnection.HandshakeContext(dialContext); handshakeErr != nil {
				_ = connection.Close()
				return nil, errors.New("destination unavailable")
			}
			return tlsConnection, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client.Do(request)
}

func validateWebhookURL(value string) (*url.URL, string, error) {
	if value != strings.TrimSpace(value) || len(value) > 2048 {
		return nil, "", errors.New("invalid endpoint")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.Fragment != "" || strings.HasSuffix(parsed.Hostname(), ".") || net.ParseIP(parsed.Hostname()) != nil {
		return nil, "", errors.New("invalid endpoint")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
		parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
	} else if number, parseErr := strconv.Atoi(port); parseErr != nil || number < 1 || number > 65535 {
		return nil, "", errors.New("invalid endpoint")
	}
	authority := net.JoinHostPort(parsed.Hostname(), port)
	return parsed, authority, nil
}

func prohibitedWebhookAddress(address netip.Addr) bool {
	return !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified()
}

var _ biz.NotificationSender = (*WebhookSender)(nil)
var _ biz.NotificationChannelVerifier = (*WebhookSender)(nil)
