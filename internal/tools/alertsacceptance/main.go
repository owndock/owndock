package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const maximumResponseBytes = 2 << 20

type config struct {
	BaseURL         string
	TokenFile       string
	MetadataFile    string
	PlanFile        string
	ProjectID       string
	Phase           string
	Duration        time.Duration
	PollInterval    time.Duration
	RequestTimeout  time.Duration
	WebhookEvidence string
	Output          string
	VerifyEvidence  string
	Preflight       bool
}

type runMetadata struct {
	SchemaVersion    string            `json:"schema_version"`
	RunID            string            `json:"run_id"`
	CandidateVersion string            `json:"candidate_version"`
	CandidateCommit  string            `json:"candidate_commit"`
	TopologyID       string            `json:"topology_id"`
	TopologySHA256   string            `json:"topology_sha256"`
	ComponentImages  map[string]string `json:"component_images"`
}

type acceptancePlan struct {
	SchemaVersion         string `json:"schema_version"`
	PlanID                string `json:"plan_id"`
	RuleID                string `json:"rule_id"`
	ChannelID             string `json:"channel_id"`
	IncidentID            string `json:"incident_id"`
	Event                 string `json:"event,omitempty"`
	ExpectedRetryFailures int    `json:"expected_retry_failures,omitempty"`
}

type alertRule struct {
	ID              string    `json:"id"`
	OrganizationID  string    `json:"organization_id"`
	ProjectID       string    `json:"project_id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	Enabled         bool      `json:"enabled"`
	Severity        string    `json:"severity"`
	Metric          string    `json:"metric"`
	Comparator      string    `json:"comparator"`
	Threshold       float64   `json:"threshold"`
	For             string    `json:"for"`
	ApplicationID   string    `json:"application_id"`
	EnvironmentID   string    `json:"environment_id"`
	ReleaseID       string    `json:"release_id"`
	RuntimeTargetID string    `json:"runtime_target_id"`
	InstanceID      string    `json:"instance_id"`
	RunbookURL      string    `json:"runbook_url"`
	Version         uint64    `json:"version"`
	CreatedBy       string    `json:"created_by"`
	UpdatedBy       string    `json:"updated_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type notificationChannel struct {
	ID                      string     `json:"id"`
	OrganizationID          string     `json:"organization_id"`
	ProjectID               string     `json:"project_id"`
	Name                    string     `json:"name"`
	Kind                    string     `json:"kind"`
	Enabled                 bool       `json:"enabled"`
	Events                  []string   `json:"events"`
	EndpointConfigured      bool       `json:"endpoint_configured"`
	SigningSecretConfigured bool       `json:"signing_secret_configured"`
	Verified                bool       `json:"verified"`
	VerifiedAt              *time.Time `json:"verified_at"`
	VerifiedBy              string     `json:"verified_by"`
	Version                 uint64     `json:"version"`
	CreatedBy               string     `json:"created_by"`
	UpdatedBy               string     `json:"updated_by"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

type timelineEntry struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	ActorID   string    `json:"actor_id"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

type evidencePoint struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}

type incident struct {
	ID              string `json:"id"`
	OrganizationID  string `json:"organization_id"`
	ProjectID       string `json:"project_id"`
	RuleID          string `json:"rule_id"`
	RuleName        string `json:"rule_name"`
	Severity        string `json:"severity"`
	Status          string `json:"status"`
	ApplicationID   string `json:"application_id"`
	EnvironmentID   string `json:"environment_id"`
	ReleaseID       string `json:"release_id"`
	RuntimeTargetID string `json:"runtime_target_id"`
	InstanceID      string `json:"instance_id"`
	Evidence        struct {
		CapturedAt time.Time       `json:"captured_at"`
		WindowFrom time.Time       `json:"window_from"`
		WindowTo   time.Time       `json:"window_to"`
		Metric     string          `json:"metric"`
		Observed   float64         `json:"observed"`
		Threshold  float64         `json:"threshold"`
		Points     []evidencePoint `json:"points"`
	} `json:"evidence"`
	AssigneeID    string          `json:"assignee_id"`
	SilencedUntil *time.Time      `json:"silenced_until"`
	SilenceReason string          `json:"silence_reason"`
	Version       uint64          `json:"version"`
	OpenedAt      time.Time       `json:"opened_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
	ResolvedAt    *time.Time      `json:"resolved_at"`
	Timeline      []timelineEntry `json:"timeline"`
}

type delivery struct {
	ID             string     `json:"id"`
	IncidentID     string     `json:"incident_id"`
	Event          string     `json:"event"`
	ChannelID      string     `json:"channel_id"`
	ChannelName    string     `json:"channel_name"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	HTTPStatus     int        `json:"http_status"`
	ErrorCode      string     `json:"error_code"`
	RetryScheduled bool       `json:"retry_scheduled"`
	LastAttemptAt  *time.Time `json:"last_attempt_at"`
	DeliveredAt    *time.Time `json:"delivered_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type deliveryEvidence struct {
	IdentitySHA256 string `json:"identity_sha256"`
	Event          string `json:"event"`
	Status         string `json:"status"`
	Attempts       int    `json:"attempts"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	ErrorCode      string `json:"error_code,omitempty"`
	RetryScheduled bool   `json:"retry_scheduled"`
}

type webhookAttempt struct {
	At                time.Time `json:"at"`
	SincePreviousMS   int64     `json:"since_previous_ms"`
	ResponseStatus    int       `json:"response_status"`
	PayloadConsistent bool      `json:"payload_consistent"`
}

type webhookDelivery struct {
	IdentitySHA256 string           `json:"identity_sha256"`
	Event          string           `json:"event"`
	Attempts       []webhookAttempt `json:"attempts"`
}

type webhookEvidence struct {
	SchemaVersion         string            `json:"schema_version"`
	GeneratedAt           time.Time         `json:"generated_at"`
	StartedAt             time.Time         `json:"started_at"`
	CompletedAt           time.Time         `json:"completed_at"`
	Mode                  string            `json:"mode"`
	FailFirst             int               `json:"fail_first"`
	StopAfterRequests     int               `json:"stop_after_requests"`
	ObservationDurationMS int64             `json:"observation_duration_ms,omitempty"`
	TLSCertificateSHA256  string            `json:"tls_certificate_sha256"`
	MetadataSHA256        string            `json:"metadata_sha256"`
	Metadata              runMetadata       `json:"metadata"`
	VerificationRequests  int               `json:"verification_requests"`
	TotalRequests         int               `json:"total_requests"`
	ValidRequests         int               `json:"valid_requests"`
	InvalidRequests       int               `json:"invalid_requests"`
	OversizedRequests     int               `json:"oversized_requests"`
	Deliveries            []webhookDelivery `json:"deliveries"`
	Passed                bool              `json:"passed"`
}

type phaseEvidence struct {
	SchemaVersion               string             `json:"schema_version"`
	GeneratedAt                 time.Time          `json:"generated_at"`
	BaseOrigin                  string             `json:"base_origin"`
	ProjectID                   string             `json:"project_id"`
	Phase                       string             `json:"phase"`
	PlanID                      string             `json:"plan_id"`
	PlanSHA256                  string             `json:"plan_sha256"`
	MetadataSHA256              string             `json:"metadata_sha256"`
	Metadata                    runMetadata        `json:"metadata"`
	RuleIdentitySHA256          string             `json:"rule_identity_sha256"`
	ChannelIdentitySHA256       string             `json:"channel_identity_sha256"`
	IncidentIdentitySHA256      string             `json:"incident_identity_sha256"`
	IncidentStatus              string             `json:"incident_status"`
	IncidentVersion             uint64             `json:"incident_version"`
	TimelineActions             []string           `json:"timeline_actions"`
	EvidencePoints              int                `json:"evidence_points"`
	ExpectedEvent               string             `json:"expected_event,omitempty"`
	ExpectedRetryFailures       int                `json:"expected_retry_failures,omitempty"`
	ProviderSamples             int                `json:"provider_samples,omitempty"`
	ProviderUnavailable         int                `json:"provider_unavailable,omitempty"`
	Deliveries                  []deliveryEvidence `json:"deliveries,omitempty"`
	WebhookEvidenceSHA256       string             `json:"webhook_evidence_sha256,omitempty"`
	WebhookTLSCertificateSHA256 string             `json:"webhook_tls_certificate_sha256,omitempty"`
	Passed                      bool               `json:"passed"`
}

type evidenceSet struct {
	SchemaVersion               string            `json:"schema_version"`
	MetadataSHA256              string            `json:"metadata_sha256"`
	RunID                       string            `json:"run_id"`
	Candidate                   string            `json:"candidate_version"`
	Commit                      string            `json:"candidate_commit"`
	BaseOrigin                  string            `json:"base_origin"`
	ProjectID                   string            `json:"project_id"`
	RuleIdentity                string            `json:"rule_identity_sha256"`
	ChannelIdentity             string            `json:"channel_identity_sha256"`
	WebhookTLSCertificateSHA256 string            `json:"webhook_tls_certificate_sha256,omitempty"`
	Phases                      map[string]string `json:"phases"`
	Passed                      bool              `json:"passed"`
}

func main() {
	cfg := parseFlags()
	if err := evidencefile.ValidateNewOutput(cfg.Output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.Preflight {
		if err := preflight(cfg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stdout, "preflight passed")
		return
	}
	if cfg.VerifyEvidence != "" {
		result, err := verifyEvidenceSet(strings.Split(cfg.VerifyEvidence, ","))
		finish(cfg.Output, result, err, result.Passed)
		return
	}
	result, err := run(context.Background(), cfg)
	finish(cfg.Output, result, err, result.Passed)
}

func finish(path string, value any, err error, passed bool) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := emitJSON(path, value); err != nil {
		fmt.Fprintln(os.Stderr, "write evidence:", err)
		os.Exit(2)
	}
	if !passed {
		os.Exit(1)
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.BaseURL, "base-url", "", "OwnDock API origin; HTTPS is required except for loopback")
	flag.StringVar(&cfg.TokenFile, "token-file", "", "0600 regular file containing one bearer token")
	flag.StringVar(&cfg.MetadataFile, "metadata-file", "", "reviewed observability run metadata JSON")
	flag.StringVar(&cfg.PlanFile, "plan-file", "", "0600 alert phase plan JSON")
	flag.StringVar(&cfg.ProjectID, "project-id", "", "authorized Project ID")
	flag.StringVar(&cfg.Phase, "phase", "opened", "opened, provider_outage, recovered, retry, dead, or binding_change")
	flag.DurationVar(&cfg.Duration, "duration", 2*time.Minute, "provider_outage observation duration from 30s to 30m")
	flag.DurationVar(&cfg.PollInterval, "poll-interval", 2*time.Second, "provider_outage polling interval from 1s to 30s")
	flag.DurationVar(&cfg.RequestTimeout, "request-timeout", 10*time.Second, "per-request timeout from 1s to 30s")
	flag.StringVar(&cfg.WebhookEvidence, "webhook-evidence", "", "success/retry/dead/quiet webhook fixture evidence for matching phases")
	flag.StringVar(&cfg.Output, "output", "", "required new evidence JSON path; refuses to overwrite")
	flag.StringVar(&cfg.VerifyEvidence, "verify-evidence", "", "comma-separated six phase evidence files")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate execution inputs without making network requests or writing evidence")
	flag.Parse()
	return cfg
}

func preflight(cfg config) error {
	if cfg.VerifyEvidence != "" {
		return errors.New("preflight cannot be combined with verify-evidence")
	}
	if _, err := validateConfig(cfg); err != nil {
		return err
	}
	if _, err := readToken(cfg.TokenFile); err != nil {
		return err
	}
	_, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return err
	}
	if _, _, err := readPlan(cfg.PlanFile, cfg.Phase); err != nil {
		return err
	}
	mode := map[string]string{"recovered": "success", "retry": "retry", "dead": "dead", "binding_change": "quiet"}[cfg.Phase]
	if mode != "" {
		if _, _, err := readWebhookEvidence(cfg.WebhookEvidence, mode, metadataDigest); err != nil {
			return err
		}
	}
	return nil
}

func run(parent context.Context, cfg config) (phaseEvidence, error) {
	base, err := validateConfig(cfg)
	if err != nil {
		return phaseEvidence{}, err
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		return phaseEvidence{}, err
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return phaseEvidence{}, err
	}
	plan, planDigest, err := readPlan(cfg.PlanFile, cfg.Phase)
	if err != nil {
		return phaseEvidence{}, err
	}
	client := newClient(cfg.RequestTimeout)
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	ctx, cancel := context.WithTimeout(parent, cfg.Duration+cfg.RequestTimeout)
	defer cancel()
	rule, channel, current, deliveries, err := loadState(ctx, client, base, token, cfg.ProjectID, plan)
	if err != nil {
		return phaseEvidence{}, err
	}
	result := phaseEvidence{SchemaVersion: "1.0.0", GeneratedAt: time.Now().UTC(), BaseOrigin: base.Scheme + "://" + base.Host,
		ProjectID: cfg.ProjectID, Phase: cfg.Phase, PlanID: plan.PlanID, PlanSHA256: planDigest,
		MetadataSHA256: metadataDigest, Metadata: metadata,
		RuleIdentitySHA256: identityDigest("rule", rule.ID), ChannelIdentitySHA256: identityDigest("channel", channel.ID),
		IncidentIdentitySHA256: identityDigest("incident", current.ID), IncidentStatus: current.Status,
		IncidentVersion: current.Version, EvidencePoints: len(current.Evidence.Points), ExpectedEvent: plan.Event,
		ExpectedRetryFailures: plan.ExpectedRetryFailures}
	for _, entry := range current.Timeline {
		result.TimelineActions = append(result.TimelineActions, entry.Action)
	}
	selected := selectDeliveries(deliveries, plan.ChannelID)
	for _, item := range selected {
		result.Deliveries = append(result.Deliveries, deliverySummary(item))
	}
	baseValid := validBaseState(rule, channel, current, plan, cfg.ProjectID)
	switch cfg.Phase {
	case "opened":
		result.Passed = baseValid && active(current) && hasTimeline(current, "opened") && !hasTimeline(current, "recovered") &&
			validIncidentEvidence(rule, current) && validDelivered(selected, "opened", 1)
	case "provider_outage":
		result.ProviderSamples, result.ProviderUnavailable, result.Passed = observeProviderOutage(ctx, client, base, token, cfg, plan, current)
		result.Passed = result.Passed && baseValid
	case "recovered":
		webhook, digest, webhookErr := readWebhookEvidence(cfg.WebhookEvidence, "success", metadataDigest)
		if webhookErr != nil {
			return phaseEvidence{}, webhookErr
		}
		result.WebhookEvidenceSHA256, result.WebhookTLSCertificateSHA256 = digest, webhook.TLSCertificateSHA256
		result.Passed = baseValid && current.Status == "resolved" && current.ResolvedAt != nil && hasTimeline(current, "opened") && hasTimeline(current, "recovered") &&
			validDelivered(selected, "opened", 1) && validDelivered(selected, "recovered", 1) && matchWebhookDeliveries(webhook, selected, []string{"opened", "recovered"})
	case "retry":
		webhook, digest, webhookErr := readWebhookEvidence(cfg.WebhookEvidence, "retry", metadataDigest)
		if webhookErr != nil {
			return phaseEvidence{}, webhookErr
		}
		result.WebhookEvidenceSHA256, result.WebhookTLSCertificateSHA256 = digest, webhook.TLSCertificateSHA256
		attempts := plan.ExpectedRetryFailures + 1
		result.Passed = baseValid && webhook.FailFirst == plan.ExpectedRetryFailures && validDelivered(selected, plan.Event, attempts) && matchWebhookDeliveries(webhook, selected, []string{plan.Event})
	case "dead":
		webhook, digest, webhookErr := readWebhookEvidence(cfg.WebhookEvidence, "dead", metadataDigest)
		if webhookErr != nil {
			return phaseEvidence{}, webhookErr
		}
		result.WebhookEvidenceSHA256, result.WebhookTLSCertificateSHA256 = digest, webhook.TLSCertificateSHA256
		result.Passed = baseValid && validDead(selected, plan.Event) && matchWebhookDeliveries(webhook, selected, []string{plan.Event})
	case "binding_change":
		webhook, digest, webhookErr := readWebhookEvidence(cfg.WebhookEvidence, "quiet", metadataDigest)
		if webhookErr != nil {
			return phaseEvidence{}, webhookErr
		}
		result.WebhookEvidenceSHA256, result.WebhookTLSCertificateSHA256 = digest, webhook.TLSCertificateSHA256
		result.Passed = baseValid && validBindingFailure(selected, plan.Event)
	}
	return result, nil
}

func validateConfig(cfg config) (*url.URL, error) {
	validPhase := map[string]bool{"opened": true, "provider_outage": true, "recovered": true, "retry": true, "dead": true, "binding_change": true}
	if !validPhase[cfg.Phase] {
		return nil, errors.New("phase is invalid")
	}
	if cfg.ProjectID == "" || len(cfg.ProjectID) > 200 || strings.ContainsAny(cfg.ProjectID, "\r\n") {
		return nil, errors.New("project-id is invalid")
	}
	if cfg.Duration < 30*time.Second || cfg.Duration > 30*time.Minute || cfg.PollInterval < time.Second || cfg.PollInterval > 30*time.Second || cfg.RequestTimeout < time.Second || cfg.RequestTimeout > 30*time.Second {
		return nil, errors.New("acceptance timing bounds are invalid")
	}
	if (cfg.Phase == "recovered" || cfg.Phase == "retry" || cfg.Phase == "dead" || cfg.Phase == "binding_change") != (cfg.WebhookEvidence != "") {
		return nil, errors.New("webhook-evidence is required only for recovered, retry, dead, and binding_change phases")
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("base-url must be an origin")
	}
	host := base.Hostname()
	if base.Scheme != "https" && !(base.Scheme == "http" && (host == "127.0.0.1" || host == "::1" || host == "localhost")) {
		return nil, errors.New("base-url must use HTTPS except on loopback")
	}
	return base, nil
}

func newClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect rejected") }}
}

func loadState(ctx context.Context, client *http.Client, base *url.URL, token, projectID string, plan acceptancePlan) (alertRule, notificationChannel, incident, []delivery, error) {
	origin := strings.TrimRight(base.String(), "/")
	var rule alertRule
	if err := getJSON(ctx, client, origin+"/api/v1/projects/"+url.PathEscape(projectID)+"/alert-rules/"+url.PathEscape(plan.RuleID), token, &rule); err != nil {
		return rule, notificationChannel{}, incident{}, nil, err
	}
	var channels struct {
		Items []notificationChannel `json:"items"`
	}
	if err := getJSON(ctx, client, origin+"/api/v1/projects/"+url.PathEscape(projectID)+"/alert-channels", token, &channels); err != nil {
		return rule, notificationChannel{}, incident{}, nil, err
	}
	var channel notificationChannel
	for _, item := range channels.Items {
		if item.ID == plan.ChannelID {
			channel = item
			break
		}
	}
	if channel.ID == "" {
		return rule, channel, incident{}, nil, errors.New("planned notification channel was not found")
	}
	var current incident
	if err := getJSON(ctx, client, origin+"/api/v1/alerts/"+url.PathEscape(plan.IncidentID), token, &current); err != nil {
		return rule, channel, current, nil, err
	}
	var deliveries struct {
		Items []delivery `json:"items"`
	}
	if err := getJSON(ctx, client, origin+"/api/v1/alerts/"+url.PathEscape(plan.IncidentID)+"/deliveries", token, &deliveries); err != nil {
		return rule, channel, current, nil, err
	}
	return rule, channel, current, deliveries.Items, nil
}

func validBaseState(rule alertRule, channel notificationChannel, current incident, plan acceptancePlan, projectID string) bool {
	return rule.ID == plan.RuleID && rule.ProjectID == projectID && rule.Enabled && rule.Version > 0 &&
		channel.ID == plan.ChannelID && channel.ProjectID == projectID && channel.Kind == "webhook" && channel.Enabled &&
		channel.EndpointConfigured && channel.SigningSecretConfigured && channel.Verified && channel.VerifiedAt != nil && channel.Version > 0 &&
		current.ID == plan.IncidentID && current.ProjectID == projectID && current.RuleID == plan.RuleID && current.Version > 0 && !current.OpenedAt.IsZero()
}

func active(item incident) bool {
	return item.Status == "open" || item.Status == "acknowledged" || item.Status == "silenced"
}
func hasTimeline(item incident, action string) bool {
	for _, entry := range item.Timeline {
		if entry.Action == action {
			return true
		}
	}
	return false
}
func validIncidentEvidence(rule alertRule, item incident) bool {
	return item.Evidence.Metric == rule.Metric && item.Evidence.Threshold == rule.Threshold && len(item.Evidence.Points) > 0 &&
		!item.Evidence.CapturedAt.IsZero() && !item.Evidence.WindowTo.Before(item.Evidence.WindowFrom) && !item.OpenedAt.Before(item.Evidence.WindowTo)
}

func selectDeliveries(items []delivery, channelID string) []delivery {
	result := make([]delivery, 0, len(items))
	for _, item := range items {
		if item.ChannelID == channelID {
			result = append(result, item)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Event == result[j].Event {
			return result[i].ID < result[j].ID
		}
		return result[i].Event < result[j].Event
	})
	return result
}

func deliverySummary(item delivery) deliveryEvidence {
	return deliveryEvidence{IdentitySHA256: identityDigest("delivery", item.ID), Event: item.Event, Status: item.Status,
		Attempts: item.Attempts, HTTPStatus: item.HTTPStatus, ErrorCode: item.ErrorCode, RetryScheduled: item.RetryScheduled}
}

func deliveryFor(items []delivery, event string) (delivery, bool) {
	var found delivery
	count := 0
	for _, item := range items {
		if item.Event == event {
			found = item
			count++
		}
	}
	return found, count == 1
}

func validDelivered(items []delivery, event string, attempts int) bool {
	item, ok := deliveryFor(items, event)
	return ok && item.Status == "delivered" && item.Attempts == attempts && item.HTTPStatus == http.StatusNoContent && !item.RetryScheduled && item.ErrorCode == "" && item.DeliveredAt != nil
}

func validDead(items []delivery, event string) bool {
	item, ok := deliveryFor(items, event)
	return ok && item.Status == "failed" && item.Attempts == 8 && !item.RetryScheduled && item.HTTPStatus == http.StatusServiceUnavailable && item.ErrorCode == "endpoint_rejected" && item.DeliveredAt == nil
}

func validBindingFailure(items []delivery, event string) bool {
	item, ok := deliveryFor(items, event)
	return ok && item.Status == "failed" && item.Attempts == 1 && !item.RetryScheduled && item.HTTPStatus == 0 && item.ErrorCode == "endpoint_verification_required" && item.DeliveredAt == nil
}

func observeProviderOutage(ctx context.Context, client *http.Client, base *url.URL, token string, cfg config, plan acceptancePlan, initial incident) (int, int, bool) {
	deadline := time.Now().Add(cfg.Duration)
	samples, unavailable, passed := 0, 0, active(initial) && !hasTimeline(initial, "recovered")
	for {
		now := time.Now().UTC()
		query := url.Values{"from": {now.Add(-5 * time.Minute).Format(time.RFC3339)}, "to": {now.Format(time.RFC3339)}, "step": {"30s"}, "project_id": {cfg.ProjectID}}
		var provider struct {
			Status string `json:"status"`
		}
		providerErr := getJSON(ctx, client, strings.TrimRight(base.String(), "/")+"/api/v1/monitoring/query?"+query.Encode(), token, &provider)
		var current incident
		incidentErr := getJSON(ctx, client, strings.TrimRight(base.String(), "/")+"/api/v1/alerts/"+url.PathEscape(plan.IncidentID), token, &current)
		samples++
		if providerErr == nil && provider.Status == "unavailable" {
			unavailable++
		} else {
			passed = false
		}
		if incidentErr != nil || !active(current) || hasTimeline(current, "recovered") {
			passed = false
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return samples, unavailable, false
		case <-time.After(cfg.PollInterval):
		}
	}
	return samples, unavailable, passed && samples >= 2 && unavailable == samples
}

func matchWebhookDeliveries(webhook webhookEvidence, items []delivery, events []string) bool {
	for _, event := range events {
		item, ok := deliveryFor(items, event)
		if !ok {
			return false
		}
		expected := fixtureIdentityDigest(item.ID)
		matched := false
		for _, receiverItem := range webhook.Deliveries {
			if receiverItem.Event == event && receiverItem.IdentitySHA256 == expected {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func readWebhookEvidence(path, mode, metadataDigest string) (webhookEvidence, string, error) {
	var item webhookEvidence
	payload, err := readRegular(path, "webhook-evidence", false, 1<<20)
	if err != nil {
		return item, "", err
	}
	if err := decodeStrict(payload, &item); err != nil {
		return item, "", err
	}
	if item.SchemaVersion != "1.1.0" || !item.Passed || item.GeneratedAt.IsZero() || item.StartedAt.IsZero() ||
		item.CompletedAt.Before(item.StartedAt) || item.Mode != mode || item.MetadataSHA256 != metadataDigest ||
		!sha256Pattern.MatchString(item.TLSCertificateSHA256) || validateMetadata(item.Metadata) != nil || !validWebhookMode(item) {
		return item, "", errors.New("webhook evidence is invalid or belongs to another candidate/mode")
	}
	canonical, _ := json.Marshal(item.Metadata)
	metadataHash := sha256.Sum256(canonical)
	if item.MetadataSHA256 != "sha256:"+hex.EncodeToString(metadataHash[:]) {
		return item, "", errors.New("webhook evidence metadata digest mismatch")
	}
	for _, delivery := range item.Deliveries {
		if !sha256Pattern.MatchString(delivery.IdentitySHA256) || (delivery.Event != "opened" && delivery.Event != "recovered") || len(delivery.Attempts) == 0 {
			return item, "", errors.New("webhook evidence contains an invalid delivery")
		}
		for index, attempt := range delivery.Attempts {
			if attempt.At.Before(item.StartedAt) || attempt.At.After(item.CompletedAt) || !attempt.PayloadConsistent || attempt.ResponseStatus < 200 || attempt.ResponseStatus > 599 {
				return item, "", errors.New("webhook evidence contains an invalid attempt")
			}
			if index == 0 && attempt.SincePreviousMS != 0 {
				return item, "", errors.New("first webhook attempt has a previous interval")
			}
			if index > 0 {
				actual := attempt.At.Sub(delivery.Attempts[index-1].At).Milliseconds()
				if attempt.SincePreviousMS != actual || actual < 0 {
					return item, "", errors.New("webhook evidence attempt interval is inconsistent")
				}
			}
		}
	}
	digest := sha256.Sum256(payload)
	return item, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func validWebhookMode(item webhookEvidence) bool {
	if item.TotalRequests != item.ValidRequests+item.InvalidRequests+item.OversizedRequests || item.InvalidRequests != 0 || item.OversizedRequests != 0 {
		return false
	}
	switch item.Mode {
	case "success":
		if item.VerificationRequests != 1 || item.TotalRequests != 3 || item.ValidRequests != 3 || item.ObservationDurationMS != 0 || item.FailFirst != 0 || item.StopAfterRequests != 3 || len(item.Deliveries) != 2 {
			return false
		}
		seen := map[string]bool{}
		for _, delivery := range item.Deliveries {
			seen[delivery.Event] = true
			if len(delivery.Attempts) != 1 || delivery.Attempts[0].ResponseStatus != http.StatusNoContent || !delivery.Attempts[0].PayloadConsistent {
				return false
			}
		}
		return seen["opened"] && seen["recovered"]
	case "retry":
		if item.VerificationRequests != 1 || item.TotalRequests != item.StopAfterRequests || item.ValidRequests != item.StopAfterRequests || item.ObservationDurationMS != 0 || item.FailFirst < 1 || item.FailFirst > 7 || item.StopAfterRequests != item.FailFirst+2 || len(item.Deliveries) != 1 || len(item.Deliveries[0].Attempts) != item.FailFirst+1 {
			return false
		}
		for index, attempt := range item.Deliveries[0].Attempts {
			if index < item.FailFirst && attempt.ResponseStatus != http.StatusServiceUnavailable || index == item.FailFirst && attempt.ResponseStatus != http.StatusNoContent {
				return false
			}
		}
		return validWebhookBackoff(item.Deliveries[0].Attempts)
	case "dead":
		if item.VerificationRequests != 1 || item.TotalRequests != 9 || item.ValidRequests != 9 || item.ObservationDurationMS != 0 || item.FailFirst != 0 || item.StopAfterRequests != 9 || len(item.Deliveries) != 1 || len(item.Deliveries[0].Attempts) != 8 {
			return false
		}
		for _, attempt := range item.Deliveries[0].Attempts {
			if attempt.ResponseStatus != http.StatusServiceUnavailable {
				return false
			}
		}
		return validWebhookBackoff(item.Deliveries[0].Attempts)
	case "quiet":
		observation := time.Duration(item.ObservationDurationMS) * time.Millisecond
		return item.FailFirst == 0 && item.StopAfterRequests == 0 && item.TotalRequests == 0 && item.ValidRequests == 0 &&
			item.VerificationRequests == 0 && len(item.Deliveries) == 0 && observation >= 30*time.Second && observation <= 30*time.Minute &&
			item.CompletedAt.Sub(item.StartedAt) >= observation
	default:
		return false
	}
}

func validWebhookBackoff(attempts []webhookAttempt) bool {
	for index := 1; index < len(attempts); index++ {
		expected := time.Minute << min(index-1, 6)
		if expected > time.Hour {
			expected = time.Hour
		}
		actual := time.Duration(attempts[index].SincePreviousMS) * time.Millisecond
		if actual < expected || actual > expected+30*time.Second {
			return false
		}
	}
	return true
}

func getJSON(ctx context.Context, client *http.Client, target, token string, output any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "en-US")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	limited := &io.LimitedReader{R: response.Body, N: maximumResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if limited.N <= 0 {
		return errors.New("response exceeds limit")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("response contains trailing JSON")
	}
	return nil
}

var (
	metadataIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}$`)
	metadataNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	commitPattern       = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	sha256Pattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern        = regexp.MustCompile(`^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$`)
)

func readMetadata(path string) (runMetadata, string, error) {
	var value runMetadata
	payload, err := readRegular(path, "metadata-file", false, 64<<10)
	if err != nil {
		return value, "", err
	}
	if err := decodeStrict(payload, &value); err != nil {
		return value, "", err
	}
	if err := validateMetadata(value); err != nil {
		return value, "", err
	}
	canonical, _ := json.Marshal(value)
	digest := sha256.Sum256(canonical)
	return value, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func validateMetadata(value runMetadata) error {
	if value.SchemaVersion != "1.0.0" || !metadataIDPattern.MatchString(value.RunID) || !evidencecontract.ValidCandidateVersion(value.CandidateVersion) || !commitPattern.MatchString(value.CandidateCommit) || !metadataIDPattern.MatchString(value.TopologyID) || !sha256Pattern.MatchString(value.TopologySHA256) {
		return errors.New("metadata identity is invalid")
	}
	required := []string{"server", "agent", "collector", "prometheus", "loki", "tempo"}
	if len(value.ComponentImages) < len(required) || len(value.ComponentImages) > 32 {
		return errors.New("metadata component_images is invalid")
	}
	for _, name := range required {
		if !imagePattern.MatchString(value.ComponentImages[name]) {
			return fmt.Errorf("metadata component_images.%s is missing or mutable", name)
		}
	}
	for name, image := range value.ComponentImages {
		if !metadataNamePattern.MatchString(name) || !imagePattern.MatchString(image) {
			return errors.New("metadata component_images contains an invalid entry")
		}
	}
	return nil
}

func readPlan(path, phase string) (acceptancePlan, string, error) {
	var value acceptancePlan
	payload, err := readRegular(path, "plan-file", true, 64<<10)
	if err != nil {
		return value, "", err
	}
	if err := decodeStrict(payload, &value); err != nil {
		return value, "", err
	}
	if value.SchemaVersion != "1.0.0" {
		return value, "", errors.New("plan schema_version is invalid")
	}
	for _, id := range []string{value.PlanID, value.RuleID, value.ChannelID, value.IncidentID} {
		if !metadataIDPattern.MatchString(id) {
			return value, "", errors.New("plan contains an invalid identity")
		}
	}
	needsEvent := phase == "retry" || phase == "dead" || phase == "binding_change"
	if needsEvent != (value.Event == "opened" || value.Event == "recovered") {
		return value, "", errors.New("plan event is required only for delivery failure phases")
	}
	if phase == "retry" {
		if value.ExpectedRetryFailures < 1 || value.ExpectedRetryFailures > 7 {
			return value, "", errors.New("retry plan expected_retry_failures must be 1 through 7")
		}
	} else if value.ExpectedRetryFailures != 0 {
		return value, "", errors.New("expected_retry_failures is only valid for retry phase")
	}
	canonical, _ := json.Marshal(value)
	digest := sha256.Sum256(canonical)
	return value, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func readToken(path string) (string, error) {
	payload, err := readRegular(path, "token-file", true, 4096)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(payload))
	if len(value) < 32 || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("token-file contains an invalid bearer token")
	}
	return value, nil
}

func readRegular(path, label string, secret bool, maximum int64) ([]byte, error) {
	return evidencefile.ReadRegular(path, label, secret, maximum)
}

func decodeStrict(payload []byte, output any) error {
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("JSON contains trailing data")
	}
	return nil
}

func identityDigest(domain, value string) string {
	digest := sha256.Sum256([]byte("owndock.alerts-acceptance." + domain + "\x00" + value))
	return "sha256:" + hex.EncodeToString(digest[:])
}
func fixtureIdentityDigest(value string) string {
	digest := sha256.Sum256([]byte("owndock.alert-webhook-fixture.delivery\x00" + value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

func emitJSON(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}

func verifyEvidenceSet(paths []string) (evidenceSet, error) {
	if len(paths) != 6 {
		return evidenceSet{}, errors.New("verify-evidence requires exactly six files")
	}
	result := evidenceSet{SchemaVersion: "1.0.0", Phases: map[string]string{}, Passed: true}
	var baseline *phaseEvidence
	for _, raw := range paths {
		path := strings.TrimSpace(raw)
		var item phaseEvidence
		payload, err := readRegular(path, "evidence-file", false, 1<<20)
		if err != nil {
			return result, err
		}
		if err := decodeStrict(payload, &item); err != nil {
			return result, err
		}
		if !validPhaseEvidence(item) {
			return result, errors.New("alert phase evidence is invalid or inconsistent")
		}
		if result.Phases[item.Phase] != "" {
			return result, errors.New("duplicate alert evidence phase")
		}
		digest := sha256.Sum256(payload)
		result.Phases[item.Phase] = "sha256:" + hex.EncodeToString(digest[:])
		if baseline == nil {
			copy := item
			baseline = &copy
			result.MetadataSHA256 = item.MetadataSHA256
			result.RunID = item.Metadata.RunID
			result.Candidate = item.Metadata.CandidateVersion
			result.Commit = item.Metadata.CandidateCommit
			result.BaseOrigin = item.BaseOrigin
			result.ProjectID = item.ProjectID
			result.RuleIdentity = item.RuleIdentitySHA256
			result.ChannelIdentity = item.ChannelIdentitySHA256
		} else if item.MetadataSHA256 != baseline.MetadataSHA256 || item.BaseOrigin != baseline.BaseOrigin || item.ProjectID != baseline.ProjectID || item.RuleIdentitySHA256 != baseline.RuleIdentitySHA256 || item.ChannelIdentitySHA256 != baseline.ChannelIdentitySHA256 {
			return result, errors.New("alert evidence does not bind the same candidate, origin, Project, rule, and channel")
		}
		if item.WebhookTLSCertificateSHA256 != "" {
			if result.WebhookTLSCertificateSHA256 == "" {
				result.WebhookTLSCertificateSHA256 = item.WebhookTLSCertificateSHA256
			} else if item.WebhookTLSCertificateSHA256 != result.WebhookTLSCertificateSHA256 {
				return result, errors.New("alert evidence does not bind the same webhook TLS certificate")
			}
		}
	}
	for _, phase := range []string{"opened", "provider_outage", "recovered", "retry", "dead", "binding_change"} {
		if result.Phases[phase] == "" {
			return result, errors.New("alert evidence set is missing a required phase")
		}
	}
	return result, nil
}

func validPhaseEvidence(item phaseEvidence) bool {
	if item.SchemaVersion != "1.0.0" || item.GeneratedAt.IsZero() || !item.Passed || !metadataIDPattern.MatchString(item.PlanID) ||
		!validOrigin(item.BaseOrigin) || !metadataIDPattern.MatchString(item.ProjectID) || item.IncidentVersion == 0 ||
		!sha256Pattern.MatchString(item.PlanSHA256) || !sha256Pattern.MatchString(item.MetadataSHA256) || !sha256Pattern.MatchString(item.RuleIdentitySHA256) ||
		!sha256Pattern.MatchString(item.ChannelIdentitySHA256) || !sha256Pattern.MatchString(item.IncidentIdentitySHA256) || validateMetadata(item.Metadata) != nil {
		return false
	}
	canonical, _ := json.Marshal(item.Metadata)
	digest := sha256.Sum256(canonical)
	if item.MetadataSHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
		return false
	}
	switch item.Phase {
	case "opened":
		return item.ExpectedEvent == "" && item.ExpectedRetryFailures == 0 && item.WebhookEvidenceSHA256 == "" && item.WebhookTLSCertificateSHA256 == "" &&
			item.IncidentStatus != "resolved" && item.EvidencePoints > 0 && contains(item.TimelineActions, "opened") && !contains(item.TimelineActions, "recovered") &&
			len(item.Deliveries) == 1 && evidenceDelivery(item.Deliveries, "opened", "delivered", 1, http.StatusNoContent, "", false)
	case "provider_outage":
		return item.ExpectedEvent == "" && item.ExpectedRetryFailures == 0 && item.WebhookEvidenceSHA256 == "" && item.WebhookTLSCertificateSHA256 == "" &&
			item.IncidentStatus != "resolved" && item.ProviderSamples >= 2 && item.ProviderUnavailable == item.ProviderSamples && !contains(item.TimelineActions, "recovered")
	case "recovered":
		return item.ExpectedEvent == "" && item.ExpectedRetryFailures == 0 && item.IncidentStatus == "resolved" && contains(item.TimelineActions, "recovered") &&
			len(item.Deliveries) == 2 &&
			evidenceDelivery(item.Deliveries, "opened", "delivered", 1, http.StatusNoContent, "", false) &&
			evidenceDelivery(item.Deliveries, "recovered", "delivered", 1, http.StatusNoContent, "", false) &&
			sha256Pattern.MatchString(item.WebhookEvidenceSHA256) && sha256Pattern.MatchString(item.WebhookTLSCertificateSHA256)
	case "retry":
		return (item.ExpectedEvent == "opened" || item.ExpectedEvent == "recovered") && item.ExpectedRetryFailures >= 1 && item.ExpectedRetryFailures <= 7 &&
			len(item.Deliveries) == 1 && evidenceDelivery(item.Deliveries, item.ExpectedEvent, "delivered", item.ExpectedRetryFailures+1, http.StatusNoContent, "", false) &&
			sha256Pattern.MatchString(item.WebhookEvidenceSHA256) && sha256Pattern.MatchString(item.WebhookTLSCertificateSHA256)
	case "dead":
		return (item.ExpectedEvent == "opened" || item.ExpectedEvent == "recovered") && item.ExpectedRetryFailures == 0 &&
			len(item.Deliveries) == 1 && evidenceDelivery(item.Deliveries, item.ExpectedEvent, "failed", 8, http.StatusServiceUnavailable, "endpoint_rejected", false) &&
			sha256Pattern.MatchString(item.WebhookEvidenceSHA256) && sha256Pattern.MatchString(item.WebhookTLSCertificateSHA256)
	case "binding_change":
		return (item.ExpectedEvent == "opened" || item.ExpectedEvent == "recovered") && item.ExpectedRetryFailures == 0 &&
			sha256Pattern.MatchString(item.WebhookEvidenceSHA256) && sha256Pattern.MatchString(item.WebhookTLSCertificateSHA256) &&
			len(item.Deliveries) == 1 && evidenceDelivery(item.Deliveries, item.ExpectedEvent, "failed", 1, 0, "endpoint_verification_required", false)
	default:
		return false
	}
}

func validOrigin(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return false
	}
	host := parsed.Hostname()
	return parsed.Scheme == "https" || parsed.Scheme == "http" && (host == "127.0.0.1" || host == "::1" || host == "localhost")
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
func evidenceDelivery(items []deliveryEvidence, event, status string, attempts, httpStatus int, errorCode string, retry bool) bool {
	count := 0
	for _, item := range items {
		if item.Event == event {
			count++
			if item.Status != status || item.Attempts != attempts || item.HTTPStatus != httpStatus || item.ErrorCode != errorCode || item.RetryScheduled != retry || !sha256Pattern.MatchString(item.IdentitySHA256) {
				return false
			}
		}
	}
	return count == 1
}
