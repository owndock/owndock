package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const (
	maximumJSONBytes   = 2 << 20
	maximumExportBytes = 16 << 20
	maximumSSEBlock    = 1 << 20
)

var (
	slowConsumerDelay = 12 * time.Second
	exportPollDelay   = 500 * time.Millisecond
)

type config struct {
	BaseURL              string
	TokenFile            string
	MetadataFile         string
	PlanFile             string
	ProjectID            string
	Phase                string
	Concurrency          int
	SessionTimeout       time.Duration
	ExportTimeout        time.Duration
	RevocationSignalFile string
	Output               string
	VerifyEvidence       string
	Preflight            bool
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
	From                  string `json:"from"`
	To                    string `json:"to"`
	ApplicationID         string `json:"application_id,omitempty"`
	EnvironmentID         string `json:"environment_id,omitempty"`
	ManagedHostID         string `json:"managed_host_id,omitempty"`
	RuntimeTargetID       string `json:"runtime_target_id,omitempty"`
	InstanceID            string `json:"instance_id,omitempty"`
	DeploymentID          string `json:"deployment_id,omitempty"`
	TraceID               string `json:"trace_id,omitempty"`
	Level                 string `json:"level,omitempty"`
	Text                  string `json:"q,omitempty"`
	MinimumStreamEvents   int    `json:"minimum_stream_events"`
	ExpectedExportRecords int    `json:"expected_export_records"`
	ExpectedExportFailure string `json:"expected_export_failure,omitempty"`
	ExpectedOverflow      bool   `json:"expected_overflow,omitempty"`
}

type sseResult struct {
	Connected       bool
	LogEvents       int
	Heartbeats      int
	ReconnectEvents int
	OverflowEvents  int
	ForbiddenEvents int
	DurationMS      int64
	Failure         string
	Cursor          string   `json:"-"`
	Identities      []string `json:"-"`
}

type streamEvidence struct {
	Clients                int            `json:"clients"`
	Connected              int            `json:"connected"`
	Completed              int            `json:"completed"`
	SlowConsumers          int            `json:"slow_consumers"`
	LogEvents              int            `json:"log_events"`
	Heartbeats             int            `json:"heartbeats"`
	ReconnectEvents        int            `json:"reconnect_events"`
	OverflowEvents         int            `json:"overflow_events"`
	ForbiddenEvents        int            `json:"forbidden_events"`
	MaximumDurationMS      int64          `json:"maximum_duration_ms"`
	FailureKinds           map[string]int `json:"failure_kinds,omitempty"`
	EventIdentitySHA256    string         `json:"event_identity_sha256,omitempty"`
	ResumeCursorAccepted   bool           `json:"resume_cursor_accepted"`
	TamperedCursorRejected bool           `json:"tampered_cursor_rejected"`
	RevocationDetectedMS   int64          `json:"revocation_detected_ms,omitempty"`
	Passed                 bool           `json:"passed"`
}

type exportEvidence struct {
	Status                 string `json:"status"`
	FailureCode            string `json:"failure_code,omitempty"`
	RecordCount            int    `json:"record_count"`
	UncompressedSize       int64  `json:"uncompressed_size"`
	CompressedSize         int64  `json:"compressed_size"`
	ContentSHA256          string `json:"content_sha256,omitempty"`
	EventIdentitySHA256    string `json:"event_identity_sha256,omitempty"`
	RetentionSeconds       int64  `json:"retention_seconds,omitempty"`
	DownloadHeadersValid   bool   `json:"download_headers_valid"`
	DownloadedContentValid bool   `json:"downloaded_content_valid"`
	DownloadAuditFound     bool   `json:"download_audit_found"`
	Passed                 bool   `json:"passed"`
}

type evidence struct {
	SchemaVersion  string          `json:"schema_version"`
	GeneratedAt    time.Time       `json:"generated_at"`
	BaseOrigin     string          `json:"base_origin"`
	ProjectID      string          `json:"project_id"`
	Phase          string          `json:"phase"`
	PlanID         string          `json:"plan_id"`
	PlanSHA256     string          `json:"plan_sha256"`
	MetadataSHA256 string          `json:"metadata_sha256"`
	Metadata       runMetadata     `json:"metadata"`
	Stream         *streamEvidence `json:"stream,omitempty"`
	Export         *exportEvidence `json:"export,omitempty"`
	Passed         bool            `json:"passed"`
}

type evidenceSet struct {
	SchemaVersion  string            `json:"schema_version"`
	MetadataSHA256 string            `json:"metadata_sha256"`
	RunID          string            `json:"run_id"`
	Candidate      string            `json:"candidate_version"`
	Commit         string            `json:"candidate_commit"`
	BaseOrigin     string            `json:"base_origin"`
	ProjectID      string            `json:"project_id"`
	Phases         map[string]string `json:"phases"`
	Passed         bool              `json:"passed"`
}

type exportJob struct {
	ID               string        `json:"id"`
	ProjectID        string        `json:"project_id"`
	Query            exportRequest `json:"query"`
	Status           string        `json:"status"`
	FailureCode      string        `json:"failure_code"`
	RecordCount      int           `json:"record_count"`
	UncompressedSize int64         `json:"uncompressed_size"`
	CompressedSize   int64         `json:"compressed_size"`
	SHA256           string        `json:"sha256"`
	CreatedBy        string        `json:"created_by"`
	CreatedAt        time.Time     `json:"created_at"`
	StartedAt        *time.Time    `json:"started_at"`
	CompletedAt      *time.Time    `json:"completed_at"`
	ExpiresAt        time.Time     `json:"expires_at"`
}

type exportRequest struct {
	From            time.Time `json:"from"`
	To              time.Time `json:"to"`
	ProjectID       string    `json:"project_id"`
	ApplicationID   string    `json:"application_id,omitempty"`
	EnvironmentID   string    `json:"environment_id,omitempty"`
	ManagedHostID   string    `json:"managed_host_id,omitempty"`
	RuntimeTargetID string    `json:"runtime_target_id,omitempty"`
	InstanceID      string    `json:"instance_id,omitempty"`
	DeploymentID    string    `json:"deployment_id,omitempty"`
	TraceID         string    `json:"trace_id,omitempty"`
	Level           string    `json:"level,omitempty"`
	Text            string    `json:"q,omitempty"`
}

type auditEvent struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organization_id"`
	ProjectID      string         `json:"project_id"`
	ActorID        string         `json:"actor_id"`
	Action         string         `json:"action"`
	ResourceType   string         `json:"resource_type"`
	ResourceID     string         `json:"resource_id"`
	RequestID      string         `json:"request_id"`
	Details        map[string]any `json:"details"`
	CreatedAt      time.Time      `json:"created_at"`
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
	if err := emitEvidence(path, value); err != nil {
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
	flag.StringVar(&cfg.PlanFile, "plan-file", "", "0600 reviewed log acceptance plan JSON")
	flag.StringVar(&cfg.ProjectID, "project-id", "", "authorized Project ID")
	flag.StringVar(&cfg.Phase, "phase", "steady", "steady, overflow, revocation, or export_limit")
	flag.IntVar(&cfg.Concurrency, "concurrency", 4, "parallel SSE clients from 2 to 64")
	flag.DurationVar(&cfg.SessionTimeout, "session-timeout", 30*time.Second, "SSE session timeout from 22s to 2m")
	flag.DurationVar(&cfg.ExportTimeout, "export-timeout", 5*time.Minute, "export completion timeout from 10s to 30m")
	flag.StringVar(&cfg.RevocationSignalFile, "revocation-signal-file", "", "initially absent local file created only after access is revoked")
	flag.StringVar(&cfg.Output, "output", "", "required new evidence JSON path; refuses to overwrite")
	flag.StringVar(&cfg.VerifyEvidence, "verify-evidence", "", "comma-separated steady,overflow,revocation,export_limit evidence files")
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
	if _, err := readSecret(cfg.TokenFile, "token-file", 4096); err != nil {
		return err
	}
	if _, _, err := readMetadata(cfg.MetadataFile); err != nil {
		return err
	}
	plan, _, err := readPlan(cfg.PlanFile)
	if err != nil {
		return err
	}
	return validatePlanForPhase(cfg.Phase, plan)
}

func run(parent context.Context, cfg config) (evidence, error) {
	base, err := validateConfig(cfg)
	if err != nil {
		return evidence{}, err
	}
	token, err := readSecret(cfg.TokenFile, "token-file", 4096)
	if err != nil {
		return evidence{}, err
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return evidence{}, err
	}
	plan, planDigest, err := readPlan(cfg.PlanFile)
	if err != nil {
		return evidence{}, err
	}
	if err := validatePlanForPhase(cfg.Phase, plan); err != nil {
		return evidence{}, err
	}
	client := newClient()
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	result := evidence{
		SchemaVersion: "1.0.0", GeneratedAt: time.Now().UTC(), BaseOrigin: base.Scheme + "://" + base.Host,
		ProjectID: cfg.ProjectID, Phase: cfg.Phase, PlanID: plan.PlanID, PlanSHA256: planDigest,
		MetadataSHA256: metadataDigest, Metadata: metadata,
	}
	switch cfg.Phase {
	case "steady":
		stream := runSteady(parent, client, base, token, cfg, plan)
		exported := runExport(parent, client, base, token, cfg, plan, false)
		result.Stream, result.Export = &stream, &exported
		result.Passed = stream.Passed && exported.Passed
	case "overflow":
		stream := runSteady(parent, client, base, token, cfg, plan)
		result.Stream, result.Passed = &stream, stream.Passed
	case "revocation":
		stream, runErr := runRevocation(parent, client, base, token, cfg, plan)
		if runErr != nil {
			return evidence{}, runErr
		}
		result.Stream, result.Passed = &stream, stream.Passed
	case "export_limit":
		exported := runExport(parent, client, base, token, cfg, plan, true)
		result.Export, result.Passed = &exported, exported.Passed
	}
	return result, nil
}

func validatePlanForPhase(phase string, plan acceptancePlan) error {
	if phase == "overflow" && !plan.ExpectedOverflow || phase != "overflow" && plan.ExpectedOverflow {
		return errors.New("plan expected_overflow must be true only for the overflow phase")
	}
	if phase == "export_limit" && plan.ExpectedExportFailure != "export_limit_exceeded" ||
		phase != "export_limit" && plan.ExpectedExportFailure != "" {
		return errors.New("plan expected_export_failure must be export_limit_exceeded only for the export_limit phase")
	}
	return nil
}

func newClient() *http.Client {
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:    128, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirect rejected")
	}}
}

func validateConfig(cfg config) (*url.URL, error) {
	if cfg.VerifyEvidence != "" {
		return nil, nil
	}
	if cfg.ProjectID == "" || len(cfg.ProjectID) > 200 || strings.ContainsAny(cfg.ProjectID, "\r\n") {
		return nil, errors.New("project-id is required and must be at most 200 characters")
	}
	if cfg.Phase != "steady" && cfg.Phase != "overflow" && cfg.Phase != "revocation" && cfg.Phase != "export_limit" {
		return nil, errors.New("phase must be steady, overflow, revocation, or export_limit")
	}
	if cfg.Concurrency < 2 || cfg.Concurrency > 64 || cfg.SessionTimeout < 22*time.Second || cfg.SessionTimeout > 2*time.Minute ||
		cfg.ExportTimeout < 10*time.Second || cfg.ExportTimeout > 30*time.Minute {
		return nil, errors.New("acceptance bounds are invalid")
	}
	if cfg.Phase == "revocation" {
		if cfg.RevocationSignalFile == "" {
			return nil, errors.New("revocation-signal-file is required for revocation phase")
		}
		if _, err := os.Lstat(cfg.RevocationSignalFile); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("revocation-signal-file must not exist when the run starts")
		}
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("base-url must be an origin without credentials, path, query, or fragment")
	}
	host := base.Hostname()
	if base.Scheme != "https" && !(base.Scheme == "http" && (host == "127.0.0.1" || host == "::1" || host == "localhost")) {
		return nil, errors.New("base-url must use HTTPS except on loopback")
	}
	return base, nil
}

func runSteady(parent context.Context, client *http.Client, base *url.URL, token string, cfg config, plan acceptancePlan) streamEvidence {
	results := runStreams(parent, client, base, token, cfg, plan, false)
	result := summarizeStreams(results, cfg, plan)
	var cursor string
	for _, item := range results {
		if item.Cursor != "" {
			cursor = item.Cursor
			break
		}
	}
	if plan.ExpectedOverflow {
		return result
	}
	if cursor != "" {
		resumeContext, cancel := context.WithTimeout(parent, cfg.SessionTimeout)
		resumed := streamOne(resumeContext, client, base, token, cfg.ProjectID, plan, cursor, false, nil)
		cancel()
		seen := make(map[string]struct{})
		for _, item := range results {
			for _, identity := range item.Identities {
				seen[identity] = struct{}{}
			}
		}
		result.ResumeCursorAccepted = resumed.Connected && resumed.Failure == "" && resumed.ReconnectEvents == 1
		for _, identity := range resumed.Identities {
			if _, duplicate := seen[identity]; duplicate {
				result.ResumeCursorAccepted = false
			}
		}
		result.TamperedCursorRejected = probeCursor(parent, client, base, token, cfg.ProjectID, plan, cursor+"A", http.StatusBadRequest)
	}
	result.Passed = result.Passed && result.ResumeCursorAccepted && result.TamperedCursorRejected
	return result
}

func runRevocation(parent context.Context, client *http.Client, base *url.URL, token string, cfg config, plan acceptancePlan) (streamEvidence, error) {
	type delivered struct{ result sseResult }
	ctx, cancel := context.WithTimeout(parent, cfg.SessionTimeout)
	defer cancel()
	ready := make(chan struct{}, cfg.Concurrency)
	completed := make(chan delivered, cfg.Concurrency)
	for index := 0; index < cfg.Concurrency; index++ {
		go func() {
			completed <- delivered{streamOne(ctx, client, base, token, cfg.ProjectID, plan, "", false, ready)}
		}()
	}
	for index := 0; index < cfg.Concurrency; index++ {
		select {
		case <-ready:
		case <-ctx.Done():
			return streamEvidence{}, errors.New("SSE clients did not establish before the revocation deadline")
		}
	}
	fmt.Fprintln(os.Stderr, "SSE clients established; revoke Project log access, then create the revocation signal file")
	if err := waitForSignal(ctx, cfg.RevocationSignalFile); err != nil {
		return streamEvidence{}, err
	}
	signaledAt := time.Now()
	results := make([]sseResult, 0, cfg.Concurrency)
	for index := 0; index < cfg.Concurrency; index++ {
		select {
		case item := <-completed:
			results = append(results, item.result)
		case <-ctx.Done():
			return streamEvidence{}, errors.New("SSE clients did not reject revoked access before the deadline")
		}
	}
	result := summarizeStreams(results, cfg, plan)
	result.SlowConsumers = 0
	result.RevocationDetectedMS = time.Since(signaledAt).Milliseconds()
	result.Passed = result.Connected == cfg.Concurrency && result.ForbiddenEvents == cfg.Concurrency &&
		result.Completed == cfg.Concurrency && len(result.FailureKinds) == 0 && result.RevocationDetectedMS <= 8_000
	return result, nil
}

func runStreams(parent context.Context, client *http.Client, base *url.URL, token string, cfg config, plan acceptancePlan, revoked bool) []sseResult {
	ctx, cancel := context.WithTimeout(parent, cfg.SessionTimeout)
	defer cancel()
	results := make([]sseResult, cfg.Concurrency)
	var wait sync.WaitGroup
	for index := range results {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			results[index] = streamOne(ctx, client, base, token, cfg.ProjectID, plan, "", index == 0 && !revoked, nil)
		}(index)
	}
	wait.Wait()
	return results
}

func streamOne(ctx context.Context, client *http.Client, base *url.URL, token, projectID string, plan acceptancePlan, cursor string, slow bool, ready chan<- struct{}) sseResult {
	started := time.Now()
	result := sseResult{}
	requestURL := strings.TrimRight(base.String(), "/") + "/api/v1/logs/stream?" + streamQuery(projectID, plan, cursor).Encode()
	request, err := authorizedRequest(ctx, http.MethodGet, requestURL, token, nil, "text/event-stream")
	if err != nil {
		result.Failure = "request_build"
		return result
	}
	response, err := client.Do(request)
	if err != nil {
		result.Failure = "transport"
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		result.Failure = "stream_contract"
		return result
	}
	result.Connected = true
	if ready != nil {
		ready <- struct{}{}
	}
	if slow {
		select {
		case <-time.After(slowConsumerDelay):
		case <-ctx.Done():
			result.Failure = "session_timeout"
			return result
		}
	}
	reader := bufio.NewReaderSize(response.Body, 64<<10)
	for {
		block, readErr := readSSEBlock(reader)
		if len(block) > 0 {
			eventType, eventID, data, parseErr := parseSSEBlock(block)
			if parseErr != nil {
				result.Failure = "invalid_sse"
				break
			}
			switch eventType {
			case "heartbeat":
				result.Heartbeats++
			case "log":
				var item struct {
					ID        string `json:"id"`
					ProjectID string `json:"project_id"`
				}
				if eventID == "" || json.Unmarshal(data, &item) != nil || item.ID == "" || item.ProjectID != projectID {
					result.Failure = "invalid_log_event"
					break
				}
				result.LogEvents++
				result.Cursor = eventID
				result.Identities = append(result.Identities, item.ID)
			case "reconnect":
				if !jsonCode(data, "reauthenticate") {
					result.Failure = "invalid_reconnect"
				} else {
					result.ReconnectEvents++
				}
			case "overflow":
				if !jsonCode(data, "log_stream_overflow") {
					result.Failure = "invalid_overflow"
				} else {
					result.OverflowEvents++
				}
			case "error":
				if jsonCode(data, "forbidden") || jsonCode(data, "unauthenticated") {
					result.ForbiddenEvents++
				} else {
					result.Failure = "stream_error"
				}
			case "status":
				result.Failure = "provider_unavailable"
			default:
				result.Failure = "unknown_event"
			}
			if result.Failure != "" || result.ReconnectEvents > 0 || result.OverflowEvents > 0 || result.ForbiddenEvents > 0 {
				break
			}
		}
		if result.Failure != "" || result.ReconnectEvents > 0 || result.OverflowEvents > 0 || result.ForbiddenEvents > 0 {
			break
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				result.Failure = "unexpected_eof"
			} else if ctx.Err() != nil {
				result.Failure = "session_timeout"
			} else {
				result.Failure = "stream_read"
			}
			break
		}
	}
	result.DurationMS = time.Since(started).Milliseconds()
	return result
}

func readSSEBlock(reader *bufio.Reader) ([]byte, error) {
	block := make([]byte, 0, 1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(block)+len(line) > maximumSSEBlock {
			return nil, errors.New("SSE block exceeds limit")
		}
		block = append(block, line...)
		if len(line) == 1 && line[0] == '\n' || len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			return block, err
		}
		if err != nil {
			return block, err
		}
	}
}

func parseSSEBlock(block []byte) (string, string, []byte, error) {
	text := strings.ReplaceAll(string(block), "\r\n", "\n")
	if strings.HasPrefix(text, ":") {
		return "heartbeat", "", nil, nil
	}
	var eventType, eventID string
	var data []string
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n\n"), "\n") {
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch name {
		case "event":
			eventType = value
		case "id":
			eventID = value
		case "data":
			data = append(data, value)
		}
	}
	if eventType == "" || len(data) == 0 {
		return "", "", nil, errors.New("incomplete SSE event")
	}
	return eventType, eventID, []byte(strings.Join(data, "\n")), nil
}

func jsonCode(data []byte, expected string) bool {
	var value struct {
		Code string `json:"code"`
	}
	return json.Unmarshal(data, &value) == nil && value.Code == expected
}

func summarizeStreams(results []sseResult, cfg config, plan acceptancePlan) streamEvidence {
	result := streamEvidence{Clients: len(results), SlowConsumers: 1, FailureKinds: map[string]int{}}
	identities := make([]string, 0)
	for _, item := range results {
		if item.Connected {
			result.Connected++
		}
		if item.Failure == "" {
			result.Completed++
		} else {
			result.FailureKinds[item.Failure]++
		}
		result.LogEvents += item.LogEvents
		result.Heartbeats += item.Heartbeats
		result.ReconnectEvents += item.ReconnectEvents
		result.OverflowEvents += item.OverflowEvents
		result.ForbiddenEvents += item.ForbiddenEvents
		if item.DurationMS > result.MaximumDurationMS {
			result.MaximumDurationMS = item.DurationMS
		}
		identities = append(identities, item.Identities...)
	}
	if len(result.FailureKinds) == 0 {
		result.FailureKinds = nil
	}
	if len(identities) > 0 {
		result.EventIdentitySHA256 = identityDigest("stream-events", identities)
	}
	if plan.ExpectedOverflow {
		result.Passed = result.Connected == cfg.Concurrency && result.OverflowEvents == cfg.Concurrency && len(result.FailureKinds) == 0
	} else {
		result.Passed = result.Connected == cfg.Concurrency && result.Completed == cfg.Concurrency &&
			result.LogEvents >= plan.MinimumStreamEvents*cfg.Concurrency && result.Heartbeats >= cfg.Concurrency &&
			result.ReconnectEvents == cfg.Concurrency && result.OverflowEvents == 0 && result.ForbiddenEvents == 0 && len(result.FailureKinds) == 0
	}
	return result
}

func probeCursor(parent context.Context, client *http.Client, base *url.URL, token, projectID string, plan acceptancePlan, cursor string, expected int) bool {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	target := strings.TrimRight(base.String(), "/") + "/api/v1/logs/stream?" + streamQuery(projectID, plan, cursor).Encode()
	request, err := authorizedRequest(ctx, http.MethodGet, target, token, nil, "text/event-stream")
	if err != nil {
		return false
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == expected
}

func streamQuery(projectID string, plan acceptancePlan, cursor string) url.Values {
	query := url.Values{"project_id": {projectID}}
	for key, value := range plan.filters() {
		if value != "" {
			query.Set(key, value)
		}
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	return query
}

func (plan acceptancePlan) filters() map[string]string {
	return map[string]string{
		"application_id": plan.ApplicationID, "environment_id": plan.EnvironmentID,
		"managed_host_id": plan.ManagedHostID, "runtime_target_id": plan.RuntimeTargetID,
		"instance_id": plan.InstanceID, "deployment_id": plan.DeploymentID,
		"trace_id": plan.TraceID, "level": plan.Level, "q": plan.Text,
	}
}

func waitForSignal(ctx context.Context, path string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return errors.New("revocation signal was not observed before the deadline")
		case <-ticker.C:
			info, err := os.Lstat(path)
			if err == nil {
				if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
					return errors.New("revocation signal must be a regular non-symlink file")
				}
				return nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("inspect revocation signal: %w", err)
			}
		}
	}
}

func runExport(parent context.Context, client *http.Client, base *url.URL, token string, cfg config, plan acceptancePlan, expectLimit bool) exportEvidence {
	result := exportEvidence{}
	from, _ := time.Parse(time.RFC3339, plan.From)
	to, _ := time.Parse(time.RFC3339, plan.To)
	requested := exportRequest{From: from.UTC(), To: to.UTC(), ProjectID: cfg.ProjectID,
		ApplicationID: plan.ApplicationID, EnvironmentID: plan.EnvironmentID, ManagedHostID: plan.ManagedHostID,
		RuntimeTargetID: plan.RuntimeTargetID, InstanceID: plan.InstanceID, DeploymentID: plan.DeploymentID,
		TraceID: plan.TraceID, Level: plan.Level, Text: plan.Text}
	payload, _ := json.Marshal(requested)
	ctx, cancel := context.WithTimeout(parent, cfg.ExportTimeout)
	defer cancel()
	var job exportJob
	if err := jsonRequest(ctx, client, http.MethodPost, strings.TrimRight(base.String(), "/")+"/api/v1/log-exports", token, strings.NewReader(string(payload)), &job, http.StatusAccepted); err != nil {
		result.FailureCode = "create_failed"
		return result
	}
	for job.Status == "queued" || job.Status == "running" {
		select {
		case <-ctx.Done():
			result.FailureCode = "completion_timeout"
			return result
		case <-time.After(exportPollDelay):
		}
		if err := jsonRequest(ctx, client, http.MethodGet, strings.TrimRight(base.String(), "/")+"/api/v1/log-exports/"+url.PathEscape(job.ID), token, nil, &job, http.StatusOK); err != nil {
			result.FailureCode = "status_failed"
			return result
		}
	}
	result.Status, result.FailureCode = job.Status, job.FailureCode
	result.RecordCount, result.UncompressedSize, result.CompressedSize, result.ContentSHA256 = job.RecordCount, job.UncompressedSize, job.CompressedSize, job.SHA256
	result.RetentionSeconds = int64(job.ExpiresAt.Sub(job.CreatedAt).Seconds())
	if !sameExportRequest(job.Query, requested) || job.ProjectID != cfg.ProjectID || job.CreatedBy == "" {
		result.FailureCode = "response_contract"
		return result
	}
	if expectLimit {
		result.Passed = job.Status == "failed" && job.FailureCode == plan.ExpectedExportFailure &&
			job.FailureCode == "export_limit_exceeded" && job.RecordCount == 0 && job.CompressedSize == 0 && job.SHA256 == ""
		return result
	}
	if job.Status != "ready" || job.RecordCount != plan.ExpectedExportRecords || job.RecordCount < 0 || job.RecordCount > 10_000 ||
		job.UncompressedSize < 0 || job.UncompressedSize > maximumExportBytes || job.CompressedSize <= 0 || job.CompressedSize > maximumExportBytes ||
		!sha256Pattern.MatchString("sha256:"+job.SHA256) || result.RetentionSeconds < 23*3600 || result.RetentionSeconds > 25*3600 || job.CompletedAt == nil {
		return result
	}
	headersOK, contentOK, identities, auditOK := downloadAndVerify(ctx, client, base, token, cfg.ProjectID, job)
	result.DownloadHeadersValid, result.DownloadedContentValid, result.DownloadAuditFound = headersOK, contentOK, auditOK
	if len(identities) > 0 {
		result.EventIdentitySHA256 = identityDigest("export-events", identities)
	}
	result.Passed = headersOK && contentOK && auditOK
	return result
}

func sameExportRequest(left, right exportRequest) bool {
	return left.From.Equal(right.From) && left.To.Equal(right.To) && left.ProjectID == right.ProjectID &&
		left.ApplicationID == right.ApplicationID && left.EnvironmentID == right.EnvironmentID && left.ManagedHostID == right.ManagedHostID &&
		left.RuntimeTargetID == right.RuntimeTargetID && left.InstanceID == right.InstanceID && left.DeploymentID == right.DeploymentID &&
		left.TraceID == right.TraceID && left.Level == right.Level && left.Text == right.Text
}

func downloadAndVerify(ctx context.Context, client *http.Client, base *url.URL, token, projectID string, job exportJob) (bool, bool, []string, bool) {
	target := strings.TrimRight(base.String(), "/") + "/api/v1/log-exports/" + url.PathEscape(job.ID) + "/content"
	request, err := authorizedRequest(ctx, http.MethodGet, target, token, nil, "application/gzip")
	if err != nil {
		return false, false, nil, false
	}
	response, err := client.Do(request)
	if err != nil {
		return false, false, nil, false
	}
	defer response.Body.Close()
	headersOK := response.StatusCode == http.StatusOK && strings.HasPrefix(response.Header.Get("Content-Type"), "application/gzip") &&
		response.Header.Get("X-Content-SHA256") == job.SHA256 && response.Header.Get("Cache-Control") == "private, no-store" &&
		response.Header.Get("X-Content-Type-Options") == "nosniff" &&
		response.Header.Get("Content-Disposition") == fmt.Sprintf(`attachment; filename="owndock-logs-%s.ndjson.gz"`, job.ID)
	compressed, err := io.ReadAll(io.LimitReader(response.Body, maximumExportBytes+1))
	if err != nil || len(compressed) > maximumExportBytes || int64(len(compressed)) != job.CompressedSize || fmt.Sprintf("%x", sha256.Sum256(compressed)) != job.SHA256 {
		return headersOK, false, nil, false
	}
	zipper, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return headersOK, false, nil, false
	}
	defer zipper.Close()
	count, rawBytes := 0, int64(0)
	identities := make([]string, 0, job.RecordCount)
	scanner := bufio.NewScanner(io.LimitReader(zipper, maximumExportBytes+1))
	scanner.Buffer(make([]byte, 64<<10), maximumSSEBlock)
	valid := true
	for scanner.Scan() {
		line := scanner.Bytes()
		rawBytes += int64(len(line) + 1)
		var item struct {
			ID        string `json:"id"`
			ProjectID string `json:"project_id"`
		}
		if json.Unmarshal(line, &item) != nil || item.ID == "" || item.ProjectID != projectID {
			valid = false
			break
		}
		count++
		identities = append(identities, item.ID)
	}
	valid = valid && scanner.Err() == nil && count == job.RecordCount && rawBytes == job.UncompressedSize
	auditOK := findDownloadAudit(ctx, client, base, token, projectID, job.ID)
	return headersOK, valid, identities, auditOK
}

func findDownloadAudit(ctx context.Context, client *http.Client, base *url.URL, token, projectID, jobID string) bool {
	query := url.Values{"project_id": {projectID}, "limit": {"100"}}
	var response struct {
		Items []auditEvent `json:"items"`
	}
	if jsonRequest(ctx, client, http.MethodGet, strings.TrimRight(base.String(), "/")+"/api/v1/audit-events?"+query.Encode(), token, nil, &response, http.StatusOK) != nil {
		return false
	}
	for _, item := range response.Items {
		if item.Action == "log_export.download" && item.ResourceType == "log_export" && item.ResourceID == jobID {
			return true
		}
	}
	return false
}

func authorizedRequest(ctx context.Context, method, target, token string, body io.Reader, accept string) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", accept)
	request.Header.Set("Accept-Language", "en-US")
	request.Header.Set("X-Request-ID", fmt.Sprintf("logs-acceptance-%d", time.Now().UnixNano()))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request, nil
}

func jsonRequest(ctx context.Context, client *http.Client, method, target, token string, body io.Reader, output any, expected int) error {
	request, err := authorizedRequest(ctx, method, target, token, body, "application/json")
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != expected {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	limited := &io.LimitedReader{R: response.Body, N: maximumJSONBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if limited.N <= 0 {
		return errors.New("response exceeds limit")
	}
	return ensureJSONEOF(decoder)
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
	digest, err := readStrictJSON(path, "metadata-file", false, &value)
	if err != nil {
		return value, "", err
	}
	if err := validateMetadataValue(value); err != nil {
		return value, "", err
	}
	return value, digest, nil
}

func readPlan(path string) (acceptancePlan, string, error) {
	var value acceptancePlan
	digest, err := readStrictJSON(path, "plan-file", true, &value)
	if err != nil {
		return value, "", err
	}
	from, fromErr := time.Parse(time.RFC3339, value.From)
	to, toErr := time.Parse(time.RFC3339, value.To)
	if value.SchemaVersion != "1.0.0" || !metadataIDPattern.MatchString(value.PlanID) || fromErr != nil || toErr != nil || !to.After(from) || to.Sub(from) > 7*24*time.Hour ||
		value.MinimumStreamEvents < 1 || value.MinimumStreamEvents > 10_000 || value.ExpectedExportRecords < 0 || value.ExpectedExportRecords > 10_000 ||
		(value.ExpectedExportFailure != "" && value.ExpectedExportFailure != "export_limit_exceeded") {
		return value, "", errors.New("plan-file contains invalid identity, time range, counts, or failure expectation")
	}
	for key, item := range value.filters() {
		maximum := 200
		if key == "q" {
			maximum = 512
		} else if key == "level" {
			maximum = 32
		}
		if strings.ContainsAny(item, "\r\n") || len(item) > maximum {
			return value, "", errors.New("plan-file contains an invalid filter")
		}
	}
	return value, digest, nil
}

func readStrictJSON(path, label string, secret bool, output any) (string, error) {
	payload, err := evidencefile.ReadRegular(path, label, secret, 64<<10)
	if err != nil {
		return "", err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return "", err
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(output)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func readSecret(path, label string, maximum int64) (string, error) {
	payload, err := evidencefile.ReadRegular(path, label, true, maximum)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(payload))
	if len(value) < 32 || int64(len(value)) > maximum || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s contains an invalid bearer token", label)
	}
	return value, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func identityDigest(domain string, values []string) string {
	sort.Strings(values)
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, "owndock.logs-acceptance."+domain+"\x00")
	for _, value := range values {
		_, _ = io.WriteString(hasher, strconv.Itoa(len(value))+":"+value+"\x00")
	}
	return "sha256:" + hex.EncodeToString(hasher.Sum(nil))
}

func emitEvidence(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}

func verifyEvidenceSet(paths []string) (evidenceSet, error) {
	if len(paths) != 4 {
		return evidenceSet{}, errors.New("verify-evidence requires exactly four files")
	}
	result := evidenceSet{SchemaVersion: "1.0.0", Phases: map[string]string{}, Passed: true}
	var baseline *evidence
	seen := map[string]struct{}{}
	for _, raw := range paths {
		path := strings.TrimSpace(raw)
		if path == "" {
			return evidenceSet{}, errors.New("verify-evidence contains an empty path")
		}
		if _, ok := seen[path]; ok {
			return evidenceSet{}, errors.New("verify-evidence contains a duplicate path")
		}
		seen[path] = struct{}{}
		var item evidence
		fileDigest, err := readStrictJSON(path, "evidence-file", false, &item)
		if err != nil {
			return evidenceSet{}, err
		}
		if item.SchemaVersion != "1.0.0" || item.GeneratedAt.IsZero() || !item.Passed || !sha256Pattern.MatchString(item.MetadataSHA256) ||
			!sha256Pattern.MatchString(item.PlanSHA256) || !metadataIDPattern.MatchString(item.PlanID) || item.ProjectID == "" ||
			!validEvidenceOrigin(item.BaseOrigin) {
			return evidenceSet{}, errors.New("evidence file is invalid or failed")
		}
		if err := validateMetadataValue(item.Metadata); err != nil {
			return evidenceSet{}, err
		}
		canonical, _ := json.Marshal(item.Metadata)
		metadataDigest := sha256.Sum256(canonical)
		if item.MetadataSHA256 != "sha256:"+hex.EncodeToString(metadataDigest[:]) {
			return evidenceSet{}, errors.New("evidence metadata digest mismatch")
		}
		if _, ok := result.Phases[item.Phase]; ok {
			return evidenceSet{}, errors.New("duplicate evidence phase")
		}
		result.Phases[item.Phase] = fileDigest
		if !validPhaseEvidence(item) {
			return evidenceSet{}, errors.New("evidence phase payload is inconsistent")
		}
		if baseline == nil {
			copy := item
			baseline = &copy
			result.MetadataSHA256, result.RunID, result.Candidate, result.Commit = item.MetadataSHA256, item.Metadata.RunID, item.Metadata.CandidateVersion, item.Metadata.CandidateCommit
			result.BaseOrigin, result.ProjectID = item.BaseOrigin, item.ProjectID
		} else if item.MetadataSHA256 != baseline.MetadataSHA256 || item.BaseOrigin != baseline.BaseOrigin || item.ProjectID != baseline.ProjectID {
			return evidenceSet{}, errors.New("evidence files do not bind the same candidate, origin, and Project")
		}
	}
	for _, phase := range []string{"steady", "overflow", "revocation", "export_limit"} {
		if result.Phases[phase] == "" {
			return evidenceSet{}, errors.New("evidence set is missing a required phase")
		}
	}
	return result, nil
}

func validEvidenceOrigin(value string) bool {
	origin, err := url.Parse(value)
	if err != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return false
	}
	host := origin.Hostname()
	return origin.Scheme == "https" || origin.Scheme == "http" && (host == "127.0.0.1" || host == "::1" || host == "localhost")
}

func validateMetadataValue(value runMetadata) error {
	if value.SchemaVersion != "1.0.0" || !metadataIDPattern.MatchString(value.RunID) || !evidencecontract.ValidCandidateVersion(value.CandidateVersion) ||
		!commitPattern.MatchString(value.CandidateCommit) || !metadataIDPattern.MatchString(value.TopologyID) || !sha256Pattern.MatchString(value.TopologySHA256) {
		return errors.New("metadata contains an invalid run, candidate, commit, or topology identity")
	}
	required := []string{"server", "agent", "collector", "prometheus", "loki", "tempo"}
	if len(value.ComponentImages) < len(required) || len(value.ComponentImages) > 32 {
		return errors.New("metadata component_images must contain 6 through 32 reviewed images")
	}
	for _, name := range required {
		if !imagePattern.MatchString(value.ComponentImages[name]) {
			return fmt.Errorf("metadata component_images.%s must be an image@sha256 reference", name)
		}
	}
	for name, image := range value.ComponentImages {
		if !metadataNamePattern.MatchString(name) || !imagePattern.MatchString(image) {
			return errors.New("metadata component_images contains an invalid entry")
		}
	}
	return nil
}

func validPhaseEvidence(item evidence) bool {
	switch item.Phase {
	case "steady":
		return validSteadyStream(item.Stream) && validReadyExport(item.Export)
	case "overflow":
		return validOverflowStream(item.Stream) && item.Export == nil
	case "revocation":
		return validRevocationStream(item.Stream) && item.Export == nil
	case "export_limit":
		return item.Stream == nil && item.Export != nil && item.Export.Passed && item.Export.Status == "failed" &&
			item.Export.FailureCode == "export_limit_exceeded" && item.Export.RecordCount == 0 && item.Export.CompressedSize == 0 && item.Export.ContentSHA256 == ""
	default:
		return false
	}
}

func validSteadyStream(item *streamEvidence) bool {
	return item != nil && item.Passed && item.Clients >= 2 && item.Connected == item.Clients && item.Completed == item.Clients &&
		item.SlowConsumers == 1 && item.LogEvents >= item.Clients && item.Heartbeats >= item.Clients &&
		item.ReconnectEvents == item.Clients && item.OverflowEvents == 0 && item.ForbiddenEvents == 0 && len(item.FailureKinds) == 0 &&
		sha256Pattern.MatchString(item.EventIdentitySHA256) && item.ResumeCursorAccepted && item.TamperedCursorRejected
}

func validOverflowStream(item *streamEvidence) bool {
	return item != nil && item.Passed && item.Clients >= 2 && item.Connected == item.Clients && item.Completed == item.Clients &&
		item.SlowConsumers == 1 && item.OverflowEvents == item.Clients && item.ForbiddenEvents == 0 && len(item.FailureKinds) == 0
}

func validRevocationStream(item *streamEvidence) bool {
	return item != nil && item.Passed && item.Clients >= 2 && item.Connected == item.Clients && item.Completed == item.Clients &&
		item.SlowConsumers == 0 && item.ForbiddenEvents == item.Clients && item.OverflowEvents == 0 && len(item.FailureKinds) == 0 &&
		item.RevocationDetectedMS >= 0 && item.RevocationDetectedMS <= 8_000
}

func validReadyExport(item *exportEvidence) bool {
	plainSHA256 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	return item != nil && item.Passed && item.Status == "ready" && item.FailureCode == "" && item.RecordCount >= 0 && item.RecordCount <= 10_000 &&
		item.UncompressedSize >= 0 && item.UncompressedSize <= maximumExportBytes && item.CompressedSize > 0 && item.CompressedSize <= maximumExportBytes &&
		plainSHA256.MatchString(item.ContentSHA256) && (item.RecordCount == 0 && item.EventIdentitySHA256 == "" || item.RecordCount > 0 && sha256Pattern.MatchString(item.EventIdentitySHA256)) &&
		item.RetentionSeconds >= 23*3600 && item.RetentionSeconds <= 25*3600 && item.DownloadHeadersValid && item.DownloadedContentValid && item.DownloadAuditFound
}
