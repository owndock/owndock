package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const maximumResponseBytes = 2 << 20

type config struct {
	BaseURL         string
	TokenFile       string
	ProjectID       string
	Phase           string
	Duration        time.Duration
	Concurrency     int
	RequestTimeout  time.Duration
	MaximumP95      time.Duration
	MaximumError    float64
	MinimumSamples  int
	Output          string
	MetadataFile    string
	VerifyEvidence  string
	RestoreManifest string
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

type target struct {
	Name           string
	Path           string
	ProviderStatus bool
}

type sample struct {
	Target  string
	Latency time.Duration
	Status  string
	Failure string
}

type endpointEvidence struct {
	Requests       int            `json:"requests"`
	Failures       int            `json:"failures"`
	ErrorRate      float64        `json:"error_rate"`
	P50MS          float64        `json:"p50_ms"`
	P95MS          float64        `json:"p95_ms"`
	P99MS          float64        `json:"p99_ms"`
	MaximumMS      float64        `json:"maximum_ms"`
	ProviderStatus map[string]int `json:"provider_status,omitempty"`
	FailureKinds   map[string]int `json:"failure_kinds,omitempty"`
	Passed         bool           `json:"passed"`
}

type evidence struct {
	SchemaVersion  string                      `json:"schema_version"`
	GeneratedAt    time.Time                   `json:"generated_at"`
	BaseOrigin     string                      `json:"base_origin"`
	ProjectID      string                      `json:"project_id"`
	Phase          string                      `json:"phase"`
	DurationMS     int64                       `json:"duration_ms"`
	Concurrency    int                         `json:"concurrency"`
	MaximumP95MS   float64                     `json:"maximum_p95_ms"`
	MaximumError   float64                     `json:"maximum_error_rate"`
	MinimumSamples int                         `json:"minimum_samples"`
	MetadataSHA256 string                      `json:"metadata_sha256"`
	Metadata       runMetadata                 `json:"metadata"`
	Endpoints      map[string]endpointEvidence `json:"endpoints"`
	Passed         bool                        `json:"passed"`
}

type evidenceSet struct {
	SchemaVersion  string            `json:"schema_version"`
	MetadataSHA256 string            `json:"metadata_sha256"`
	RunID          string            `json:"run_id"`
	Candidate      string            `json:"candidate_version"`
	Commit         string            `json:"candidate_commit"`
	Phases         map[string]string `json:"phases"`
	Passed         bool              `json:"passed"`
}

type restoreManifest struct {
	SchemaVersion      string               `json:"schema_version"`
	RestoreRunID       string               `json:"restore_run_id"`
	ProviderID         string               `json:"provider_id"`
	SourceBackupID     string               `json:"source_backup_id"`
	LokiRestoreTarget  string               `json:"loki_restore_target"`
	TempoRestoreTarget string               `json:"tempo_restore_target"`
	From               string               `json:"from"`
	To                 string               `json:"to"`
	ExpectedLogs       []restoreExpectedLog `json:"expected_logs"`
	ExpectedTraceIDs   []string             `json:"expected_trace_ids"`
}

type restoreExpectedLog struct {
	EventID string `json:"event_id"`
	Query   string `json:"query"`
}

type restoreCheck struct {
	IdentitySHA256 string `json:"identity_sha256"`
	Found          bool   `json:"found"`
	Failure        string `json:"failure,omitempty"`
}

type restoreEvidence struct {
	SchemaVersion  string         `json:"schema_version"`
	GeneratedAt    time.Time      `json:"generated_at"`
	RestoreRunID   string         `json:"restore_run_id"`
	BaseOrigin     string         `json:"base_origin"`
	ProjectID      string         `json:"project_id"`
	MetadataSHA256 string         `json:"metadata_sha256"`
	Metadata       runMetadata    `json:"metadata"`
	ManifestSHA256 string         `json:"restore_manifest_sha256"`
	Logs           []restoreCheck `json:"logs"`
	Traces         []restoreCheck `json:"traces"`
	Passed         bool           `json:"passed"`
}

func main() {
	cfg := parseFlags()
	if err := evidencefile.ValidateNewOutput(cfg.Output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.RestoreManifest != "" && cfg.VerifyEvidence != "" {
		fmt.Fprintln(os.Stderr, "restore-manifest and verify-evidence are mutually exclusive")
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
	if cfg.RestoreManifest != "" {
		result, err := runRestore(context.Background(), cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := emitEvidence(cfg.Output, result); err != nil {
			fmt.Fprintln(os.Stderr, "write restore evidence:", err)
			os.Exit(2)
		}
		if !result.Passed {
			os.Exit(1)
		}
		return
	}
	if cfg.VerifyEvidence != "" {
		result, err := verifyEvidenceSet(strings.Split(cfg.VerifyEvidence, ","))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := emitEvidence(cfg.Output, result); err != nil {
			fmt.Fprintln(os.Stderr, "write evidence-set result:", err)
			os.Exit(2)
		}
		if !result.Passed {
			os.Exit(1)
		}
		return
	}
	result, err := run(context.Background(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := emitEvidence(cfg.Output, result); err != nil {
		fmt.Fprintln(os.Stderr, "write acceptance evidence:", err)
		os.Exit(2)
	}
	if !result.Passed {
		os.Exit(1)
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.BaseURL, "base-url", "", "OwnDock API origin; HTTPS is required except for loopback")
	flag.StringVar(&cfg.TokenFile, "token-file", "", "0600 regular file containing one bearer token")
	flag.StringVar(&cfg.ProjectID, "project-id", "", "authorized Project ID used for every bounded query")
	flag.StringVar(&cfg.Phase, "phase", "healthy", "healthy, outage, or recovery")
	flag.DurationVar(&cfg.Duration, "duration", 30*time.Second, "load duration from 1s to 30m")
	flag.IntVar(&cfg.Concurrency, "concurrency", 8, "parallel clients from 1 to 128")
	flag.DurationVar(&cfg.RequestTimeout, "request-timeout", 10*time.Second, "per-request timeout from 1s to 30s")
	flag.DurationVar(&cfg.MaximumP95, "maximum-p95", 2*time.Second, "maximum accepted endpoint P95")
	flag.Float64Var(&cfg.MaximumError, "maximum-error-rate", 0.01, "maximum accepted transport/contract error rate")
	flag.IntVar(&cfg.MinimumSamples, "minimum-samples", 20, "minimum samples required per endpoint")
	flag.StringVar(&cfg.Output, "output", "", "required new evidence JSON path; refuses to overwrite")
	flag.StringVar(&cfg.MetadataFile, "metadata-file", "", "reviewed non-secret run metadata JSON binding candidate, topology, and component image digests")
	flag.StringVar(&cfg.VerifyEvidence, "verify-evidence", "", "comma-separated healthy,outage,recovery evidence files to verify instead of running load")
	flag.StringVar(&cfg.RestoreManifest, "restore-manifest", "", "reviewed restore manifest whose known log events and traces are verified through OwnDock APIs")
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
	if _, _, err := readMetadata(cfg.MetadataFile); err != nil {
		return err
	}
	if cfg.RestoreManifest != "" {
		if _, _, _, _, err := readRestoreManifest(cfg.RestoreManifest); err != nil {
			return err
		}
	}
	return nil
}

func run(parent context.Context, cfg config) (evidence, error) {
	base, err := validateConfig(cfg)
	if err != nil {
		return evidence{}, err
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		return evidence{}, err
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return evidence{}, err
	}
	targets := buildTargets(cfg.ProjectID)
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:    cfg.Concurrency * 2, MaxIdleConnsPerHost: cfg.Concurrency,
		IdleConnTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect rejected") },
	}
	ctx, cancel := context.WithTimeout(parent, cfg.Duration)
	defer cancel()
	samples := make(chan sample, cfg.Concurrency*2)
	var sequence atomic.Uint64
	var workers sync.WaitGroup
	for range cfg.Concurrency {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				item := targets[int(sequence.Add(1)-1)%len(targets)]
				samples <- execute(ctx, client, base, token, item, cfg.Phase)
			}
		}()
	}
	go func() { workers.Wait(); close(samples) }()
	collected := make(map[string][]sample, len(targets))
	for item := range samples {
		collected[item.Target] = append(collected[item.Target], item)
	}
	result := evidence{
		SchemaVersion: "1.1.0", GeneratedAt: time.Now().UTC(), BaseOrigin: base.Scheme + "://" + base.Host,
		ProjectID: cfg.ProjectID, Phase: cfg.Phase, DurationMS: cfg.Duration.Milliseconds(), Concurrency: cfg.Concurrency,
		MaximumP95MS: milliseconds(cfg.MaximumP95), MaximumError: cfg.MaximumError, MinimumSamples: cfg.MinimumSamples,
		MetadataSHA256: metadataDigest, Metadata: metadata,
		Endpoints: make(map[string]endpointEvidence, len(targets)), Passed: true,
	}
	for _, item := range targets {
		summary := summarize(collected[item.Name], cfg)
		result.Endpoints[item.Name] = summary
		result.Passed = result.Passed && summary.Passed
	}
	return result, nil
}

func validateConfig(cfg config) (*url.URL, error) {
	if cfg.MetadataFile == "" {
		return nil, errors.New("metadata-file is required")
	}
	if cfg.ProjectID == "" || len(cfg.ProjectID) > 200 || strings.ContainsAny(cfg.ProjectID, "\r\n") {
		return nil, errors.New("project-id is required and must be at most 200 characters")
	}
	if cfg.Phase != "healthy" && cfg.Phase != "outage" && cfg.Phase != "recovery" {
		return nil, errors.New("phase must be healthy, outage, or recovery")
	}
	if cfg.Duration < time.Second || cfg.Duration > 30*time.Minute || cfg.Concurrency < 1 || cfg.Concurrency > 128 ||
		cfg.RequestTimeout < time.Second || cfg.RequestTimeout > 30*time.Second || cfg.MaximumP95 <= 0 ||
		cfg.MaximumError < 0 || cfg.MaximumError > 1 || cfg.MinimumSamples < 1 {
		return nil, errors.New("acceptance bounds are invalid")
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

var (
	metadataIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}$`)
	metadataNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	commitPattern       = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	sha256Pattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern        = regexp.MustCompile(`^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$`)
)

func readMetadata(path string) (runMetadata, string, error) {
	payload, err := evidencefile.ReadRegular(path, "metadata-file", false, 64<<10)
	if err != nil {
		return runMetadata{}, "", err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var metadata runMetadata
	if err := decoder.Decode(&metadata); err != nil {
		return runMetadata{}, "", fmt.Errorf("decode metadata-file: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return runMetadata{}, "", fmt.Errorf("decode metadata-file: %w", err)
	}
	if err := validateMetadata(metadata); err != nil {
		return runMetadata{}, "", err
	}
	canonical, err := json.Marshal(metadata)
	if err != nil {
		return runMetadata{}, "", fmt.Errorf("encode canonical metadata: %w", err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	return metadata, digest, nil
}

func validateMetadata(metadata runMetadata) error {
	if metadata.SchemaVersion != "1.0.0" {
		return errors.New("metadata schema_version must be 1.0.0")
	}
	if !metadataIDPattern.MatchString(metadata.RunID) || !evidencecontract.ValidCandidateVersion(metadata.CandidateVersion) ||
		!commitPattern.MatchString(metadata.CandidateCommit) || !metadataIDPattern.MatchString(metadata.TopologyID) ||
		!sha256Pattern.MatchString(metadata.TopologySHA256) {
		return errors.New("metadata contains an invalid run, candidate, commit, or topology identity")
	}
	required := []string{"server", "agent", "collector", "prometheus", "loki", "tempo"}
	if len(metadata.ComponentImages) < len(required) || len(metadata.ComponentImages) > 32 {
		return errors.New("metadata component_images must contain 6 through 32 reviewed images")
	}
	for _, name := range required {
		if !imagePattern.MatchString(metadata.ComponentImages[name]) {
			return fmt.Errorf("metadata component_images.%s must be an image@sha256 reference", name)
		}
	}
	for name, image := range metadata.ComponentImages {
		if !metadataNamePattern.MatchString(name) || !imagePattern.MatchString(image) {
			return errors.New("metadata component_images contains an invalid name or digest reference")
		}
	}
	return nil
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

func readToken(path string) (string, error) {
	payload, err := evidencefile.ReadRegular(path, "token-file", true, 4096)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(payload))
	if len(token) < 32 || len(token) > 4096 || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("token-file contains an invalid bearer token")
	}
	return token, nil
}

func buildTargets(projectID string) []target {
	now := time.Now().UTC()
	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Format(time.RFC3339)
	common := url.Values{"from": {from}, "to": {to}, "project_id": {projectID}}
	monitoring := cloneValues(common)
	monitoring.Set("step", "60s")
	logs := cloneValues(common)
	logs.Set("limit", "100")
	traces := cloneValues(common)
	traces.Set("limit", "50")
	alerts := url.Values{"project_id": {projectID}, "limit": {"50"}}
	return []target{
		{Name: "monitoring", Path: "/api/v1/monitoring/query?" + monitoring.Encode(), ProviderStatus: true},
		{Name: "logs", Path: "/api/v1/logs?" + logs.Encode(), ProviderStatus: true},
		{Name: "traces", Path: "/api/v1/traces?" + traces.Encode(), ProviderStatus: true},
		{Name: "alerts", Path: "/api/v1/alerts?" + alerts.Encode()},
	}
}

func cloneValues(input url.Values) url.Values {
	output := make(url.Values, len(input))
	for key, values := range input {
		output[key] = append([]string(nil), values...)
	}
	return output
}

func execute(ctx context.Context, client *http.Client, base *url.URL, token string, item target, phase string) sample {
	started := time.Now()
	result := sample{Target: item.Name}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base.String(), "/")+item.Path, nil)
	if err != nil {
		result.Failure = "request_build"
		return result
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "en-US")
	response, err := client.Do(request)
	result.Latency = time.Since(started)
	if err != nil {
		if ctx.Err() != nil {
			result.Failure = "phase_complete"
		} else {
			result.Failure = "transport"
		}
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		result.Failure = fmt.Sprintf("http_%d", response.StatusCode)
		return result
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
	if err != nil || len(payload) > maximumResponseBytes {
		result.Failure = "response_bound"
		return result
	}
	if !item.ProviderStatus {
		return result
	}
	var envelope struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(payload, &envelope) != nil || envelope.Status == "" {
		result.Failure = "response_contract"
		return result
	}
	result.Status = envelope.Status
	if phase == "outage" && envelope.Status != "unavailable" {
		result.Failure = "provider_not_unavailable"
	} else if phase != "outage" && envelope.Status != "available" && envelope.Status != "no_data" {
		result.Failure = "provider_not_available"
	}
	return result
}

func summarize(samples []sample, cfg config) endpointEvidence {
	result := endpointEvidence{Requests: len(samples), ProviderStatus: map[string]int{}, FailureKinds: map[string]int{}}
	latencies := make([]time.Duration, 0, len(samples))
	for _, item := range samples {
		if item.Failure == "phase_complete" {
			continue
		}
		latencies = append(latencies, item.Latency)
		if item.Status != "" {
			result.ProviderStatus[item.Status]++
		}
		if item.Failure != "" {
			result.Failures++
			result.FailureKinds[item.Failure]++
		}
	}
	result.Requests = len(latencies)
	if result.Requests > 0 {
		result.ErrorRate = float64(result.Failures) / float64(result.Requests)
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		result.P50MS = milliseconds(percentile(latencies, 0.50))
		result.P95MS = milliseconds(percentile(latencies, 0.95))
		result.P99MS = milliseconds(percentile(latencies, 0.99))
		result.MaximumMS = milliseconds(latencies[len(latencies)-1])
	}
	if len(result.ProviderStatus) == 0 {
		result.ProviderStatus = nil
	}
	if len(result.FailureKinds) == 0 {
		result.FailureKinds = nil
	}
	result.Passed = result.Requests >= cfg.MinimumSamples && result.ErrorRate <= cfg.MaximumError && result.P95MS <= milliseconds(cfg.MaximumP95)
	return result
}

func percentile(values []time.Duration, fraction float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	index := int(float64(len(values)-1)*fraction + 0.5)
	return values[index]
}

func milliseconds(value time.Duration) float64 { return float64(value) / float64(time.Millisecond) }

var (
	restoreEventIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	restoreTraceIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{16,32}$`)
)

func runRestore(parent context.Context, cfg config) (restoreEvidence, error) {
	base, err := validateConfig(cfg)
	if err != nil {
		return restoreEvidence{}, err
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		return restoreEvidence{}, err
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return restoreEvidence{}, err
	}
	manifest, manifestDigest, from, to, err := readRestoreManifest(cfg.RestoreManifest)
	if err != nil {
		return restoreEvidence{}, err
	}
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:    4, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect rejected") },
	}
	result := restoreEvidence{
		SchemaVersion: "1.0.0", GeneratedAt: time.Now().UTC(), RestoreRunID: manifest.RestoreRunID,
		BaseOrigin: base.Scheme + "://" + base.Host,
		ProjectID:  cfg.ProjectID, MetadataSHA256: metadataDigest, Metadata: metadata,
		ManifestSHA256: manifestDigest, Logs: make([]restoreCheck, 0, len(manifest.ExpectedLogs)),
		Traces: make([]restoreCheck, 0, len(manifest.ExpectedTraceIDs)), Passed: true,
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(len(manifest.ExpectedLogs)+len(manifest.ExpectedTraceIDs))*cfg.RequestTimeout)
	defer cancel()
	for _, expected := range manifest.ExpectedLogs {
		check := verifyRestoredLog(ctx, client, base, token, cfg.ProjectID, from, to, expected)
		result.Logs = append(result.Logs, check)
		result.Passed = result.Passed && check.Found && check.Failure == ""
	}
	for _, traceID := range manifest.ExpectedTraceIDs {
		check := verifyRestoredTrace(ctx, client, base, token, cfg.ProjectID, from, to, traceID)
		result.Traces = append(result.Traces, check)
		result.Passed = result.Passed && check.Found && check.Failure == ""
	}
	return result, nil
}

func readRestoreManifest(path string) (restoreManifest, string, time.Time, time.Time, error) {
	payload, err := evidencefile.ReadRegular(path, "restore-manifest", false, 64<<10)
	if err != nil {
		return restoreManifest{}, "", time.Time{}, time.Time{}, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var manifest restoreManifest
	if err := decoder.Decode(&manifest); err != nil {
		return restoreManifest{}, "", time.Time{}, time.Time{}, fmt.Errorf("decode restore-manifest: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return restoreManifest{}, "", time.Time{}, time.Time{}, fmt.Errorf("decode restore-manifest: %w", err)
	}
	from, to, err := validateRestoreManifest(manifest)
	if err != nil {
		return restoreManifest{}, "", time.Time{}, time.Time{}, err
	}
	canonical, err := json.Marshal(manifest)
	if err != nil {
		return restoreManifest{}, "", time.Time{}, time.Time{}, fmt.Errorf("encode canonical restore-manifest: %w", err)
	}
	return manifest, fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), from, to, nil
}

func validateRestoreManifest(manifest restoreManifest) (time.Time, time.Time, error) {
	if manifest.SchemaVersion != "1.0.0" {
		return time.Time{}, time.Time{}, errors.New("restore-manifest schema_version must be 1.0.0")
	}
	for _, value := range []string{manifest.RestoreRunID, manifest.ProviderID, manifest.SourceBackupID, manifest.LokiRestoreTarget, manifest.TempoRestoreTarget} {
		if !metadataIDPattern.MatchString(value) {
			return time.Time{}, time.Time{}, errors.New("restore-manifest contains an invalid run, provider, backup, or target identity")
		}
	}
	from, err := time.Parse(time.RFC3339, manifest.From)
	if err != nil {
		return time.Time{}, time.Time{}, errors.New("restore-manifest from must be RFC3339")
	}
	to, err := time.Parse(time.RFC3339, manifest.To)
	if err != nil {
		return time.Time{}, time.Time{}, errors.New("restore-manifest to must be RFC3339")
	}
	if !to.After(from) || to.Sub(from) > 24*time.Hour {
		return time.Time{}, time.Time{}, errors.New("restore-manifest window must be positive and at most 24 hours")
	}
	if len(manifest.ExpectedLogs) < 1 || len(manifest.ExpectedLogs) > 100 || len(manifest.ExpectedTraceIDs) < 1 || len(manifest.ExpectedTraceIDs) > 100 {
		return time.Time{}, time.Time{}, errors.New("restore-manifest must contain 1 through 100 expected logs and traces")
	}
	seenLogs := make(map[string]struct{}, len(manifest.ExpectedLogs))
	for _, item := range manifest.ExpectedLogs {
		if !restoreEventIDPattern.MatchString(item.EventID) || !validRestoreQuery(item.Query) {
			return time.Time{}, time.Time{}, errors.New("restore-manifest contains an invalid expected log")
		}
		if _, exists := seenLogs[item.EventID]; exists {
			return time.Time{}, time.Time{}, errors.New("restore-manifest contains a duplicate log event")
		}
		seenLogs[item.EventID] = struct{}{}
	}
	seenTraces := make(map[string]struct{}, len(manifest.ExpectedTraceIDs))
	for _, traceID := range manifest.ExpectedTraceIDs {
		canonical := strings.ToLower(traceID)
		if !restoreTraceIDPattern.MatchString(traceID) {
			return time.Time{}, time.Time{}, errors.New("restore-manifest contains an invalid trace ID")
		}
		if _, exists := seenTraces[canonical]; exists {
			return time.Time{}, time.Time{}, errors.New("restore-manifest contains a duplicate trace ID")
		}
		seenTraces[canonical] = struct{}{}
	}
	return from.UTC(), to.UTC(), nil
}

func validRestoreQuery(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func verifyRestoredLog(ctx context.Context, client *http.Client, base *url.URL, token, projectID string, from, to time.Time, expected restoreExpectedLog) restoreCheck {
	check := restoreCheck{IdentitySHA256: restoreIdentityDigest("log", expected.EventID)}
	query := url.Values{
		"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "project_id": {projectID},
		"q": {expected.Query}, "limit": {"200"},
	}
	var payload struct {
		Status string `json:"status"`
		Events []struct {
			ID string `json:"id"`
		} `json:"events"`
	}
	status, err := restoreGET(ctx, client, strings.TrimRight(base.String(), "/")+"/api/v1/logs?"+query.Encode(), token, &payload)
	if err != nil {
		check.Failure = "request_failed"
		return check
	}
	if status != http.StatusOK {
		check.Failure = "http_status"
		return check
	}
	if payload.Status != "available" {
		check.Failure = "provider_unavailable"
		return check
	}
	for _, event := range payload.Events {
		if event.ID == expected.EventID {
			check.Found = true
			return check
		}
	}
	check.Failure = "not_found"
	return check
}

func verifyRestoredTrace(ctx context.Context, client *http.Client, base *url.URL, token, projectID string, from, to time.Time, traceID string) restoreCheck {
	check := restoreCheck{IdentitySHA256: restoreIdentityDigest("trace", strings.ToLower(traceID))}
	query := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "project_id": {projectID}}
	var payload struct {
		Status string `json:"status"`
		Trace  struct {
			Summary struct {
				TraceID string `json:"trace_id"`
			} `json:"summary"`
		} `json:"trace"`
	}
	requestURL := strings.TrimRight(base.String(), "/") + "/api/v1/traces/" + url.PathEscape(traceID) + "?" + query.Encode()
	status, err := restoreGET(ctx, client, requestURL, token, &payload)
	if err != nil {
		check.Failure = "request_failed"
		return check
	}
	if status == http.StatusNotFound {
		check.Failure = "not_found"
		return check
	}
	if status != http.StatusOK {
		check.Failure = "http_status"
		return check
	}
	if payload.Status != "available" || !strings.EqualFold(payload.Trace.Summary.TraceID, traceID) {
		check.Failure = "response_contract"
		return check
	}
	check.Found = true
	return check
}

func restoreGET(ctx context.Context, client *http.Client, requestURL, token string, destination any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "en-US")
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return response.StatusCode, nil
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
	if err != nil || len(payload) > maximumResponseBytes {
		return response.StatusCode, errors.New("response exceeds bound")
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	if err := decoder.Decode(destination); err != nil {
		return response.StatusCode, err
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return response.StatusCode, err
	}
	return response.StatusCode, nil
}

func restoreIdentityDigest(kind, identity string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(kind+"\x00"+identity)))
}

func emitEvidence(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}

func verifyEvidenceSet(paths []string) (evidenceSet, error) {
	if len(paths) != 3 {
		return evidenceSet{}, errors.New("verify-evidence requires exactly three comma-separated files")
	}
	result := evidenceSet{SchemaVersion: "1.0.0", Phases: map[string]string{}, Passed: true}
	var baseline *evidence
	seenPaths := make(map[string]struct{}, len(paths))
	for _, rawPath := range paths {
		path := strings.TrimSpace(rawPath)
		if path == "" {
			return evidenceSet{}, errors.New("verify-evidence contains an empty path")
		}
		if _, exists := seenPaths[path]; exists {
			return evidenceSet{}, errors.New("verify-evidence contains a duplicate path")
		}
		seenPaths[path] = struct{}{}
		item, fileDigest, err := readEvidence(path)
		if err != nil {
			return evidenceSet{}, err
		}
		if _, exists := result.Phases[item.Phase]; exists {
			return evidenceSet{}, errors.New("verify-evidence contains a duplicate phase")
		}
		result.Phases[item.Phase] = fileDigest
		result.Passed = result.Passed && item.Passed
		if baseline == nil {
			baseline = &item
			result.MetadataSHA256 = item.MetadataSHA256
			result.RunID = item.Metadata.RunID
			result.Candidate = item.Metadata.CandidateVersion
			result.Commit = item.Metadata.CandidateCommit
			continue
		}
		if item.MetadataSHA256 != baseline.MetadataSHA256 || item.BaseOrigin != baseline.BaseOrigin ||
			item.ProjectID != baseline.ProjectID || item.DurationMS != baseline.DurationMS ||
			item.Concurrency != baseline.Concurrency || item.MaximumP95MS != baseline.MaximumP95MS ||
			item.MaximumError != baseline.MaximumError || item.MinimumSamples != baseline.MinimumSamples {
			return evidenceSet{}, errors.New("evidence phases do not share identical metadata, target, and load bounds")
		}
	}
	for _, phase := range []string{"healthy", "outage", "recovery"} {
		if result.Phases[phase] == "" {
			return evidenceSet{}, fmt.Errorf("verify-evidence is missing %s phase", phase)
		}
	}
	return result, nil
}

func readEvidence(path string) (evidence, string, error) {
	payload, err := evidencefile.ReadRegular(path, "evidence-file", false, 4<<20)
	if err != nil {
		return evidence{}, "", err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var item evidence
	if err := decoder.Decode(&item); err != nil {
		return evidence{}, "", fmt.Errorf("decode evidence %q: %w", path, err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return evidence{}, "", fmt.Errorf("decode evidence %q: %w", path, err)
	}
	if item.SchemaVersion != "1.1.0" || (item.Phase != "healthy" && item.Phase != "outage" && item.Phase != "recovery") {
		return evidence{}, "", fmt.Errorf("evidence %q has an unsupported schema or phase", path)
	}
	if err := validateMetadata(item.Metadata); err != nil {
		return evidence{}, "", fmt.Errorf("evidence %q metadata: %w", path, err)
	}
	canonicalMetadata, err := json.Marshal(item.Metadata)
	if err != nil {
		return evidence{}, "", fmt.Errorf("encode evidence %q metadata: %w", path, err)
	}
	metadataDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonicalMetadata))
	if item.MetadataSHA256 != metadataDigest {
		return evidence{}, "", fmt.Errorf("evidence %q metadata digest does not match", path)
	}
	for _, endpoint := range []string{"monitoring", "logs", "traces", "alerts"} {
		if _, exists := item.Endpoints[endpoint]; !exists {
			return evidence{}, "", fmt.Errorf("evidence %q is missing endpoint %s", path, endpoint)
		}
	}
	if len(item.Endpoints) != 4 {
		return evidence{}, "", fmt.Errorf("evidence %q contains an unknown endpoint", path)
	}
	allEndpointsPassed := true
	for _, endpoint := range item.Endpoints {
		allEndpointsPassed = allEndpointsPassed && endpoint.Passed
	}
	if item.Passed != allEndpointsPassed {
		return evidence{}, "", fmt.Errorf("evidence %q has an inconsistent pass result", path)
	}
	return item, fmt.Sprintf("sha256:%x", sha256.Sum256(payload)), nil
}
