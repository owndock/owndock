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
	"mime"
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

const maximumResponseBytes = 1 << 20

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	evidenceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,7}$`)
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern      = regexp.MustCompile(`^[a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
)

type config struct {
	BaseURL, RegistryURL, TokenFile, MetadataFile string
	ProjectID, Repository, Digest, Phase          string
	Duration, RequestTimeout, MaximumP95          time.Duration
	Concurrency, MinimumSamples                   int
	MaximumError                                  float64
	Output, VerifyEvidence                        string
	Preflight                                     bool
}

type runMetadata struct {
	SchemaVersion    string            `json:"schema_version"`
	RunID            string            `json:"run_id"`
	CandidateVersion string            `json:"candidate_version"`
	CandidateCommit  string            `json:"candidate_commit"`
	TopologyID       string            `json:"topology_id"`
	TopologySHA256   string            `json:"topology_sha256"`
	StorageProvider  string            `json:"storage_provider_id"`
	RegistryReplicas int               `json:"registry_replicas"`
	ComponentImages  map[string]string `json:"component_images"`
}

type registryInfo struct {
	Enabled         bool   `json:"enabled"`
	Server          string `json:"server"`
	Namespace       string `json:"namespace"`
	TokenTTLSeconds int64  `json:"token_ttl_seconds"`
}

type registryCredential struct {
	Repository string `json:"repository"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

type tokenResponse struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
}

type imageListResponse struct {
	Items []json.RawMessage `json:"items"`
}

type sample struct {
	Target, Status, Failure string
	Latency                 time.Duration
}

type endpointEvidence struct {
	Requests     int            `json:"requests"`
	Failures     int            `json:"failures"`
	ErrorRate    float64        `json:"error_rate"`
	P50MS        float64        `json:"p50_ms"`
	P95MS        float64        `json:"p95_ms"`
	P99MS        float64        `json:"p99_ms"`
	MaximumMS    float64        `json:"maximum_ms"`
	Statuses     map[string]int `json:"statuses"`
	FailureKinds map[string]int `json:"failure_kinds,omitempty"`
	Passed       bool           `json:"passed"`
}

type evidence struct {
	SchemaVersion  string                      `json:"schema_version"`
	GeneratedAt    time.Time                   `json:"generated_at"`
	BaseOrigin     string                      `json:"base_origin"`
	RegistryOrigin string                      `json:"registry_origin"`
	ProjectID      string                      `json:"project_id"`
	ImageIdentity  string                      `json:"image_identity_sha256"`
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
	Phases         map[string]string `json:"phases"`
	Passed         bool              `json:"passed"`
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
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := emitEvidence(cfg.Output, result); err != nil {
			fmt.Fprintln(os.Stderr, err)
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
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !result.Passed {
		os.Exit(1)
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.BaseURL, "base-url", "", "OwnDock API origin; HTTPS is required except for loopback")
	flag.StringVar(&cfg.RegistryURL, "registry-url", "", "Registry origin; HTTPS is required except for loopback")
	flag.StringVar(&cfg.TokenFile, "token-file", "", "0600 regular file containing one OwnDock bearer token")
	flag.StringVar(&cfg.MetadataFile, "metadata-file", "", "reviewed non-secret Registry topology metadata")
	flag.StringVar(&cfg.ProjectID, "project-id", "", "authorized Project ID")
	flag.StringVar(&cfg.Repository, "repository", "", "repository path below the Project namespace")
	flag.StringVar(&cfg.Digest, "digest", "", "known manifest digest")
	flag.StringVar(&cfg.Phase, "phase", "healthy", "healthy, outage, recovery, or restore")
	flag.DurationVar(&cfg.Duration, "duration", 30*time.Second, "load duration from 1s to 30m")
	flag.DurationVar(&cfg.RequestTimeout, "request-timeout", 10*time.Second, "per-request timeout from 1s to 30s")
	flag.DurationVar(&cfg.MaximumP95, "maximum-p95", 2*time.Second, "maximum accepted endpoint P95")
	flag.IntVar(&cfg.Concurrency, "concurrency", 8, "parallel clients from 1 to 128")
	flag.IntVar(&cfg.MinimumSamples, "minimum-samples", 20, "minimum samples per endpoint")
	flag.Float64Var(&cfg.MaximumError, "maximum-error-rate", .01, "maximum unexpected error rate")
	flag.StringVar(&cfg.Output, "output", "", "required new evidence JSON path; refuses to overwrite")
	flag.StringVar(&cfg.VerifyEvidence, "verify-evidence", "", "comma-separated healthy,outage,recovery evidence files")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate execution inputs without making network requests, issuing credentials, or writing evidence")
	flag.Parse()
	return cfg
}

func preflight(cfg config) error {
	if cfg.VerifyEvidence != "" {
		return errors.New("preflight cannot be combined with verify-evidence")
	}
	if _, _, err := validateConfig(cfg); err != nil {
		return err
	}
	if _, err := readSecretFile(cfg.TokenFile); err != nil {
		return err
	}
	if _, _, err := readMetadata(cfg.MetadataFile); err != nil {
		return err
	}
	return nil
}

func run(parent context.Context, cfg config) (evidence, error) {
	base, registry, err := validateConfig(cfg)
	if err != nil {
		return evidence{}, err
	}
	token, err := readSecretFile(cfg.TokenFile)
	if err != nil {
		return evidence{}, err
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return evidence{}, err
	}
	client := newClient(cfg)
	info, err := getRegistryInfo(parent, client, base, token, cfg.ProjectID)
	if err != nil {
		return evidence{}, err
	}
	if !info.Enabled || !sameRegistryHost(info.Server, registry.Host) {
		return evidence{}, errors.New("Registry capability is disabled or does not match registry-url")
	}
	credential, err := issueCredential(parent, client, base, token, cfg.ProjectID, cfg.Repository)
	if err != nil {
		return evidence{}, err
	}
	wantRepository := strings.TrimSuffix(info.Namespace, "/") + "/" + cfg.Repository
	if credential.Repository != wantRepository {
		return evidence{}, errors.New("issued credential repository does not match the Project namespace")
	}

	ctx, cancel := context.WithTimeout(parent, cfg.Duration)
	defer cancel()
	results := make(chan sample, cfg.Concurrency*2)
	var sequence atomic.Uint64
	var workers sync.WaitGroup
	for range cfg.Concurrency {
		workers.Add(1)
		go func() {
			defer workers.Done()
			var bearer string
			var refreshAt time.Time
			for ctx.Err() == nil {
				next := sequence.Add(1) % 3
				if next == 0 {
					item := queryImages(ctx, client, base, token, cfg.ProjectID)
					if ctx.Err() == nil {
						results <- item
					}
					continue
				}
				if next == 1 {
					started := time.Now()
					nextBearer, ttl, exchangeErr := exchangeToken(ctx, client, registry, credential)
					item := sample{Target: "registry_auth", Latency: time.Since(started)}
					if exchangeErr != nil {
						item.Status, item.Failure = "unavailable", classifyFailure(exchangeErr)
					} else {
						item.Status, bearer = "available", nextBearer
						if ttl <= 0 {
							ttl = time.Duration(info.TokenTTLSeconds) * time.Second
						}
						refreshAt = time.Now().Add(ttl * 3 / 4)
					}
					if ctx.Err() == nil {
						results <- item
					}
					continue
				}
				if bearer == "" || time.Now().After(refreshAt) {
					nextBearer, ttl, exchangeErr := exchangeToken(ctx, client, registry, credential)
					if exchangeErr != nil {
						if ctx.Err() == nil {
							results <- sample{Target: "registry_manifest", Status: "auth_unavailable", Failure: classifyFailure(exchangeErr)}
						}
						continue
					}
					bearer = nextBearer
					if ttl <= 0 {
						ttl = time.Duration(info.TokenTTLSeconds) * time.Second
					}
					refreshAt = time.Now().Add(ttl * 3 / 4)
				}
				item := readManifest(ctx, client, registry, credential.Repository, cfg.Digest, bearer)
				if item.Status == "unauthorized" {
					bearer = ""
				}
				if ctx.Err() == nil {
					results <- item
				}
			}
		}()
	}
	go func() { workers.Wait(); close(results) }()
	collected := map[string][]sample{"control_plane_images": {}, "registry_auth": {}, "registry_manifest": {}}
	for item := range results {
		collected[item.Target] = append(collected[item.Target], item)
	}
	endpoints := make(map[string]endpointEvidence, len(collected))
	passed := true
	for name, values := range collected {
		item := summarize(values, cfg, expectedStatus(cfg.Phase, name))
		endpoints[name] = item
		passed = passed && item.Passed
	}
	return evidence{
		SchemaVersion: "1.0.0", GeneratedAt: time.Now().UTC(), BaseOrigin: base.Scheme + "://" + base.Host,
		RegistryOrigin: registry.Scheme + "://" + registry.Host, ProjectID: cfg.ProjectID,
		ImageIdentity: identityHash(credential.Repository, cfg.Digest), Phase: cfg.Phase,
		DurationMS: cfg.Duration.Milliseconds(), Concurrency: cfg.Concurrency,
		MaximumP95MS: float64(cfg.MaximumP95.Microseconds()) / 1000, MaximumError: cfg.MaximumError,
		MinimumSamples: cfg.MinimumSamples, MetadataSHA256: metadataDigest, Metadata: metadata,
		Endpoints: endpoints, Passed: passed,
	}, nil
}

func validateConfig(cfg config) (*url.URL, *url.URL, error) {
	if cfg.VerifyEvidence != "" {
		if cfg.Output == "" {
			return nil, nil, errors.New("output is required")
		}
		return nil, nil, nil
	}
	if !identifierPattern.MatchString(cfg.ProjectID) || !repositoryPattern.MatchString(cfg.Repository) || !digestPattern.MatchString(cfg.Digest) {
		return nil, nil, errors.New("project-id, repository, or digest is invalid")
	}
	if cfg.Phase != "healthy" && cfg.Phase != "outage" && cfg.Phase != "recovery" && cfg.Phase != "restore" {
		return nil, nil, errors.New("phase must be healthy, outage, recovery, or restore")
	}
	if cfg.Duration < time.Second || cfg.Duration > 30*time.Minute || cfg.RequestTimeout < time.Second || cfg.RequestTimeout > 30*time.Second || cfg.MaximumP95 <= 0 || cfg.Concurrency < 1 || cfg.Concurrency > 128 || cfg.MinimumSamples < 1 || cfg.MaximumError < 0 || cfg.MaximumError > 1 || cfg.Output == "" || cfg.MetadataFile == "" {
		return nil, nil, errors.New("acceptance bounds or required paths are invalid")
	}
	base, err := validateOrigin(cfg.BaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("base-url: %w", err)
	}
	registry, err := validateOrigin(cfg.RegistryURL)
	if err != nil {
		return nil, nil, fmt.Errorf("registry-url: %w", err)
	}
	return base, registry, nil
}

func validateOrigin(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("must be an origin without credentials, path, query, or fragment")
	}
	host := parsed.Hostname()
	loopback := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback) {
		return nil, errors.New("HTTPS is required except for loopback")
	}
	parsed.Path = ""
	return parsed, nil
}

func newClient(cfg config) *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext, MaxIdleConns: cfg.Concurrency * 2, MaxIdleConnsPerHost: cfg.Concurrency},
		Timeout:       cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect rejected") },
	}
}

func getRegistryInfo(ctx context.Context, client *http.Client, base *url.URL, token, project string) (registryInfo, error) {
	var result registryInfo
	err := jsonRequest(ctx, client, http.MethodGet, base.String()+"/api/v1/projects/"+url.PathEscape(project)+"/internal-registry", token, nil, &result, http.StatusOK)
	return result, err
}

func issueCredential(ctx context.Context, client *http.Client, base *url.URL, token, project, repository string) (registryCredential, error) {
	var result registryCredential
	body := strings.NewReader(`{"repository":` + strconvQuote(repository) + `,"actions":["pull"]}`)
	err := jsonRequest(ctx, client, http.MethodPost, base.String()+"/api/v1/projects/"+url.PathEscape(project)+"/internal-registry/credentials", token, body, &result, http.StatusCreated)
	return result, err
}

func queryImages(ctx context.Context, client *http.Client, base *url.URL, token, project string) sample {
	started := time.Now()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+"/api/v1/projects/"+url.PathEscape(project)+"/internal-registry/images", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	item := sample{Target: "control_plane_images", Latency: time.Since(started)}
	if err != nil {
		item.Status, item.Failure = "unavailable", classifyFailure(err)
		return item
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(response.Body, maximumResponseBytes))
		item.Status, item.Failure = "unavailable", "control_plane_response"
		return item
	}
	var payload imageListResponse
	if err := decodeLimited(response.Body, &payload); err != nil {
		item.Status, item.Failure = "invalid", "control_plane_contract"
		return item
	}
	item.Status = "available"
	return item
}

func exchangeToken(ctx context.Context, client *http.Client, registry *url.URL, credential registryCredential) (string, time.Duration, error) {
	manifestURL := registry.String() + "/v2/" + credential.Repository + "/manifests/latest"
	request, _ := http.NewRequestWithContext(ctx, http.MethodHead, manifestURL, nil)
	request.SetBasicAuth(credential.Username, credential.Password)
	response, err := client.Do(request)
	if err != nil {
		return "", 0, err
	}
	response.Body.Close()
	challenge := response.Header.Get("WWW-Authenticate")
	if response.StatusCode != http.StatusUnauthorized || challenge == "" {
		return "", 0, errors.New("Registry did not return a bearer challenge")
	}
	params, err := parseBearerChallenge(challenge)
	wantScope := "repository:" + credential.Repository + ":pull"
	if err != nil || params["realm"] == "" || params["service"] == "" || params["scope"] != wantScope {
		return "", 0, errors.New("invalid Registry bearer challenge")
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != registry.Scheme || realm.Host != registry.Host {
		return "", 0, errors.New("Registry token realm is not same-origin")
	}
	query := realm.Query()
	query.Set("service", params["service"])
	query.Set("scope", params["scope"])
	realm.RawQuery = query.Encode()
	tokenRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	tokenRequest.SetBasicAuth(credential.Username, credential.Password)
	tokenResponseValue, err := client.Do(tokenRequest)
	if err != nil {
		return "", 0, err
	}
	defer tokenResponseValue.Body.Close()
	if tokenResponseValue.StatusCode != http.StatusOK {
		return "", 0, errors.New("Registry token exchange failed")
	}
	var payload tokenResponse
	if err := decodeLimited(tokenResponseValue.Body, &payload); err != nil {
		return "", 0, err
	}
	token := payload.Token
	if token == "" {
		token = payload.AccessToken
	}
	if token == "" || len(token) > 16384 {
		return "", 0, errors.New("Registry token response is invalid")
	}
	return token, time.Duration(payload.ExpiresIn) * time.Second, nil
}

func parseBearerChallenge(challenge string) (map[string]string, error) {
	const prefix = "Bearer "
	if len(challenge) <= len(prefix) || !strings.EqualFold(challenge[:len(prefix)], prefix) {
		return nil, errors.New("unsupported authentication scheme")
	}
	// Auth parameters are comma-separated while MIME parameters are
	// semicolon-separated. Convert only separators outside quoted values, then
	// delegate quote and duplicate-key validation to the standard parser.
	var normalized strings.Builder
	quoted, escaped := false, false
	for _, character := range strings.TrimSpace(challenge[len(prefix):]) {
		switch {
		case escaped:
			escaped = false
		case character == '\\' && quoted:
			escaped = true
		case character == '"':
			quoted = !quoted
		case character == ',' && !quoted:
			character = ';'
		}
		normalized.WriteRune(character)
	}
	if quoted || escaped {
		return nil, errors.New("unterminated quoted authentication parameter")
	}
	mediaType, params, err := mime.ParseMediaType("application/bearer;" + normalized.String())
	if err != nil || mediaType != "application/bearer" {
		return nil, errors.New("invalid bearer authentication parameters")
	}
	return params, nil
}

func readManifest(ctx context.Context, client *http.Client, registry *url.URL, repository, digest, bearer string) sample {
	started := time.Now()
	request, _ := http.NewRequestWithContext(ctx, http.MethodHead, registry.String()+"/v2/"+repository+"/manifests/"+digest, nil)
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json")
	response, err := client.Do(request)
	item := sample{Target: "registry_manifest", Latency: time.Since(started)}
	if err != nil {
		item.Status, item.Failure = "unavailable", classifyFailure(err)
		return item
	}
	response.Body.Close()
	switch {
	case response.StatusCode == http.StatusOK && response.Header.Get("Docker-Content-Digest") == digest:
		item.Status = "available"
	case response.StatusCode == http.StatusUnauthorized:
		item.Status, item.Failure = "unauthorized", "token_rejected"
	case response.StatusCode >= 500:
		item.Status = "unavailable"
	case response.StatusCode == http.StatusOK:
		item.Status, item.Failure = "invalid", "digest_mismatch"
	default:
		item.Status, item.Failure = "invalid", "unexpected_status"
	}
	return item
}

func jsonRequest(ctx context.Context, client *http.Client, method, target, token string, body io.Reader, output any, want int) error {
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		io.Copy(io.Discard, io.LimitReader(response.Body, maximumResponseBytes))
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	return decodeLimited(response.Body, output)
}

func decodeLimited(reader io.Reader, output any) error {
	limited := &io.LimitedReader{R: reader, N: maximumResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if limited.N <= 0 {
		return errors.New("response exceeds limit")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("response contains trailing JSON data")
	}
	return nil
}

func summarize(values []sample, cfg config, expected string) endpointEvidence {
	result := endpointEvidence{Requests: len(values), Statuses: map[string]int{}, FailureKinds: map[string]int{}}
	latencies := make([]time.Duration, 0, len(values))
	for _, value := range values {
		latencies = append(latencies, value.Latency)
		result.Statuses[value.Status]++
		if value.Failure != "" && value.Status != expected {
			result.Failures++
			result.FailureKinds[value.Failure]++
		} else if value.Status != expected {
			result.Failures++
			result.FailureKinds["unexpected_state"]++
		}
	}
	if len(values) > 0 {
		result.ErrorRate = float64(result.Failures) / float64(len(values))
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		result.P50MS, result.P95MS, result.P99MS = milliseconds(percentile(latencies, .50)), milliseconds(percentile(latencies, .95)), milliseconds(percentile(latencies, .99))
		result.MaximumMS = milliseconds(latencies[len(latencies)-1])
	}
	result.Passed = result.Requests >= cfg.MinimumSamples && result.ErrorRate <= cfg.MaximumError && result.P95MS <= milliseconds(cfg.MaximumP95) && result.Statuses[expected] == result.Requests
	return result
}

func expectedStatus(phase, target string) string {
	if phase == "outage" && target == "registry_manifest" {
		return "unavailable"
	}
	return "available"
}

func percentile(values []time.Duration, quantile float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	index := int(float64(len(values)-1)*quantile + .5)
	return values[index]
}

func milliseconds(value time.Duration) float64 { return float64(value.Microseconds()) / 1000 }

func readSecretFile(path string) (string, error) {
	value, err := evidencefile.ReadRegular(path, "token-file", true, 16384)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(value))
	if token == "" || len(token) > 16384 {
		return "", errors.New("token-file is empty or too large")
	}
	return token, nil
}

func readMetadata(path string) (runMetadata, string, error) {
	value, err := evidencefile.ReadRegular(path, "metadata-file", true, 64<<10)
	if err != nil {
		return runMetadata{}, "", err
	}
	var metadata runMetadata
	decoder := json.NewDecoder(strings.NewReader(string(value)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&metadata); err != nil {
		return runMetadata{}, "", err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return runMetadata{}, "", errors.New("metadata-file contains trailing JSON data")
	}
	if metadata.SchemaVersion != "1.0.0" || !evidenceIDPattern.MatchString(metadata.RunID) || !evidencecontract.ValidCandidateVersion(metadata.CandidateVersion) || !regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`).MatchString(metadata.CandidateCommit) || !evidenceIDPattern.MatchString(metadata.TopologyID) || !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(metadata.TopologySHA256) || !evidenceIDPattern.MatchString(metadata.StorageProvider) || metadata.RegistryReplicas < 2 {
		return runMetadata{}, "", errors.New("Registry acceptance metadata is invalid or not multi-replica")
	}
	for _, name := range []string{"server", "distribution", "edge"} {
		if !imagePattern.MatchString(metadata.ComponentImages[name]) {
			return runMetadata{}, "", fmt.Errorf("component image %s is missing or mutable", name)
		}
	}
	if len(metadata.ComponentImages) != 3 {
		return runMetadata{}, "", errors.New("component_images must contain exactly server, distribution, and edge")
	}
	canonical, _ := json.Marshal(metadata)
	digest := sha256.Sum256(canonical)
	return metadata, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func verifyEvidenceSet(paths []string) (evidenceSet, error) {
	if len(paths) != 3 {
		return evidenceSet{}, errors.New("exactly three evidence files are required")
	}
	result := evidenceSet{SchemaVersion: "1.0.0", Phases: map[string]string{}, Passed: true}
	var baseline *evidence
	for _, path := range paths {
		value, err := evidencefile.ReadRegular(strings.TrimSpace(path), "evidence-file", false, 4<<20)
		if err != nil {
			return evidenceSet{}, err
		}
		var item evidence
		decoder := json.NewDecoder(strings.NewReader(string(value)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&item); err != nil {
			return evidenceSet{}, err
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			return evidenceSet{}, errors.New("evidence contains trailing JSON data")
		}
		if item.SchemaVersion != "1.0.0" || !item.Passed || (item.Phase != "healthy" && item.Phase != "outage" && item.Phase != "recovery") || result.Phases[item.Phase] != "" {
			return evidenceSet{}, errors.New("evidence phase is invalid, duplicated, or did not pass")
		}
		if !evidenceStillPasses(item) {
			return evidenceSet{}, errors.New("evidence pass result does not match its endpoint summaries")
		}
		canonical, _ := json.Marshal(item.Metadata)
		metadataHash := sha256.Sum256(canonical)
		if item.MetadataSHA256 != "sha256:"+hex.EncodeToString(metadataHash[:]) {
			return evidenceSet{}, errors.New("evidence metadata digest does not match embedded metadata")
		}
		if baseline == nil {
			baseline = &item
			result.MetadataSHA256, result.RunID = item.MetadataSHA256, item.Metadata.RunID
		} else if item.MetadataSHA256 != baseline.MetadataSHA256 || item.BaseOrigin != baseline.BaseOrigin || item.RegistryOrigin != baseline.RegistryOrigin || item.ProjectID != baseline.ProjectID || item.ImageIdentity != baseline.ImageIdentity || item.DurationMS != baseline.DurationMS || item.Concurrency != baseline.Concurrency || item.MinimumSamples != baseline.MinimumSamples || item.MaximumP95MS != baseline.MaximumP95MS || item.MaximumError != baseline.MaximumError {
			return evidenceSet{}, errors.New("evidence phases do not describe the same run")
		}
		fileHash := sha256.Sum256(value)
		result.Phases[item.Phase] = "sha256:" + hex.EncodeToString(fileHash[:])
	}
	for _, phase := range []string{"healthy", "outage", "recovery"} {
		if result.Phases[phase] == "" {
			return evidenceSet{}, errors.New("healthy, outage, and recovery evidence are all required")
		}
	}
	return result, nil
}

func evidenceStillPasses(item evidence) bool {
	if len(item.Endpoints) != 3 {
		return false
	}
	for _, name := range []string{"control_plane_images", "registry_auth", "registry_manifest"} {
		endpoint, ok := item.Endpoints[name]
		if !ok || endpoint.Requests < item.MinimumSamples || endpoint.Requests <= 0 || endpoint.Failures < 0 || endpoint.Failures > endpoint.Requests {
			return false
		}
		wantError := float64(endpoint.Failures) / float64(endpoint.Requests)
		if endpoint.ErrorRate != wantError || endpoint.ErrorRate > item.MaximumError || endpoint.P95MS > item.MaximumP95MS || endpoint.Statuses[expectedStatus(item.Phase, name)] != endpoint.Requests || !endpoint.Passed {
			return false
		}
	}
	return true
}

func emitEvidence(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}

func sameRegistryHost(server, host string) bool {
	return strings.EqualFold(strings.TrimSuffix(server, "/"), host)
}

func identityHash(repository, digest string) string {
	value := sha256.Sum256([]byte("owndock-registry-acceptance-v1\x00" + repository + "\x00" + digest))
	return "sha256:" + hex.EncodeToString(value[:])
}

func classifyFailure(err error) string {
	var netError net.Error
	if errors.As(err, &netError) && netError.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	return "transport"
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
