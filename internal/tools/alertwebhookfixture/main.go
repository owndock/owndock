package main

import (
	"bytes"
	"context"
	"crypto/hmac"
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
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const (
	webhookPath       = "/owndock-alerts"
	maximumBodyBytes  = 32 << 10
	maximumConcurrent = 64
)

type config struct {
	ListenAddress   string
	TLSCertFile     string
	TLSKeyFile      string
	SigningSecret   string
	MetadataFile    string
	Mode            string
	FailFirst       int
	StopAfter       int
	Observation     time.Duration
	MaximumRuntime  time.Duration
	ShutdownTimeout time.Duration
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

type verificationPayload struct {
	Version   string `json:"version"`
	Type      string `json:"type"`
	ChannelID string `json:"channel_id"`
	ProjectID string `json:"project_id"`
	Challenge string `json:"challenge"`
}

type notificationPayload struct {
	Version         string     `json:"version"`
	DeliveryID      string     `json:"delivery_id"`
	Event           string     `json:"event"`
	IncidentID      string     `json:"incident_id"`
	ProjectID       string     `json:"project_id"`
	RuleID          string     `json:"rule_id"`
	RuleName        string     `json:"rule_name"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	ApplicationID   string     `json:"application_id,omitempty"`
	EnvironmentID   string     `json:"environment_id,omitempty"`
	RuntimeTargetID string     `json:"runtime_target_id,omitempty"`
	InstanceID      string     `json:"instance_id,omitempty"`
	Metric          string     `json:"metric"`
	Observed        float64    `json:"observed"`
	Threshold       float64    `json:"threshold"`
	OpenedAt        time.Time  `json:"opened_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
}

type attempt struct {
	At         time.Time
	BodySHA256 string
	Response   int
}

type deliveryState struct {
	IdentitySHA256 string
	Event          string
	Attempts       []attempt
}

type receiver struct {
	secret    []byte
	mode      string
	failFirst int
	stopAfter int
	stop      func()
	sem       chan struct{}

	mu                   sync.Mutex
	startedAt            time.Time
	totalRequests        int
	verificationRequests int
	validRequests        int
	invalidRequests      int
	oversizedRequests    int
	deliveries           map[string]*deliveryState
}

type attemptEvidence struct {
	At                time.Time `json:"at"`
	SincePreviousMS   int64     `json:"since_previous_ms,omitempty"`
	ResponseStatus    int       `json:"response_status"`
	PayloadConsistent bool      `json:"payload_consistent"`
}

type deliveryEvidence struct {
	IdentitySHA256 string            `json:"identity_sha256"`
	Event          string            `json:"event"`
	Attempts       []attemptEvidence `json:"attempts"`
}

type evidence struct {
	SchemaVersion         string             `json:"schema_version"`
	GeneratedAt           time.Time          `json:"generated_at"`
	StartedAt             time.Time          `json:"started_at"`
	CompletedAt           time.Time          `json:"completed_at"`
	Mode                  string             `json:"mode"`
	FailFirst             int                `json:"fail_first"`
	StopAfterRequests     int                `json:"stop_after_requests"`
	ObservationDurationMS int64              `json:"observation_duration_ms,omitempty"`
	TLSCertificateSHA256  string             `json:"tls_certificate_sha256"`
	MetadataSHA256        string             `json:"metadata_sha256"`
	Metadata              runMetadata        `json:"metadata"`
	VerificationRequests  int                `json:"verification_requests"`
	TotalRequests         int                `json:"total_requests"`
	ValidRequests         int                `json:"valid_requests"`
	InvalidRequests       int                `json:"invalid_requests"`
	OversizedRequests     int                `json:"oversized_requests"`
	Deliveries            []deliveryEvidence `json:"deliveries"`
	Passed                bool               `json:"passed"`
}

type evidenceSet struct {
	SchemaVersion        string            `json:"schema_version"`
	MetadataSHA256       string            `json:"metadata_sha256"`
	RunID                string            `json:"run_id"`
	CandidateVersion     string            `json:"candidate_version"`
	CandidateCommit      string            `json:"candidate_commit"`
	TLSCertificateSHA256 string            `json:"tls_certificate_sha256"`
	Modes                map[string]string `json:"modes"`
	Passed               bool              `json:"passed"`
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
		if err := emitJSON(cfg.Output, result); err != nil {
			fmt.Fprintln(os.Stderr, "write evidence set:", err)
			os.Exit(2)
		}
		if !result.Passed {
			os.Exit(1)
		}
		return
	}
	metadata, metadataDigest, certificateDigest, secret, err := validateInputs(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer clear(secret)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, runtimeCancel := context.WithTimeout(ctx, cfg.MaximumRuntime)
	defer runtimeCancel()

	listener, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(2)
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	completed := make(chan struct{})
	var once sync.Once
	fixture := newReceiver(secret, cfg.Mode, cfg.FailFirst, cfg.StopAfter, func() { once.Do(func() { close(completed) }) })
	server.Handler = fixture
	serveError := make(chan error, 1)
	go func() { serveError <- server.ServeTLS(listener, cfg.TLSCertFile, cfg.TLSKeyFile) }()

	var observation <-chan time.Time
	var observationTimer *time.Timer
	if cfg.Mode == "quiet" {
		observationTimer = time.NewTimer(cfg.Observation)
		observation = observationTimer.C
		defer observationTimer.Stop()
	}
	select {
	case <-ctx.Done():
	case <-completed:
	case <-observation:
	case err = <-serveError:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "serve:", err)
			os.Exit(2)
		}
	}
	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	_ = server.Shutdown(shutdownContext)
	shutdownCancel()
	result := fixture.evidence(metadata, metadataDigest, certificateDigest, cfg.Observation)
	if err := emitEvidence(cfg.Output, result); err != nil {
		fmt.Fprintln(os.Stderr, "write evidence:", err)
		os.Exit(2)
	}
	if !result.Passed {
		os.Exit(1)
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.ListenAddress, "listen", "", "explicit TCP listen address, for example :8443")
	flag.StringVar(&cfg.TLSCertFile, "tls-cert-file", "", "PEM server certificate chain")
	flag.StringVar(&cfg.TLSKeyFile, "tls-key-file", "", "0600 PEM private key")
	flag.StringVar(&cfg.SigningSecret, "signing-secret-file", "", "0600 file containing the channel HMAC secret")
	flag.StringVar(&cfg.MetadataFile, "metadata-file", "", "reviewed observability run metadata JSON")
	flag.StringVar(&cfg.Mode, "mode", "success", "success, retry, dead, or quiet")
	flag.IntVar(&cfg.FailFirst, "fail-first", 0, "retry mode: return 503 for the first 1 through 7 attempts per delivery")
	flag.IntVar(&cfg.StopAfter, "stop-after-requests", 3, "stop after this many valid signed requests")
	flag.DurationVar(&cfg.Observation, "observation-duration", 2*time.Minute, "quiet mode: zero-request observation window from 30s to 30m")
	flag.DurationVar(&cfg.MaximumRuntime, "maximum-runtime", 4*time.Hour, "hard runtime limit from 1m to 8h")
	flag.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "graceful shutdown bound from 1s to 30s")
	flag.StringVar(&cfg.Output, "output", "", "required new evidence JSON path; refuses to overwrite")
	flag.StringVar(&cfg.VerifyEvidence, "verify-evidence", "", "comma-separated success,retry,dead,quiet evidence files to verify instead of serving")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate execution inputs without listening or writing evidence")
	flag.Parse()
	return cfg
}

func preflight(cfg config) error {
	if cfg.VerifyEvidence != "" {
		return errors.New("preflight cannot be combined with verify-evidence")
	}
	_, _, _, secret, err := validateInputs(cfg)
	clear(secret)
	return err
}

func newReceiver(secret []byte, mode string, failFirst, stopAfter int, stop func()) *receiver {
	return &receiver{secret: append([]byte(nil), secret...), mode: mode, failFirst: failFirst, stopAfter: stopAfter,
		stop: stop, sem: make(chan struct{}, maximumConcurrent), startedAt: time.Now().UTC(), deliveries: map[string]*deliveryState{}}
}

func (r *receiver) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	r.mu.Lock()
	r.totalRequests++
	r.mu.Unlock()
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if request.URL.Path != webhookPath || request.Method != http.MethodPost || request.URL.RawQuery != "" {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maximumBodyBytes)
	body, err := io.ReadAll(request.Body)
	if err != nil {
		r.mu.Lock()
		r.oversizedRequests++
		r.mu.Unlock()
		writer.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if !validSignature(r.secret, body, request.Header.Get("X-OwnDock-Signature")) {
		r.mu.Lock()
		r.invalidRequests++
		r.mu.Unlock()
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	event := request.Header.Get("X-OwnDock-Event")
	if event == "verification" {
		r.handleVerification(writer, body)
		return
	}
	r.handleNotification(writer, request, body, event)
}

func (r *receiver) handleVerification(writer http.ResponseWriter, body []byte) {
	var payload verificationPayload
	if decodeStrict(body, &payload) != nil || payload.Version != "v1" ||
		payload.Type != "owndock.alert_notification_channel.verification" || payload.ChannelID == "" || payload.ProjectID == "" ||
		!challengePattern.MatchString(payload.Challenge) {
		r.mu.Lock()
		r.invalidRequests++
		r.mu.Unlock()
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.verificationRequests++
	r.validRequests++
	shouldStop := r.validRequests >= r.stopAfter
	r.mu.Unlock()
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(map[string]string{"challenge": payload.Challenge})
	if shouldStop {
		go r.stop()
	}
}

func (r *receiver) handleNotification(writer http.ResponseWriter, request *http.Request, body []byte, event string) {
	var payload notificationPayload
	if decodeStrict(body, &payload) != nil || !validNotification(payload, event, request.Header.Get("X-OwnDock-Delivery")) {
		r.mu.Lock()
		r.invalidRequests++
		r.mu.Unlock()
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	bodyDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	r.mu.Lock()
	state := r.deliveries[payload.DeliveryID]
	if state == nil {
		state = &deliveryState{IdentitySHA256: identityDigest("delivery", payload.DeliveryID), Event: payload.Event}
		r.deliveries[payload.DeliveryID] = state
	}
	status := http.StatusNoContent
	if state.Event != payload.Event || len(state.Attempts) > 0 && state.Attempts[0].BodySHA256 != bodyDigest {
		status = http.StatusConflict
	} else if r.mode == "dead" || r.mode == "retry" && len(state.Attempts) < r.failFirst {
		status = http.StatusServiceUnavailable
	}
	state.Attempts = append(state.Attempts, attempt{At: time.Now().UTC(), BodySHA256: bodyDigest, Response: status})
	r.validRequests++
	shouldStop := r.validRequests >= r.stopAfter
	r.mu.Unlock()
	writer.WriteHeader(status)
	if shouldStop {
		go r.stop()
	}
}

func validNotification(payload notificationPayload, event, deliveryHeader string) bool {
	if payload.Version != "v1" || payload.DeliveryID == "" || payload.DeliveryID != deliveryHeader || payload.Event != event ||
		(payload.Event != "opened" && payload.Event != "recovered") || payload.IncidentID == "" || payload.ProjectID == "" ||
		payload.RuleID == "" || payload.RuleName == "" || (payload.Severity != "critical" && payload.Severity != "warning") ||
		payload.Metric == "" || payload.OpenedAt.IsZero() || payload.UpdatedAt.IsZero() {
		return false
	}
	if payload.Event == "opened" {
		return payload.Status != "resolved" && payload.ResolvedAt == nil
	}
	return payload.Status == "resolved" && payload.ResolvedAt != nil
}

func validSignature(secret, body []byte, header string) bool {
	if len(secret) < 32 || !strings.HasPrefix(header, "sha256=") || len(header) != len("sha256=")+64 {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(header, "sha256="))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

func decodeStrict(body []byte, output any) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func (r *receiver) evidence(metadata runMetadata, metadataDigest, certificateDigest string, observation time.Duration) evidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := evidence{SchemaVersion: "1.1.0", GeneratedAt: time.Now().UTC(), StartedAt: r.startedAt,
		CompletedAt: time.Now().UTC(), Mode: r.mode, FailFirst: r.failFirst, StopAfterRequests: r.stopAfter,
		TLSCertificateSHA256: certificateDigest, MetadataSHA256: metadataDigest, Metadata: metadata,
		VerificationRequests: r.verificationRequests, TotalRequests: r.totalRequests, ValidRequests: r.validRequests,
		InvalidRequests: r.invalidRequests, OversizedRequests: r.oversizedRequests}
	if r.mode == "quiet" {
		result.ObservationDurationMS = observation.Milliseconds()
	}
	keys := make([]string, 0, len(r.deliveries))
	for key := range r.deliveries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		state := r.deliveries[key]
		item := deliveryEvidence{IdentitySHA256: state.IdentitySHA256, Event: state.Event, Attempts: make([]attemptEvidence, len(state.Attempts))}
		for index, attempt := range state.Attempts {
			consistent := attempt.BodySHA256 == state.Attempts[0].BodySHA256
			item.Attempts[index] = attemptEvidence{At: attempt.At, ResponseStatus: attempt.Response, PayloadConsistent: consistent}
			if index > 0 {
				item.Attempts[index].SincePreviousMS = attempt.At.Sub(state.Attempts[index-1].At).Milliseconds()
			}
		}
		result.Deliveries = append(result.Deliveries, item)
	}
	result.Passed = evaluate(result)
	return result
}

func evaluate(result evidence) bool {
	if result.TotalRequests != result.ValidRequests+result.InvalidRequests+result.OversizedRequests || result.InvalidRequests != 0 || result.OversizedRequests != 0 {
		return false
	}
	switch result.Mode {
	case "success":
		if result.VerificationRequests < 1 || result.ValidRequests != result.StopAfterRequests || result.ObservationDurationMS != 0 {
			return false
		}
		seen := map[string]bool{}
		for _, delivery := range result.Deliveries {
			seen[delivery.Event] = true
			if len(delivery.Attempts) != 1 || delivery.Attempts[0].ResponseStatus != http.StatusNoContent || !delivery.Attempts[0].PayloadConsistent {
				return false
			}
		}
		return len(result.Deliveries) == 2 && seen["opened"] && seen["recovered"]
	case "retry":
		if result.VerificationRequests < 1 || result.ValidRequests != result.StopAfterRequests || result.ObservationDurationMS != 0 {
			return false
		}
		if len(result.Deliveries) != 1 || len(result.Deliveries[0].Attempts) != result.FailFirst+1 {
			return false
		}
		for index, item := range result.Deliveries[0].Attempts {
			if !item.PayloadConsistent || index < result.FailFirst && item.ResponseStatus != http.StatusServiceUnavailable || index == result.FailFirst && item.ResponseStatus != http.StatusNoContent {
				return false
			}
		}
		return validBackoff(result.Deliveries[0].Attempts)
	case "dead":
		if result.VerificationRequests < 1 || result.ValidRequests != result.StopAfterRequests || result.ObservationDurationMS != 0 {
			return false
		}
		if len(result.Deliveries) != 1 || len(result.Deliveries[0].Attempts) != 8 {
			return false
		}
		for _, item := range result.Deliveries[0].Attempts {
			if !item.PayloadConsistent || item.ResponseStatus != http.StatusServiceUnavailable {
				return false
			}
		}
		return validBackoff(result.Deliveries[0].Attempts)
	case "quiet":
		observation := time.Duration(result.ObservationDurationMS) * time.Millisecond
		return result.FailFirst == 0 && result.StopAfterRequests == 0 && result.TotalRequests == 0 &&
			result.VerificationRequests == 0 && result.ValidRequests == 0 && len(result.Deliveries) == 0 &&
			observation >= 30*time.Second && observation <= 30*time.Minute &&
			result.CompletedAt.Sub(result.StartedAt) >= observation
	default:
		return false
	}
}

func validBackoff(attempts []attemptEvidence) bool {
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

var (
	challengePattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	metadataIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}$`)
	metadataNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	commitPattern       = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	sha256Pattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern        = regexp.MustCompile(`^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$`)
)

func validateInputs(cfg config) (runMetadata, string, string, []byte, error) {
	if cfg.ListenAddress == "" || cfg.Output == "" || cfg.MetadataFile == "" || cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" || cfg.SigningSecret == "" {
		return runMetadata{}, "", "", nil, errors.New("listen, output, metadata, TLS certificate/key, and signing secret are required")
	}
	if cfg.Mode != "success" && cfg.Mode != "retry" && cfg.Mode != "dead" && cfg.Mode != "quiet" {
		return runMetadata{}, "", "", nil, errors.New("mode must be success, retry, dead, or quiet")
	}
	if cfg.Mode == "retry" && (cfg.FailFirst < 1 || cfg.FailFirst > 7) || cfg.Mode != "retry" && cfg.FailFirst != 0 {
		return runMetadata{}, "", "", nil, errors.New("fail-first must be 1 through 7 only in retry mode")
	}
	expected := 3
	if cfg.Mode == "retry" {
		expected = cfg.FailFirst + 2
	}
	if cfg.Mode == "dead" {
		expected = 9
	}
	if cfg.Mode == "quiet" {
		expected = 0
	}
	if cfg.StopAfter != expected {
		return runMetadata{}, "", "", nil, fmt.Errorf("stop-after-requests must be %d for %s mode", expected, cfg.Mode)
	}
	if cfg.MaximumRuntime < time.Minute || cfg.MaximumRuntime > 8*time.Hour || cfg.ShutdownTimeout < time.Second || cfg.ShutdownTimeout > 30*time.Second ||
		cfg.Observation < 30*time.Second || cfg.Observation > 30*time.Minute || cfg.Mode == "quiet" && cfg.Observation >= cfg.MaximumRuntime {
		return runMetadata{}, "", "", nil, errors.New("runtime bounds are invalid")
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddress); err != nil {
		return runMetadata{}, "", "", nil, errors.New("listen must be an explicit host:port address")
	}
	metadata, metadataDigest, err := readMetadata(cfg.MetadataFile)
	if err != nil {
		return runMetadata{}, "", "", nil, err
	}
	certificate, err := readRegular(cfg.TLSCertFile, "tls-cert-file", false, 1<<20)
	if err != nil {
		return runMetadata{}, "", "", nil, err
	}
	privateKey, err := readRegular(cfg.TLSKeyFile, "tls-key-file", true, 1<<20)
	if err != nil {
		return runMetadata{}, "", "", nil, err
	}
	defer clear(privateKey)
	if _, err := tls.X509KeyPair(certificate, privateKey); err != nil {
		return runMetadata{}, "", "", nil, errors.New("TLS certificate and key are invalid")
	}
	secret, err := readRegular(cfg.SigningSecret, "signing-secret-file", true, 4096)
	if err != nil || len(bytesTrimSpace(secret)) < 32 || len(bytesTrimSpace(secret)) > 4096 {
		return runMetadata{}, "", "", nil, errors.New("signing-secret-file must contain 32 through 4096 bytes")
	}
	secret = bytesTrimSpace(secret)
	return metadata, metadataDigest, fmt.Sprintf("sha256:%x", sha256.Sum256(certificate)), secret, nil
}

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
	return value, fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), nil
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

func readRegular(path, label string, secret bool, maximum int64) ([]byte, error) {
	return evidencefile.ReadRegular(path, label, secret, maximum)
}

func bytesTrimSpace(value []byte) []byte { return bytes.TrimSpace(value) }

func identityDigest(domain, value string) string {
	digest := sha256.Sum256([]byte("owndock.alert-webhook-fixture." + domain + "\x00" + value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

func verifyEvidenceSet(paths []string) (evidenceSet, error) {
	if len(paths) != 4 {
		return evidenceSet{}, errors.New("verify-evidence requires exactly four files")
	}
	result := evidenceSet{SchemaVersion: "1.1.0", Modes: map[string]string{}, Passed: true}
	var baseline *evidence
	seenPaths := map[string]struct{}{}
	for _, raw := range paths {
		path := strings.TrimSpace(raw)
		if path == "" {
			return evidenceSet{}, errors.New("verify-evidence contains an empty path")
		}
		if _, exists := seenPaths[path]; exists {
			return evidenceSet{}, errors.New("verify-evidence contains a duplicate path")
		}
		seenPaths[path] = struct{}{}
		payload, err := readRegular(path, "evidence-file", false, 1<<20)
		if err != nil {
			return evidenceSet{}, err
		}
		var item evidence
		if err := decodeStrict(payload, &item); err != nil {
			return evidenceSet{}, fmt.Errorf("decode evidence-file: %w", err)
		}
		if err := validateEvidence(item); err != nil {
			return evidenceSet{}, err
		}
		if _, duplicate := result.Modes[item.Mode]; duplicate {
			return evidenceSet{}, errors.New("verify-evidence contains a duplicate mode")
		}
		fileDigest := sha256.Sum256(payload)
		result.Modes[item.Mode] = "sha256:" + hex.EncodeToString(fileDigest[:])
		if baseline == nil {
			copy := item
			baseline = &copy
			result.MetadataSHA256, result.RunID = item.MetadataSHA256, item.Metadata.RunID
			result.CandidateVersion, result.CandidateCommit = item.Metadata.CandidateVersion, item.Metadata.CandidateCommit
			result.TLSCertificateSHA256 = item.TLSCertificateSHA256
		} else if item.MetadataSHA256 != baseline.MetadataSHA256 || item.TLSCertificateSHA256 != baseline.TLSCertificateSHA256 {
			return evidenceSet{}, errors.New("webhook evidence does not bind the same candidate metadata and TLS certificate")
		}
	}
	for _, mode := range []string{"success", "retry", "dead", "quiet"} {
		if result.Modes[mode] == "" {
			return evidenceSet{}, errors.New("webhook evidence set is missing a required mode")
		}
	}
	return result, nil
}

func validateEvidence(item evidence) error {
	if item.SchemaVersion != "1.1.0" || !item.Passed || item.GeneratedAt.IsZero() || item.StartedAt.IsZero() ||
		item.CompletedAt.Before(item.StartedAt) || !sha256Pattern.MatchString(item.TLSCertificateSHA256) ||
		!sha256Pattern.MatchString(item.MetadataSHA256) || validateMetadata(item.Metadata) != nil {
		return errors.New("webhook evidence identity or timing is invalid")
	}
	canonical, _ := json.Marshal(item.Metadata)
	digest := sha256.Sum256(canonical)
	if item.MetadataSHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
		return errors.New("webhook evidence metadata digest mismatch")
	}
	for _, delivery := range item.Deliveries {
		if !sha256Pattern.MatchString(delivery.IdentitySHA256) || (delivery.Event != "opened" && delivery.Event != "recovered") || len(delivery.Attempts) == 0 {
			return errors.New("webhook evidence contains an invalid delivery")
		}
		for index, attempt := range delivery.Attempts {
			if attempt.At.Before(item.StartedAt) || attempt.At.After(item.CompletedAt) || !attempt.PayloadConsistent || attempt.ResponseStatus < 200 || attempt.ResponseStatus > 599 {
				return errors.New("webhook evidence contains an invalid attempt")
			}
			if index == 0 && attempt.SincePreviousMS != 0 {
				return errors.New("first webhook attempt has a previous interval")
			}
			if index > 0 {
				actual := attempt.At.Sub(delivery.Attempts[index-1].At).Milliseconds()
				if attempt.SincePreviousMS != actual || actual < 0 {
					return errors.New("webhook evidence attempt interval is inconsistent")
				}
			}
		}
	}
	if !evaluate(item) {
		return errors.New("webhook evidence result is inconsistent")
	}
	return nil
}

func emitEvidence(path string, value evidence) error { return emitJSON(path, value) }

func emitJSON(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}
