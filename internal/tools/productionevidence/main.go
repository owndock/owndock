package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const (
	maximumJSONBytes = 4 << 20
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
)

var requiredAttachments = evidencecontract.RequiredAttachments()

type config struct {
	ObservabilityMetadata string
	RegistryMetadata      string
	ObservabilitySummary  string
	LogsSummary           string
	WebhookSummary        string
	AlertsSummary         string
	ObjectRestore         string
	RegistrySummary       string
	RegistryRestore       string
	PhaseManifest         string
	AttachmentManifest    string
	VerifyBundle          string
	Output                string
	Preflight             bool
}

type observabilityMetadata struct {
	SchemaVersion    string            `json:"schema_version"`
	RunID            string            `json:"run_id"`
	CandidateVersion string            `json:"candidate_version"`
	CandidateCommit  string            `json:"candidate_commit"`
	TopologyID       string            `json:"topology_id"`
	TopologySHA256   string            `json:"topology_sha256"`
	ComponentImages  map[string]string `json:"component_images"`
}

type registryMetadata struct {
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

type evidenceSummary struct {
	SchemaVersion  string            `json:"schema_version"`
	MetadataSHA256 string            `json:"metadata_sha256"`
	RunID          string            `json:"run_id"`
	Candidate      string            `json:"candidate_version,omitempty"`
	Commit         string            `json:"candidate_commit,omitempty"`
	Phases         map[string]string `json:"phases"`
	Passed         bool              `json:"passed"`
}

type logsSummary struct {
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

type webhookSummary struct {
	SchemaVersion        string            `json:"schema_version"`
	MetadataSHA256       string            `json:"metadata_sha256"`
	RunID                string            `json:"run_id"`
	CandidateVersion     string            `json:"candidate_version"`
	CandidateCommit      string            `json:"candidate_commit"`
	TLSCertificateSHA256 string            `json:"tls_certificate_sha256"`
	Modes                map[string]string `json:"modes"`
	Passed               bool              `json:"passed"`
}

type alertsSummary struct {
	SchemaVersion               string            `json:"schema_version"`
	MetadataSHA256              string            `json:"metadata_sha256"`
	RunID                       string            `json:"run_id"`
	Candidate                   string            `json:"candidate_version"`
	Commit                      string            `json:"candidate_commit"`
	BaseOrigin                  string            `json:"base_origin"`
	ProjectID                   string            `json:"project_id"`
	RuleIdentity                string            `json:"rule_identity_sha256"`
	ChannelIdentity             string            `json:"channel_identity_sha256"`
	WebhookTLSCertificateSHA256 string            `json:"webhook_tls_certificate_sha256"`
	Phases                      map[string]string `json:"phases"`
	Passed                      bool              `json:"passed"`
}

type objectRestoreEvidence struct {
	SchemaVersion  string                `json:"schema_version"`
	GeneratedAt    time.Time             `json:"generated_at"`
	RestoreRunID   string                `json:"restore_run_id"`
	BaseOrigin     string                `json:"base_origin"`
	ProjectID      string                `json:"project_id"`
	MetadataSHA256 string                `json:"metadata_sha256"`
	Metadata       observabilityMetadata `json:"metadata"`
	ManifestSHA256 string                `json:"restore_manifest_sha256"`
	Logs           []restoreCheck        `json:"logs"`
	Traces         []restoreCheck        `json:"traces"`
	Passed         bool                  `json:"passed"`
}

type restoreCheck struct {
	IdentitySHA256 string `json:"identity_sha256"`
	Found          bool   `json:"found"`
	Failure        string `json:"failure,omitempty"`
}

type registryRestoreEvidence struct {
	SchemaVersion  string                              `json:"schema_version"`
	GeneratedAt    time.Time                           `json:"generated_at"`
	BaseOrigin     string                              `json:"base_origin"`
	RegistryOrigin string                              `json:"registry_origin"`
	ProjectID      string                              `json:"project_id"`
	ImageIdentity  string                              `json:"image_identity_sha256"`
	Phase          string                              `json:"phase"`
	DurationMS     int64                               `json:"duration_ms"`
	Concurrency    int                                 `json:"concurrency"`
	MaximumP95MS   float64                             `json:"maximum_p95_ms"`
	MaximumError   float64                             `json:"maximum_error_rate"`
	MinimumSamples int                                 `json:"minimum_samples"`
	MetadataSHA256 string                              `json:"metadata_sha256"`
	Metadata       registryMetadata                    `json:"metadata"`
	Endpoints      map[string]registryEndpointEvidence `json:"endpoints"`
	Passed         bool                                `json:"passed"`
}

type registryEndpointEvidence struct {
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

type attachmentManifest = evidencecontract.AttachmentManifest

type phaseManifest struct {
	SchemaVersion    string              `json:"schema_version"`
	CandidateVersion string              `json:"candidate_version"`
	CandidateCommit  string              `json:"candidate_commit"`
	Files            []phaseEvidenceFile `json:"files"`
}

type phaseEvidenceFile struct {
	System string `json:"system"`
	Phase  string `json:"phase"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type attachment = evidencecontract.Attachment

type attachmentReview struct {
	ReviewerIdentitySHA256  string    `json:"reviewer_identity_sha256"`
	ReviewedAt              time.Time `json:"reviewed_at"`
	ApprovalReferenceSHA256 string    `json:"approval_reference_sha256"`
}

type externalReport = evidencecontract.ExternalReport

type bundle struct {
	SchemaVersion               string                      `json:"schema_version"`
	GeneratedAt                 time.Time                   `json:"generated_at"`
	CandidateVersion            string                      `json:"candidate_version"`
	CandidateCommit             string                      `json:"candidate_commit"`
	ServerImage                 string                      `json:"server_image"`
	ObservabilityRunID          string                      `json:"observability_run_id"`
	ObservabilityTopologyID     string                      `json:"observability_topology_id"`
	ObservabilityTopologySHA256 string                      `json:"observability_topology_sha256"`
	RegistryRunID               string                      `json:"registry_run_id"`
	RegistryTopologyID          string                      `json:"registry_topology_id"`
	RegistryTopologySHA256      string                      `json:"registry_topology_sha256"`
	StorageProviderID           string                      `json:"storage_provider_id"`
	RegistryReplicas            int                         `json:"registry_replicas"`
	Evidence                    map[string]string           `json:"evidence"`
	PhaseEvidence               map[string]string           `json:"phase_evidence"`
	Attachments                 map[string]string           `json:"attachments"`
	ReportProfiles              map[string]string           `json:"report_profiles"`
	AttachmentReviews           map[string]attachmentReview `json:"attachment_reviews"`
	Passed                      bool                        `json:"passed"`
}

type verificationReceipt struct {
	SchemaVersion    string    `json:"schema_version"`
	VerifiedAt       time.Time `json:"verified_at"`
	CandidateVersion string    `json:"candidate_version"`
	CandidateCommit  string    `json:"candidate_commit"`
	BundleSHA256     string    `json:"bundle_sha256"`
	Passed           bool      `json:"passed"`
}

func main() {
	cfg := parseFlags()
	if err := execute(cfg, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func execute(cfg config, stdout io.Writer) error {
	if err := evidencefile.ValidateNewOutput(cfg.Output); err != nil {
		return err
	}
	result, err := verify(cfg)
	if err != nil {
		return err
	}
	if cfg.VerifyBundle != "" {
		receipt, err := verifyStoredBundle(cfg.VerifyBundle, result)
		if err != nil {
			return err
		}
		if cfg.Preflight {
			_, err = fmt.Fprintln(stdout, "preflight passed")
			return err
		}
		return emit(cfg.Output, receipt)
	}
	if cfg.Preflight {
		_, err = fmt.Fprintln(stdout, "preflight passed")
		return err
	}
	return emit(cfg.Output, result)
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.ObservabilityMetadata, "observability-metadata", "", "reviewed observability metadata JSON")
	flag.StringVar(&cfg.RegistryMetadata, "registry-metadata", "", "reviewed Registry metadata JSON")
	flag.StringVar(&cfg.ObservabilitySummary, "observability-summary", "", "observability healthy/outage/recovery summary")
	flag.StringVar(&cfg.LogsSummary, "logs-summary", "", "Logs four-phase summary")
	flag.StringVar(&cfg.WebhookSummary, "webhook-summary", "", "Webhook success/retry/dead/quiet summary")
	flag.StringVar(&cfg.AlertsSummary, "alerts-summary", "", "Alerts six-phase summary")
	flag.StringVar(&cfg.ObjectRestore, "object-restore", "", "Loki/Tempo isolated object restore evidence")
	flag.StringVar(&cfg.RegistrySummary, "registry-summary", "", "Registry healthy/outage/recovery summary")
	flag.StringVar(&cfg.RegistryRestore, "registry-restore", "", "Registry isolated restore evidence")
	flag.StringVar(&cfg.PhaseManifest, "phase-manifest", "", "manifest for all raw phase evidence files")
	flag.StringVar(&cfg.AttachmentManifest, "attachment-manifest", "", "reviewed external evidence attachment manifest")
	flag.StringVar(&cfg.VerifyBundle, "verify-bundle", "", "existing production evidence bundle to revalidate against all inputs")
	flag.StringVar(&cfg.Output, "output", "", "required new bundle or verification-receipt path; refuses to overwrite")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate all inputs without writing or consuming the selected output path")
	flag.Parse()
	return cfg
}

func verify(cfg config) (bundle, error) {
	paths := []string{cfg.ObservabilityMetadata, cfg.RegistryMetadata, cfg.ObservabilitySummary, cfg.LogsSummary,
		cfg.WebhookSummary, cfg.AlertsSummary, cfg.ObjectRestore, cfg.RegistrySummary, cfg.RegistryRestore,
		cfg.PhaseManifest, cfg.AttachmentManifest, cfg.Output}
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			return bundle{}, errors.New("all evidence paths and output are required")
		}
	}

	var obsMeta observabilityMetadata
	obsMetaFileDigest, err := readJSON(cfg.ObservabilityMetadata, &obsMeta)
	if err != nil {
		return bundle{}, fmt.Errorf("observability metadata: %w", err)
	}
	if err := validateObservabilityMetadata(obsMeta); err != nil {
		return bundle{}, err
	}
	obsMetaDigest := metadataDigest(obsMeta)
	var registryMeta registryMetadata
	registryMetaFileDigest, err := readJSON(cfg.RegistryMetadata, &registryMeta)
	if err != nil {
		return bundle{}, fmt.Errorf("registry metadata: %w", err)
	}
	if err := validateRegistryMetadata(registryMeta); err != nil {
		return bundle{}, err
	}
	registryMetaDigest := metadataDigest(registryMeta)
	if obsMeta.CandidateVersion != registryMeta.CandidateVersion || obsMeta.CandidateCommit != registryMeta.CandidateCommit {
		return bundle{}, errors.New("observability and Registry metadata do not bind the same candidate")
	}
	if imageRepository(obsMeta.ComponentImages["server"]) != imageRepository(registryMeta.ComponentImages["server"]) ||
		imageDigest(obsMeta.ComponentImages["server"]) != imageDigest(registryMeta.ComponentImages["server"]) {
		return bundle{}, errors.New("observability and Registry metadata do not bind the same Server image")
	}

	evidenceDigests := map[string]string{
		"observability_metadata": obsMetaFileDigest,
		"registry_metadata":      registryMetaFileDigest,
	}
	var observability evidenceSummary
	if evidenceDigests["observability"], err = readJSON(cfg.ObservabilitySummary, &observability); err != nil {
		return bundle{}, fmt.Errorf("observability summary: %w", err)
	}
	if err := validateSummary(observability, obsMetaDigest, obsMeta.RunID, obsMeta.CandidateVersion, obsMeta.CandidateCommit, []string{"healthy", "outage", "recovery"}, true); err != nil {
		return bundle{}, fmt.Errorf("observability summary: %w", err)
	}
	var logs logsSummary
	if evidenceDigests["logs"], err = readJSON(cfg.LogsSummary, &logs); err != nil {
		return bundle{}, fmt.Errorf("Logs summary: %w", err)
	}
	if logs.SchemaVersion != "1.0.0" || !logs.Passed || logs.MetadataSHA256 != obsMetaDigest || logs.RunID != obsMeta.RunID ||
		logs.Candidate != obsMeta.CandidateVersion || logs.Commit != obsMeta.CandidateCommit || logs.BaseOrigin == "" || logs.ProjectID == "" ||
		!exactDigestMap(logs.Phases, []string{"steady", "overflow", "revocation", "export_limit"}) {
		return bundle{}, errors.New("Logs summary is invalid or belongs to another acceptance run")
	}
	var webhook webhookSummary
	if evidenceDigests["webhook"], err = readJSON(cfg.WebhookSummary, &webhook); err != nil {
		return bundle{}, fmt.Errorf("Webhook summary: %w", err)
	}
	if webhook.SchemaVersion != "1.1.0" || !webhook.Passed || webhook.MetadataSHA256 != obsMetaDigest || webhook.RunID != obsMeta.RunID ||
		webhook.CandidateVersion != obsMeta.CandidateVersion || webhook.CandidateCommit != obsMeta.CandidateCommit || !digestPattern.MatchString(webhook.TLSCertificateSHA256) ||
		!exactDigestMap(webhook.Modes, []string{"success", "retry", "dead", "quiet"}) {
		return bundle{}, errors.New("Webhook summary is invalid or belongs to another acceptance run")
	}
	var alerts alertsSummary
	if evidenceDigests["alerts"], err = readJSON(cfg.AlertsSummary, &alerts); err != nil {
		return bundle{}, fmt.Errorf("Alerts summary: %w", err)
	}
	if alerts.SchemaVersion != "1.0.0" || !alerts.Passed || alerts.MetadataSHA256 != obsMetaDigest || alerts.RunID != obsMeta.RunID || alerts.BaseOrigin == "" || alerts.ProjectID == "" ||
		alerts.Candidate != obsMeta.CandidateVersion || alerts.Commit != obsMeta.CandidateCommit || alerts.WebhookTLSCertificateSHA256 != webhook.TLSCertificateSHA256 ||
		!digestPattern.MatchString(alerts.RuleIdentity) || !digestPattern.MatchString(alerts.ChannelIdentity) ||
		!exactDigestMap(alerts.Phases, []string{"opened", "provider_outage", "recovered", "retry", "dead", "binding_change"}) {
		return bundle{}, errors.New("Alerts summary is invalid or does not bind the Webhook receiver")
	}
	var objectRestore objectRestoreEvidence
	if evidenceDigests["object_restore"], err = readJSON(cfg.ObjectRestore, &objectRestore); err != nil {
		return bundle{}, fmt.Errorf("object restore evidence: %w", err)
	}
	if objectRestore.SchemaVersion != "1.0.0" || !objectRestore.Passed || objectRestore.GeneratedAt.IsZero() || objectRestore.RestoreRunID == "" || objectRestore.BaseOrigin == "" || objectRestore.ProjectID == "" ||
		objectRestore.MetadataSHA256 != obsMetaDigest || metadataDigest(objectRestore.Metadata) != obsMetaDigest || !digestPattern.MatchString(objectRestore.ManifestSHA256) ||
		!validRestoreChecks(objectRestore.Logs) || !validRestoreChecks(objectRestore.Traces) {
		return bundle{}, errors.New("object restore evidence is invalid or belongs to another acceptance run")
	}
	var registry evidenceSummary
	if evidenceDigests["registry"], err = readJSON(cfg.RegistrySummary, &registry); err != nil {
		return bundle{}, fmt.Errorf("Registry summary: %w", err)
	}
	if err := validateSummary(registry, registryMetaDigest, registryMeta.RunID, "", "", []string{"healthy", "outage", "recovery"}, false); err != nil {
		return bundle{}, fmt.Errorf("Registry summary: %w", err)
	}
	var registryRestore registryRestoreEvidence
	if evidenceDigests["registry_restore"], err = readJSON(cfg.RegistryRestore, &registryRestore); err != nil {
		return bundle{}, fmt.Errorf("Registry restore evidence: %w", err)
	}
	if !validRegistryRestore(registryRestore, registryMetaDigest) {
		return bundle{}, errors.New("Registry restore evidence is invalid or belongs to another acceptance run")
	}
	phaseEvidence, phaseManifestDigest, err := verifyPhaseEvidence(cfg.PhaseManifest, obsMeta.CandidateVersion, obsMeta.CandidateCommit, map[string]map[string]string{
		"observability": observability.Phases,
		"logs":          logs.Phases,
		"webhook":       webhook.Modes,
		"alerts":        alerts.Phases,
		"registry":      registry.Phases,
	})
	if err != nil {
		return bundle{}, err
	}
	evidenceDigests["phase_manifest"] = phaseManifestDigest

	attachments, reportProfiles, attachmentReviews, manifestDigest, err := verifyAttachments(
		cfg.AttachmentManifest, obsMeta.CandidateVersion, obsMeta.CandidateCommit, obsMeta.ComponentImages["server"],
	)
	if err != nil {
		return bundle{}, err
	}
	evidenceDigests["attachment_manifest"] = manifestDigest
	return bundle{
		SchemaVersion: evidencecontract.BundleSchemaVersion, GeneratedAt: time.Now().UTC(), CandidateVersion: obsMeta.CandidateVersion,
		CandidateCommit: obsMeta.CandidateCommit, ServerImage: obsMeta.ComponentImages["server"],
		ObservabilityRunID: obsMeta.RunID, ObservabilityTopologyID: obsMeta.TopologyID,
		ObservabilityTopologySHA256: obsMeta.TopologySHA256, RegistryRunID: registryMeta.RunID,
		RegistryTopologyID: registryMeta.TopologyID, RegistryTopologySHA256: registryMeta.TopologySHA256,
		StorageProviderID: registryMeta.StorageProvider, RegistryReplicas: registryMeta.RegistryReplicas,
		Evidence: evidenceDigests, PhaseEvidence: phaseEvidence, Attachments: attachments, ReportProfiles: reportProfiles,
		AttachmentReviews: attachmentReviews, Passed: true,
	}, nil
}

func validateObservabilityMetadata(value observabilityMetadata) error {
	if value.SchemaVersion != "1.0.0" || value.RunID == "" || !evidencecontract.ValidCandidateVersion(value.CandidateVersion) ||
		!commitPattern.MatchString(value.CandidateCommit) || value.TopologyID == "" || !digestPattern.MatchString(value.TopologySHA256) ||
		!exactImageMap(value.ComponentImages, []string{"server", "agent", "collector", "prometheus", "loki", "tempo"}) {
		return errors.New("observability metadata is invalid")
	}
	return nil
}

func validateRegistryMetadata(value registryMetadata) error {
	if value.SchemaVersion != "1.0.0" || value.RunID == "" || !evidencecontract.ValidCandidateVersion(value.CandidateVersion) ||
		!commitPattern.MatchString(value.CandidateCommit) || value.TopologyID == "" || !digestPattern.MatchString(value.TopologySHA256) ||
		value.StorageProvider == "" || value.RegistryReplicas < 2 || !exactImageMap(value.ComponentImages, []string{"server", "distribution", "edge"}) {
		return errors.New("Registry metadata is invalid")
	}
	return nil
}

func validateSummary(value evidenceSummary, metadataSHA, runID, candidate, commit string, phases []string, identity bool) error {
	if value.SchemaVersion != "1.0.0" || !value.Passed || value.MetadataSHA256 != metadataSHA || value.RunID != runID || !exactDigestMap(value.Phases, phases) {
		return errors.New("summary identity, phases, or pass result is invalid")
	}
	if identity && (value.Candidate != candidate || value.Commit != commit) {
		return errors.New("summary belongs to another candidate")
	}
	return nil
}

func exactDigestMap(values map[string]string, names []string) bool {
	if len(values) != len(names) {
		return false
	}
	for _, name := range names {
		if !digestPattern.MatchString(values[name]) {
			return false
		}
	}
	return true
}

func exactImageMap(values map[string]string, names []string) bool {
	if len(values) != len(names) {
		return false
	}
	for _, name := range names {
		if !imagePattern.MatchString(values[name]) || imageRepository(values[name]) == "" || !digestPattern.MatchString(imageDigest(values[name])) {
			return false
		}
	}
	return true
}

func imageRepository(value string) string {
	before, _, ok := strings.Cut(value, "@")
	if !ok || before == "" {
		return ""
	}
	lastSlash, lastColon := strings.LastIndex(before, "/"), strings.LastIndex(before, ":")
	if lastColon > lastSlash {
		before = before[:lastColon]
	}
	return before
}

func imageDigest(value string) string {
	_, after, ok := strings.Cut(value, "@")
	if !ok {
		return ""
	}
	return after
}

func validRestoreChecks(values []restoreCheck) bool {
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !digestPattern.MatchString(value.IdentitySHA256) || !value.Found || value.Failure != "" {
			return false
		}
	}
	return true
}

func validRegistryRestore(value registryRestoreEvidence, metadataSHA string) bool {
	if value.SchemaVersion != "1.0.0" || !value.Passed || value.GeneratedAt.IsZero() || value.Phase != "restore" || value.BaseOrigin == "" || value.RegistryOrigin == "" || value.ProjectID == "" || !digestPattern.MatchString(value.ImageIdentity) ||
		value.MetadataSHA256 != metadataSHA || metadataDigest(value.Metadata) != metadataSHA || value.DurationMS <= 0 ||
		value.Concurrency < 1 || value.MinimumSamples < 1 || value.MaximumP95MS <= 0 || value.MaximumError < 0 || value.MaximumError > 1 ||
		len(value.Endpoints) != 3 {
		return false
	}
	for _, name := range []string{"control_plane_images", "registry_auth", "registry_manifest"} {
		endpoint, ok := value.Endpoints[name]
		if !ok || !endpoint.Passed || endpoint.Requests < value.MinimumSamples || endpoint.Failures < 0 || endpoint.Failures > endpoint.Requests ||
			endpoint.ErrorRate != float64(endpoint.Failures)/float64(endpoint.Requests) || endpoint.ErrorRate > value.MaximumError || endpoint.P95MS > value.MaximumP95MS ||
			endpoint.Statuses["available"] != endpoint.Requests {
			return false
		}
	}
	return true
}

func verifyPhaseEvidence(path, candidate, commit string, expected map[string]map[string]string) (map[string]string, string, error) {
	var manifest phaseManifest
	manifestDigest, err := readJSON(path, &manifest)
	if err != nil {
		return nil, "", fmt.Errorf("phase manifest: %w", err)
	}
	wantFiles := 0
	for _, phases := range expected {
		wantFiles += len(phases)
	}
	if manifest.SchemaVersion != "1.0.0" || manifest.CandidateVersion != candidate || manifest.CandidateCommit != commit || len(manifest.Files) != wantFiles {
		return nil, "", errors.New("phase manifest is incomplete or belongs to another candidate")
	}
	base := filepath.Dir(path)
	result := make(map[string]string, wantFiles)
	seenPaths := make(map[string]struct{}, wantFiles)
	for _, item := range manifest.Files {
		key := item.System + "." + item.Phase
		phases, knownSystem := expected[item.System]
		expectedDigest, knownPhase := phases[item.Phase]
		if !knownSystem || !knownPhase || item.Path == "" || !digestPattern.MatchString(item.SHA256) || result[key] != "" || item.SHA256 != expectedDigest {
			return nil, "", errors.New("phase manifest contains an unknown, duplicate, or summary-mismatched item")
		}
		phasePath := item.Path
		if !filepath.IsAbs(phasePath) {
			phasePath = filepath.Join(base, phasePath)
		}
		phasePath = filepath.Clean(phasePath)
		if _, exists := seenPaths[phasePath]; exists {
			return nil, "", errors.New("phase manifest reuses one file for multiple phases")
		}
		seenPaths[phasePath] = struct{}{}
		digest, err := digestRegularFile(phasePath, maximumJSONBytes)
		if err != nil {
			return nil, "", fmt.Errorf("phase evidence %s: %w", key, err)
		}
		if digest != item.SHA256 {
			return nil, "", fmt.Errorf("phase evidence %s digest does not match", key)
		}
		result[key] = digest
	}
	for system, phases := range expected {
		for phase := range phases {
			if result[system+"."+phase] == "" {
				return nil, "", fmt.Errorf("phase manifest is missing %s.%s", system, phase)
			}
		}
	}
	return result, manifestDigest, nil
}

func verifyAttachments(path, candidate, commit, serverImage string) (map[string]string, map[string]string, map[string]attachmentReview, string, error) {
	var manifest attachmentManifest
	manifestDigest, err := readJSON(path, &manifest)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("attachment manifest: %w", err)
	}
	if manifest.SchemaVersion != evidencecontract.AttachmentManifestSchemaVersion || manifest.CandidateVersion != candidate || manifest.CandidateCommit != commit || len(manifest.Attachments) != len(requiredAttachments) {
		return nil, nil, nil, "", errors.New("attachment manifest is incomplete or belongs to another candidate")
	}
	base := filepath.Dir(path)
	result := make(map[string]string, len(manifest.Attachments))
	profiles := make(map[string]string, len(manifest.Attachments))
	reviews := make(map[string]attachmentReview, len(manifest.Attachments))
	seenPaths := make(map[string]struct{}, len(manifest.Attachments))
	for _, item := range manifest.Attachments {
		_, reviewedOffset := item.ReviewedAt.Zone()
		if item.Path == "" || !digestPattern.MatchString(item.SHA256) || result[item.Kind] != "" ||
			!digestPattern.MatchString(item.ReviewerIdentitySHA256) || !digestPattern.MatchString(item.ApprovalReferenceSHA256) ||
			item.ReviewerIdentitySHA256 == item.ApprovalReferenceSHA256 || item.ReviewedAt.IsZero() || reviewedOffset != 0 ||
			item.ReviewedAt.After(time.Now().UTC().Add(5*time.Minute)) {
			return nil, nil, nil, "", errors.New("attachment manifest contains an invalid, unreviewed, future-reviewed, or duplicate item")
		}
		attachmentPath := item.Path
		if !filepath.IsAbs(attachmentPath) {
			attachmentPath = filepath.Join(base, attachmentPath)
		}
		attachmentPath = filepath.Clean(attachmentPath)
		if _, exists := seenPaths[attachmentPath]; exists {
			return nil, nil, nil, "", errors.New("attachment manifest reuses one file for multiple report kinds")
		}
		seenPaths[attachmentPath] = struct{}{}
		var report externalReport
		digest, err := readJSON(attachmentPath, &report)
		if err != nil {
			return nil, nil, nil, "", fmt.Errorf("attachment %s: %w", item.Kind, err)
		}
		if digest != item.SHA256 {
			return nil, nil, nil, "", fmt.Errorf("attachment %s digest does not match", item.Kind)
		}
		if err := evidencecontract.ValidateExternalReport(report, item.Kind, candidate, commit, serverImage, time.Now().UTC()); err != nil {
			return nil, nil, nil, "", fmt.Errorf("attachment %s: %w", item.Kind, err)
		}
		if item.ReviewedAt.Before(report.CompletedAt) {
			return nil, nil, nil, "", fmt.Errorf("attachment %s was reviewed before the report completed", item.Kind)
		}
		result[item.Kind] = digest
		profiles[item.Kind] = report.Profile
		reviews[item.Kind] = attachmentReview{
			ReviewerIdentitySHA256:  item.ReviewerIdentitySHA256,
			ReviewedAt:              item.ReviewedAt.UTC(),
			ApprovalReferenceSHA256: item.ApprovalReferenceSHA256,
		}
	}
	for _, name := range requiredAttachments {
		if result[name] == "" {
			return nil, nil, nil, "", fmt.Errorf("attachment manifest is missing %s", name)
		}
	}
	return result, profiles, reviews, manifestDigest, nil
}

func verifyStoredBundle(path string, expected bundle) (verificationReceipt, error) {
	var stored bundle
	digest, err := readJSON(path, &stored)
	if err != nil {
		return verificationReceipt{}, fmt.Errorf("production evidence bundle: %w", err)
	}
	if stored.SchemaVersion != evidencecontract.BundleSchemaVersion || !stored.Passed || stored.GeneratedAt.IsZero() || stored.GeneratedAt.After(time.Now().UTC().Add(5*time.Minute)) {
		return verificationReceipt{}, errors.New("production evidence bundle identity, timestamp, or pass result is invalid")
	}
	stored.GeneratedAt = time.Time{}
	expected.GeneratedAt = time.Time{}
	storedCanonical, _ := json.Marshal(stored)
	expectedCanonical, _ := json.Marshal(expected)
	if string(storedCanonical) != string(expectedCanonical) {
		return verificationReceipt{}, errors.New("production evidence bundle does not match the current evidence set")
	}
	return verificationReceipt{
		SchemaVersion: evidencecontract.VerificationReceiptSchemaVersion, VerifiedAt: time.Now().UTC(), CandidateVersion: stored.CandidateVersion,
		CandidateCommit: stored.CandidateCommit, BundleSHA256: digest, Passed: true,
	}, nil
}

func metadataDigest(value any) string {
	payload, _ := json.Marshal(value)
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func readJSON(path string, destination any) (string, error) {
	payload, err := readRegularFile(path, maximumJSONBytes)
	if err != nil {
		return "", err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return "", err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return "", errors.New("contains trailing JSON data")
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func digestRegularFile(path string, limit int64) (string, error) {
	payload, err := readRegularFile(path, limit)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	payload, err := evidencefile.ReadRegular(path, "production-evidence input", false, limit)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("must be a non-empty bounded regular file, not a symlink")
	}
	return payload, nil
}

func emit(path string, value any) error {
	return evidencefile.WriteJSON(path, value)
}
