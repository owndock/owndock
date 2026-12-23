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
	"regexp"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const maximumEvidenceBytes = 4 << 20

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
)

var (
	requiredEvidence    = evidencecontract.RequiredEvidence()
	requiredPhases      = evidencecontract.RequiredPhases()
	requiredAttachments = evidencecontract.RequiredAttachments()
)

type config struct {
	Bundle                string
	Receipt               string
	Version               string
	Commit                string
	ServerImage           string
	ReleaseUpgradeProfile string
}

type productionBundle struct {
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

type attachmentReview struct {
	ReviewerIdentitySHA256  string    `json:"reviewer_identity_sha256"`
	ReviewedAt              time.Time `json:"reviewed_at"`
	ApprovalReferenceSHA256 string    `json:"approval_reference_sha256"`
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
	if err := verifyPromotion(cfg, time.Now().UTC()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.Bundle, "bundle", "", "signed production evidence bundle")
	flag.StringVar(&cfg.Receipt, "receipt", "", "signed production evidence verification receipt")
	flag.StringVar(&cfg.Version, "candidate-version", "", "expected release version")
	flag.StringVar(&cfg.Commit, "candidate-commit", "", "expected release commit")
	flag.StringVar(&cfg.ServerImage, "server-image", "", "expected immutable Server image")
	flag.StringVar(&cfg.ReleaseUpgradeProfile, "release-upgrade-profile", "auto", "expected release upgrade report profile: baseline, adjacent, or auto")
	flag.Parse()
	return cfg
}

func verifyPromotion(cfg config, now time.Time) error {
	if cfg.Bundle == "" || cfg.Receipt == "" || !evidencecontract.ValidCandidateVersion(cfg.Version) ||
		!commitPattern.MatchString(cfg.Commit) || !imagePattern.MatchString(cfg.ServerImage) ||
		(cfg.ReleaseUpgradeProfile != "auto" && cfg.ReleaseUpgradeProfile != "baseline" && cfg.ReleaseUpgradeProfile != "adjacent") {
		return errors.New("bundle, receipt, valid candidate identity, and immutable Server image are required")
	}

	var bundle productionBundle
	bundlePayload, err := readJSON(cfg.Bundle, &bundle)
	if err != nil {
		return fmt.Errorf("production evidence bundle: %w", err)
	}
	if err := validateBundle(bundle, cfg, now); err != nil {
		return err
	}

	var receipt verificationReceipt
	if _, err := readJSON(cfg.Receipt, &receipt); err != nil {
		return fmt.Errorf("production evidence receipt: %w", err)
	}
	bundleDigest := sha256.Sum256(bundlePayload)
	wantBundleDigest := "sha256:" + hex.EncodeToString(bundleDigest[:])
	if receipt.SchemaVersion != evidencecontract.VerificationReceiptSchemaVersion || !receipt.Passed || receipt.VerifiedAt.IsZero() ||
		receipt.VerifiedAt.Before(bundle.GeneratedAt) || receipt.VerifiedAt.After(now.Add(5*time.Minute)) ||
		receipt.CandidateVersion != bundle.CandidateVersion || receipt.CandidateCommit != cfg.Commit ||
		receipt.BundleSHA256 != wantBundleDigest {
		return errors.New("production evidence receipt is invalid or does not bind the signed bundle")
	}
	return nil
}

func validateBundle(value productionBundle, cfg config, now time.Time) error {
	if value.SchemaVersion != evidencecontract.BundleSchemaVersion || !value.Passed || value.GeneratedAt.IsZero() ||
		value.GeneratedAt.After(now.Add(5*time.Minute)) || !evidencecontract.ValidCandidateVersion(value.CandidateVersion) ||
		canonicalVersion(value.CandidateVersion) != canonicalVersion(cfg.Version) ||
		value.CandidateCommit != cfg.Commit || value.ServerImage != cfg.ServerImage ||
		value.ObservabilityRunID == "" || value.ObservabilityTopologyID == "" ||
		!digestPattern.MatchString(value.ObservabilityTopologySHA256) || value.RegistryRunID == "" ||
		value.RegistryTopologyID == "" || !digestPattern.MatchString(value.RegistryTopologySHA256) ||
		value.StorageProviderID == "" || value.RegistryReplicas < 2 {
		return errors.New("production evidence bundle is invalid or belongs to another release candidate")
	}
	if !exactDigestMap(value.Evidence, requiredEvidence) || !exactDigestMap(value.PhaseEvidence, requiredPhases) ||
		!exactDigestMap(value.Attachments, requiredAttachments) || len(value.AttachmentReviews) != len(requiredAttachments) {
		return errors.New("production evidence bundle is incomplete")
	}
	if !exactReportProfiles(value.ReportProfiles) ||
		(cfg.ReleaseUpgradeProfile != "auto" && value.ReportProfiles["release_upgrade_rollback"] != cfg.ReleaseUpgradeProfile) {
		return errors.New("production evidence report profiles are incomplete or do not match the release history")
	}
	for kind, review := range value.AttachmentReviews {
		if value.Attachments[kind] == "" || !digestPattern.MatchString(review.ReviewerIdentitySHA256) ||
			!digestPattern.MatchString(review.ApprovalReferenceSHA256) ||
			review.ReviewerIdentitySHA256 == review.ApprovalReferenceSHA256 || review.ReviewedAt.IsZero() ||
			review.ReviewedAt.After(now.Add(5*time.Minute)) {
			return errors.New("production evidence attachment review is invalid")
		}
		_, offset := review.ReviewedAt.Zone()
		if offset != 0 {
			return errors.New("production evidence attachment review must use UTC")
		}
	}
	return nil
}

func exactReportProfiles(values map[string]string) bool {
	if len(values) != len(requiredAttachments) {
		return false
	}
	for _, kind := range requiredAttachments {
		if _, ok := evidencecontract.RequiredReportChecks(kind, values[kind]); !ok {
			return false
		}
	}
	return true
}

func canonicalVersion(value string) string {
	return strings.TrimPrefix(value, "v")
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

func readJSON(path string, destination any) ([]byte, error) {
	payload, err := readRegularFile(path, maximumEvidenceBytes)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("contains trailing JSON data")
	}
	return payload, nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	payload, err := evidencefile.ReadRegular(path, "production-promotion input", false, limit)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("must be a non-empty bounded regular file, not a symlink")
	}
	return payload, nil
}
