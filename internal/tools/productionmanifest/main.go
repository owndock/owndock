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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const (
	maximumJSONBytes     = 4 << 20
	maximumIdentityBytes = 4 << 10
)

type config struct {
	CandidateVersion string
	CandidateCommit  string
	ServerImage      string
	ReviewPlan       string
	Output           string
	Preflight        bool
}

type reviewPlan struct {
	SchemaVersion string       `json:"schema_version"`
	Reports       []reportPlan `json:"reports"`
}

type reportPlan struct {
	Kind                  string `json:"kind"`
	ReportPath            string `json:"report_path"`
	ReviewerIdentityFile  string `json:"reviewer_identity_file"`
	ApprovalReferenceFile string `json:"approval_reference_file"`
	ReviewedAt            string `json:"reviewed_at"`
}

func main() {
	cfg := parseFlags()
	if err := execute(cfg, time.Now().UTC(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func execute(cfg config, now time.Time, stdout io.Writer) error {
	if err := evidencefile.ValidateNewOutput(cfg.Output); err != nil {
		return err
	}
	manifest, err := buildManifest(cfg, now)
	if err != nil {
		return err
	}
	if cfg.Preflight {
		_, err = fmt.Fprintln(stdout, "preflight passed")
		return err
	}
	return emit(cfg.Output, manifest)
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.CandidateVersion, "candidate-version", "", "candidate SemVer")
	flag.StringVar(&cfg.CandidateCommit, "candidate-commit", "", "candidate Git commit")
	flag.StringVar(&cfg.ServerImage, "server-image", "", "immutable Server image")
	flag.StringVar(&cfg.ReviewPlan, "review-plan", "", "JSON report review plan")
	flag.StringVar(&cfg.Output, "output", "", "required new attachment manifest path; refuses to overwrite")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate all inputs without writing or consuming the selected output path")
	flag.Parse()
	return cfg
}

func buildManifest(cfg config, now time.Time) (evidencecontract.AttachmentManifest, error) {
	if !evidencecontract.ValidCandidateVersion(cfg.CandidateVersion) || cfg.CandidateCommit == "" || cfg.ServerImage == "" || cfg.ReviewPlan == "" || cfg.Output == "" {
		return evidencecontract.AttachmentManifest{}, errors.New("valid candidate SemVer, candidate identity, Server image, review plan, and output are required")
	}
	var plan reviewPlan
	if err := readJSONFile(cfg.ReviewPlan, &plan); err != nil {
		return evidencecontract.AttachmentManifest{}, fmt.Errorf("review plan: %w", err)
	}
	required := evidencecontract.RequiredAttachments()
	if plan.SchemaVersion != "1.0.0" || len(plan.Reports) != len(required) {
		return evidencecontract.AttachmentManifest{}, errors.New("review plan has an invalid schema or report count")
	}
	allowed := make(map[string]struct{}, len(required))
	for _, kind := range required {
		allowed[kind] = struct{}{}
	}
	base := filepath.Dir(cfg.ReviewPlan)
	attachments := make(map[string]evidencecontract.Attachment, len(required))
	seenReports := make(map[string]struct{}, len(required))
	for _, item := range plan.Reports {
		if _, known := allowed[item.Kind]; !known || item.ReportPath == "" || item.ReviewerIdentityFile == "" ||
			item.ApprovalReferenceFile == "" || item.ReviewedAt == "" || attachments[item.Kind].Kind != "" {
			return evidencecontract.AttachmentManifest{}, errors.New("review plan contains an unknown, incomplete, or duplicate report")
		}
		reportPath := resolve(base, item.ReportPath)
		if _, exists := seenReports[reportPath]; exists {
			return evidencecontract.AttachmentManifest{}, errors.New("review plan reuses one report file")
		}
		seenReports[reportPath] = struct{}{}
		reportPayload, err := readRegularFile(reportPath, maximumJSONBytes)
		if err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s: %w", item.Kind, err)
		}
		var report evidencecontract.ExternalReport
		if err := decodeJSON(reportPayload, &report); err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s: %w", item.Kind, err)
		}
		if err := evidencecontract.ValidateExternalReport(
			report, item.Kind, cfg.CandidateVersion, cfg.CandidateCommit, cfg.ServerImage, now,
		); err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s: %w", item.Kind, err)
		}
		reviewedAt, err := time.Parse(time.RFC3339Nano, item.ReviewedAt)
		if err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s review time: %w", item.Kind, err)
		}
		_, offset := reviewedAt.Zone()
		if offset != 0 || reviewedAt.Before(report.CompletedAt) || reviewedAt.After(now.Add(5*time.Minute)) {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s review time is not UTC, precedes completion, or is in the future", item.Kind)
		}
		reviewer, err := readPrivateIdentity(resolve(base, item.ReviewerIdentityFile))
		if err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s reviewer identity: %w", item.Kind, err)
		}
		approval, err := readPrivateIdentity(resolve(base, item.ApprovalReferenceFile))
		if err != nil {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s approval reference: %w", item.Kind, err)
		}
		if reviewer == approval {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("report %s reuses reviewer identity as approval reference", item.Kind)
		}
		attachments[item.Kind] = evidencecontract.Attachment{
			Kind: item.Kind, Path: reportPath, SHA256: digestBytes(reportPayload),
			ReviewerIdentitySHA256:  domainDigest("owndock-production-reviewer-v1", reviewer),
			ReviewedAt:              reviewedAt,
			ApprovalReferenceSHA256: domainDigest("owndock-production-approval-v1", approval),
		}
	}

	manifest := evidencecontract.AttachmentManifest{
		SchemaVersion:    evidencecontract.AttachmentManifestSchemaVersion,
		CandidateVersion: cfg.CandidateVersion, CandidateCommit: cfg.CandidateCommit,
		Attachments: make([]evidencecontract.Attachment, 0, len(required)),
	}
	for _, kind := range required {
		item, exists := attachments[kind]
		if !exists {
			return evidencecontract.AttachmentManifest{}, fmt.Errorf("review plan is missing %s", kind)
		}
		manifest.Attachments = append(manifest.Attachments, item)
	}
	return manifest, nil
}

func resolve(base, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return filepath.Clean(path)
	}
	return absolute
}

func readPrivateIdentity(path string) (string, error) {
	payload, err := evidencefile.ReadRegular(path, "private review identity", true, maximumIdentityBytes)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(payload))
	if value == "" || len(value) > 1024 || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("must contain one bounded UTF-8 identity without control lines")
	}
	return value, nil
}

func readJSONFile(path string, destination any) error {
	payload, err := readRegularFile(path, maximumJSONBytes)
	if err != nil {
		return err
	}
	return decodeJSON(payload, destination)
}

func decodeJSON(payload []byte, destination any) error {
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("contains trailing JSON data")
	}
	return nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	payload, err := evidencefile.ReadRegular(path, "production-manifest input", false, limit)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("must be a non-empty bounded regular file, not a symlink")
	}
	return payload, nil
}

func digestBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func domainDigest(domain, value string) string {
	return digestBytes([]byte(domain + "\x00" + value))
}

func emit(path string, value evidencecontract.AttachmentManifest) error {
	return evidencefile.WriteJSON(path, value)
}
