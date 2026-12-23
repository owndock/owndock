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

	"github.com/owndock/owndock/internal/shared/evidencefile"
	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

const (
	maximumManifestBytes = 4 << 20
	maximumEvidenceBytes = 64 << 20
)

type config struct {
	Kind                string
	Profile             string
	CandidateVersion    string
	CandidateCommit     string
	ServerImage         string
	EnvironmentManifest string
	ChecksManifest      string
	StartedAt           string
	CompletedAt         string
	Output              string
	Preflight           bool
}

type checksManifest struct {
	SchemaVersion string      `json:"schema_version"`
	Checks        []checkFile `json:"checks"`
}

type checkFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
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
	report, err := buildReport(cfg, now)
	if err != nil {
		return err
	}
	if cfg.Preflight {
		_, err = fmt.Fprintln(stdout, "preflight passed")
		return err
	}
	return emit(cfg.Output, report)
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.Kind, "kind", "", "production report kind")
	flag.StringVar(&cfg.Profile, "profile", "default", "production report profile")
	flag.StringVar(&cfg.CandidateVersion, "candidate-version", "", "candidate SemVer")
	flag.StringVar(&cfg.CandidateCommit, "candidate-commit", "", "candidate Git commit")
	flag.StringVar(&cfg.ServerImage, "server-image", "", "immutable Server image")
	flag.StringVar(&cfg.EnvironmentManifest, "environment-manifest", "", "reviewed environment manifest to hash")
	flag.StringVar(&cfg.ChecksManifest, "checks-manifest", "", "JSON mapping required checks to source evidence files")
	flag.StringVar(&cfg.StartedAt, "started-at", "", "acceptance start time in RFC 3339 UTC")
	flag.StringVar(&cfg.CompletedAt, "completed-at", "", "acceptance completion time in RFC 3339 UTC")
	flag.StringVar(&cfg.Output, "output", "", "required new structured report path; refuses to overwrite")
	flag.BoolVar(&cfg.Preflight, "preflight", false, "validate all inputs without writing or consuming the selected output path")
	flag.Parse()
	return cfg
}

func buildReport(cfg config, now time.Time) (evidencecontract.ExternalReport, error) {
	if cfg.Kind == "" || cfg.Profile == "" || !evidencecontract.ValidCandidateVersion(cfg.CandidateVersion) || cfg.CandidateCommit == "" ||
		cfg.ServerImage == "" || cfg.EnvironmentManifest == "" || cfg.ChecksManifest == "" ||
		cfg.StartedAt == "" || cfg.CompletedAt == "" || cfg.Output == "" {
		return evidencecontract.ExternalReport{}, errors.New("all production report identity, valid candidate SemVer, input, time, and output flags are required")
	}
	started, err := time.Parse(time.RFC3339Nano, cfg.StartedAt)
	if err != nil {
		return evidencecontract.ExternalReport{}, fmt.Errorf("started-at: %w", err)
	}
	completed, err := time.Parse(time.RFC3339Nano, cfg.CompletedAt)
	if err != nil {
		return evidencecontract.ExternalReport{}, fmt.Errorf("completed-at: %w", err)
	}
	required, known := evidencecontract.RequiredReportChecks(cfg.Kind, cfg.Profile)
	if !known {
		return evidencecontract.ExternalReport{}, errors.New("unknown production report kind or profile")
	}

	environmentDigest, err := digestRegularFile(cfg.EnvironmentManifest, maximumManifestBytes)
	if err != nil {
		return evidencecontract.ExternalReport{}, fmt.Errorf("environment manifest: %w", err)
	}
	var manifest checksManifest
	if err := readJSON(cfg.ChecksManifest, &manifest); err != nil {
		return evidencecontract.ExternalReport{}, fmt.Errorf("checks manifest: %w", err)
	}
	if manifest.SchemaVersion != "1.0.0" || len(manifest.Checks) != len(required) {
		return evidencecontract.ExternalReport{}, errors.New("checks manifest has an invalid schema or check count")
	}

	base := filepath.Dir(cfg.ChecksManifest)
	allowed := make(map[string]struct{}, len(required))
	for _, name := range required {
		allowed[name] = struct{}{}
	}
	checks := make(map[string]string, len(required))
	seenPaths := make(map[string]struct{}, len(required))
	for _, item := range manifest.Checks {
		if _, ok := allowed[item.Name]; !ok || item.Path == "" || checks[item.Name] != "" {
			return evidencecontract.ExternalReport{}, errors.New("checks manifest contains an unknown, missing, or duplicate check")
		}
		path := item.Path
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		path = filepath.Clean(path)
		if _, exists := seenPaths[path]; exists {
			return evidencecontract.ExternalReport{}, errors.New("checks manifest reuses one file for multiple checks")
		}
		seenPaths[path] = struct{}{}
		digest, err := digestRegularFile(path, maximumEvidenceBytes)
		if err != nil {
			return evidencecontract.ExternalReport{}, fmt.Errorf("check %s: %w", item.Name, err)
		}
		checks[item.Name] = digest
	}

	report := evidencecontract.ExternalReport{
		SchemaVersion: evidencecontract.ExternalReportSchemaVersion,
		Kind:          cfg.Kind, Profile: cfg.Profile, CandidateVersion: cfg.CandidateVersion,
		CandidateCommit: cfg.CandidateCommit, ServerImage: cfg.ServerImage,
		EnvironmentSHA256: environmentDigest, StartedAt: started, CompletedAt: completed,
		Checks: checks, Passed: true,
	}
	if err := evidencecontract.ValidateExternalReport(
		report, cfg.Kind, cfg.CandidateVersion, cfg.CandidateCommit, cfg.ServerImage, now,
	); err != nil {
		return evidencecontract.ExternalReport{}, err
	}
	return report, nil
}

func readJSON(path string, destination any) error {
	payload, err := readRegularFile(path, maximumManifestBytes)
	if err != nil {
		return err
	}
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

func digestRegularFile(path string, limit int64) (string, error) {
	payload, err := readRegularFile(path, limit)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	payload, err := evidencefile.ReadRegular(path, "production-report input", false, limit)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("must be a non-empty bounded regular file, not a symlink")
	}
	return payload, nil
}

func emit(path string, value evidencecontract.ExternalReport) error {
	return evidencefile.WriteJSON(path, value)
}
