package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

func TestPreflightValidatesWithoutConsumingOutput(t *testing.T) {
	now := time.Date(2026, time.October, 3, 8, 0, 0, 0, time.UTC)
	cfg := validConfig(t, now)
	cfg.Preflight = true
	var stdout bytes.Buffer
	if err := execute(cfg, now, &stdout); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "preflight passed\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if _, err := os.Stat(cfg.Output); !os.IsNotExist(err) {
		t.Fatalf("preflight consumed output path: %v", err)
	}
}

func TestBuildReportAndEmit(t *testing.T) {
	now := time.Date(2026, time.October, 3, 8, 0, 0, 0, time.UTC)
	cfg := validConfig(t, now)
	report, err := buildReport(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := evidencecontract.RequiredReportChecks(cfg.Kind, cfg.Profile)
	if !report.Passed || report.Kind != cfg.Kind || len(report.Checks) != len(checks) {
		t.Fatalf("unexpected report: %+v", report)
	}
	if err := emit(cfg.Output, report); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.Output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("output mode = %o", info.Mode().Perm())
	}
	if err := emit(cfg.Output, report); err == nil {
		t.Fatal("existing report was overwritten")
	}
}

func TestBuildReportRejectsInvalidEvidence(t *testing.T) {
	now := time.Date(2026, time.October, 3, 8, 0, 0, 0, time.UTC)
	t.Run("missing_check", func(t *testing.T) {
		cfg := validConfig(t, now)
		var manifest checksManifest
		readTestJSON(t, cfg.ChecksManifest, &manifest)
		manifest.Checks = manifest.Checks[:len(manifest.Checks)-1]
		writeTestJSON(t, cfg.ChecksManifest, manifest)
		if _, err := buildReport(cfg, now); err == nil {
			t.Fatal("missing check was accepted")
		}
	})
	t.Run("duplicate_content", func(t *testing.T) {
		cfg := validConfig(t, now)
		var manifest checksManifest
		readTestJSON(t, cfg.ChecksManifest, &manifest)
		first := filepath.Join(filepath.Dir(cfg.ChecksManifest), manifest.Checks[0].Path)
		second := filepath.Join(filepath.Dir(cfg.ChecksManifest), manifest.Checks[1].Path)
		payload, err := os.ReadFile(first)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(second, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := buildReport(cfg, now); err == nil {
			t.Fatal("one evidence payload reused for multiple checks was accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		cfg := validConfig(t, now)
		var manifest checksManifest
		readTestJSON(t, cfg.ChecksManifest, &manifest)
		path := filepath.Join(filepath.Dir(cfg.ChecksManifest), manifest.Checks[0].Path)
		target := path + ".target"
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := buildReport(cfg, now); err == nil {
			t.Fatal("symlink evidence was accepted")
		}
	})
	t.Run("future_completion", func(t *testing.T) {
		cfg := validConfig(t, now)
		cfg.CompletedAt = now.Add(10 * time.Minute).Format(time.RFC3339)
		if _, err := buildReport(cfg, now); err == nil {
			t.Fatal("future completion was accepted")
		}
	})
}

func validConfig(t *testing.T, now time.Time) config {
	t.Helper()
	directory := t.TempDir()
	kind, profile := "release_architecture_acceptance", "default"
	checks, _ := evidencecontract.RequiredReportChecks(kind, profile)
	manifest := checksManifest{SchemaVersion: "1.0.0"}
	for index, check := range checks {
		name := check + ".txt"
		if err := os.WriteFile(filepath.Join(directory, name), []byte(strings.Repeat(check, index+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		manifest.Checks = append(manifest.Checks, checkFile{Name: check, Path: name})
	}
	environment := filepath.Join(directory, "environment.json")
	if err := os.WriteFile(environment, []byte(`{"topology":"customer-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(directory, "checks.json")
	writeTestJSON(t, manifestPath, manifest)
	return config{
		Kind: kind, Profile: profile, CandidateVersion: "v1.2.3",
		CandidateCommit: strings.Repeat("a", 40), ServerImage: "ghcr.io/owndock/owndock@sha256:" + strings.Repeat("b", 64),
		EnvironmentManifest: environment, ChecksManifest: manifestPath,
		StartedAt: now.Add(-time.Hour).Format(time.RFC3339), CompletedAt: now.Add(-time.Minute).Format(time.RFC3339),
		Output: filepath.Join(directory, "report.json"),
	}
}

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(payload, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, value); err != nil {
		t.Fatal(err)
	}
}
