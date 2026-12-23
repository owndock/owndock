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
	now := time.Date(2026, time.October, 3, 12, 0, 0, 0, time.UTC)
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

func TestBuildManifestAndEmit(t *testing.T) {
	now := time.Date(2026, time.October, 3, 12, 0, 0, 0, time.UTC)
	cfg := validConfig(t, now)
	manifest, err := buildManifest(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != evidencecontract.AttachmentManifestSchemaVersion ||
		len(manifest.Attachments) != len(evidencecontract.RequiredAttachments()) {
		t.Fatalf("unexpected attachment manifest: %+v", manifest)
	}
	for index, kind := range evidencecontract.RequiredAttachments() {
		item := manifest.Attachments[index]
		if item.Kind != kind || !strings.HasPrefix(item.SHA256, "sha256:") ||
			!strings.HasPrefix(item.ReviewerIdentitySHA256, "sha256:") ||
			!strings.HasPrefix(item.ApprovalReferenceSHA256, "sha256:") ||
			item.ReviewerIdentitySHA256 == item.ApprovalReferenceSHA256 {
			t.Fatalf("invalid ordered attachment: %+v", item)
		}
	}
	if err := emit(cfg.Output, manifest); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.Output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("output mode = %o", info.Mode().Perm())
	}
	if err := emit(cfg.Output, manifest); err == nil {
		t.Fatal("existing attachment manifest was overwritten")
	}
}

func TestBuildManifestRejectsUnsafeReviewInputs(t *testing.T) {
	now := time.Date(2026, time.October, 3, 12, 0, 0, 0, time.UTC)
	t.Run("missing_report", func(t *testing.T) {
		cfg := validConfig(t, now)
		var plan reviewPlan
		readTestJSON(t, cfg.ReviewPlan, &plan)
		plan.Reports = plan.Reports[:len(plan.Reports)-1]
		writeTestJSON(t, cfg.ReviewPlan, plan)
		if _, err := buildManifest(cfg, now); err == nil {
			t.Fatal("incomplete report plan was accepted")
		}
	})
	t.Run("group_readable_reviewer", func(t *testing.T) {
		cfg := validConfig(t, now)
		var plan reviewPlan
		readTestJSON(t, cfg.ReviewPlan, &plan)
		path := filepath.Join(filepath.Dir(cfg.ReviewPlan), plan.Reports[0].ReviewerIdentityFile)
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := buildManifest(cfg, now); err == nil {
			t.Fatal("group-readable reviewer identity was accepted")
		}
	})
	t.Run("review_before_completion", func(t *testing.T) {
		cfg := validConfig(t, now)
		var plan reviewPlan
		readTestJSON(t, cfg.ReviewPlan, &plan)
		plan.Reports[0].ReviewedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
		writeTestJSON(t, cfg.ReviewPlan, plan)
		if _, err := buildManifest(cfg, now); err == nil {
			t.Fatal("review preceding report completion was accepted")
		}
	})
	t.Run("wrong_candidate_report", func(t *testing.T) {
		cfg := validConfig(t, now)
		var plan reviewPlan
		readTestJSON(t, cfg.ReviewPlan, &plan)
		path := filepath.Join(filepath.Dir(cfg.ReviewPlan), plan.Reports[0].ReportPath)
		var report evidencecontract.ExternalReport
		readTestJSON(t, path, &report)
		report.CandidateCommit = strings.Repeat("f", 40)
		writeTestJSON(t, path, report)
		if _, err := buildManifest(cfg, now); err == nil {
			t.Fatal("report for another candidate was accepted")
		}
	})
}

func validConfig(t *testing.T, now time.Time) config {
	t.Helper()
	directory := t.TempDir()
	candidate, commit := "v1.2.3", strings.Repeat("a", 40)
	server := "ghcr.io/owndock/owndock@sha256:" + strings.Repeat("b", 64)
	reviewerPath := filepath.Join(directory, "reviewer.txt")
	if err := os.WriteFile(reviewerPath, []byte("reviewer-stable-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := reviewPlan{SchemaVersion: "1.0.0"}
	for _, kind := range evidencecontract.RequiredAttachments() {
		profile := "default"
		if kind == "release_upgrade_rollback" {
			profile = "baseline"
		}
		checkNames, _ := evidencecontract.RequiredReportChecks(kind, profile)
		checks := make(map[string]string, len(checkNames))
		for checkIndex, check := range checkNames {
			checks[check] = testDigest(kind + ":" + check + ":" + strings.Repeat("x", checkIndex+1))
		}
		report := evidencecontract.ExternalReport{
			SchemaVersion: evidencecontract.ExternalReportSchemaVersion, Kind: kind, Profile: profile,
			CandidateVersion: candidate, CandidateCommit: commit, ServerImage: server,
			EnvironmentSHA256: testDigest("environment:" + kind), StartedAt: now.Add(-2 * time.Hour),
			CompletedAt: now.Add(-time.Hour), Checks: checks, Passed: true,
		}
		reportName := kind + ".json"
		writeTestJSON(t, filepath.Join(directory, reportName), report)
		approvalName := kind + "-approval.txt"
		if err := os.WriteFile(filepath.Join(directory, approvalName), []byte("approval-"+kind+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		plan.Reports = append(plan.Reports, reportPlan{
			Kind: kind, ReportPath: reportName, ReviewerIdentityFile: filepath.Base(reviewerPath),
			ApprovalReferenceFile: approvalName, ReviewedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
		})
	}
	planPath := filepath.Join(directory, "reviews.json")
	writeTestJSON(t, planPath, plan)
	return config{
		CandidateVersion: candidate, CandidateCommit: commit, ServerImage: server,
		ReviewPlan: planPath, Output: filepath.Join(directory, "attachments.json"),
	}
}

func testDigest(value string) string { return domainDigest("test", value) }

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.MarshalIndent(value, "", "  ")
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
