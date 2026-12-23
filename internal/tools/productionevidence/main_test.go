package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	evidencecontract "github.com/owndock/owndock/internal/shared/productionevidence"
)

func TestPreflightValidatesWithoutConsumingOutput(t *testing.T) {
	cfg := validFixture(t)
	cfg.Preflight = true
	var stdout bytes.Buffer
	if err := execute(cfg, &stdout); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "preflight passed\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if _, err := os.Lstat(cfg.Output); !os.IsNotExist(err) {
		t.Fatalf("preflight consumed output path: %v", err)
	}

	cfg.Preflight = false
	if err := execute(cfg, &stdout); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(cfg.Output); err != nil {
		t.Fatalf("normal execution did not write bundle: %v", err)
	}

	bundlePath := cfg.Output
	cfg.Output = filepath.Join(filepath.Dir(bundlePath), "verification-receipt.json")
	cfg.VerifyBundle = bundlePath
	cfg.Preflight = true
	stdout.Reset()
	if err := execute(cfg, &stdout); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "preflight passed\n" {
		t.Fatalf("verification stdout = %q", stdout.String())
	}
	if _, err := os.Lstat(cfg.Output); !os.IsNotExist(err) {
		t.Fatalf("verification preflight consumed receipt path: %v", err)
	}
}

func TestVerifyProductionEvidenceBundle(t *testing.T) {
	cfg := validFixture(t)
	result, err := verify(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != evidencecontract.BundleSchemaVersion || !result.Passed || result.CandidateVersion != "v1.2.3" || result.RegistryReplicas != 2 || len(result.Evidence) != 11 || len(result.PhaseEvidence) != 20 || len(result.Attachments) != len(requiredAttachments) || len(result.ReportProfiles) != len(requiredAttachments) || len(result.AttachmentReviews) != len(requiredAttachments) {
		t.Fatalf("unexpected bundle: %+v", result)
	}
	if result.ObservabilityTopologyID == result.RegistryTopologyID {
		t.Fatal("fixture must prove that subsystem topologies may differ")
	}
	review := result.AttachmentReviews[requiredAttachments[0]]
	if !digestPattern.MatchString(review.ReviewerIdentitySHA256) || review.ReviewedAt.IsZero() || !digestPattern.MatchString(review.ApprovalReferenceSHA256) {
		t.Fatalf("attachment review was not bound into the bundle: %+v", review)
	}
	if result.ReportProfiles["release_upgrade_rollback"] != "baseline" {
		t.Fatalf("release upgrade report profile = %q", result.ReportProfiles["release_upgrade_rollback"])
	}
}

func TestVerifyRejectsCandidateAndServerImageMismatch(t *testing.T) {
	t.Run("candidate", func(t *testing.T) {
		cfg := validFixture(t)
		var summary alertsSummary
		readFixture(t, cfg.AlertsSummary, &summary)
		summary.Commit = strings.Repeat("d", 40)
		writeFixture(t, cfg.AlertsSummary, summary)
		if _, err := verify(cfg); err == nil {
			t.Fatal("mismatched Alerts candidate was accepted")
		}
	})
	t.Run("server_image", func(t *testing.T) {
		cfg := validFixture(t)
		var metadata registryMetadata
		readFixture(t, cfg.RegistryMetadata, &metadata)
		metadata.ComponentImages["server"] = image("ghcr.io/owndock/owndock", "f")
		writeFixture(t, cfg.RegistryMetadata, metadata)
		if _, err := verify(cfg); err == nil {
			t.Fatal("mismatched Server image was accepted")
		}
	})
}

func TestVerifyRejectsMissingOrTamperedExternalEvidence(t *testing.T) {
	t.Run("missing_kind", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		manifest.Attachments = manifest.Attachments[:len(manifest.Attachments)-1]
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("incomplete attachment manifest was accepted")
		}
	})
	t.Run("tampered_file", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		path := filepath.Join(filepath.Dir(cfg.AttachmentManifest), manifest.Attachments[0].Path)
		if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verify(cfg); err == nil {
			t.Fatal("tampered external attachment was accepted")
		}
	})
	t.Run("missing_review", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		manifest.Attachments[0].ReviewerIdentitySHA256 = ""
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("attachment without reviewer identity was accepted")
		}
	})
	t.Run("future_review", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		manifest.Attachments[0].ReviewedAt = time.Now().UTC().Add(10 * time.Minute)
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("future attachment review was accepted")
		}
	})
	t.Run("non_utc_review", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		manifest.Attachments[0].ReviewedAt = time.Now().In(time.FixedZone("review-local", 8*60*60))
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("non-UTC attachment review was accepted")
		}
	})
	t.Run("reused_review_identity", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		manifest.Attachments[0].ApprovalReferenceSHA256 = manifest.Attachments[0].ReviewerIdentitySHA256
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("reused reviewer and approval identity was accepted")
		}
	})
	t.Run("missing_structured_check", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		item := &manifest.Attachments[0]
		path := filepath.Join(filepath.Dir(cfg.AttachmentManifest), item.Path)
		var report externalReport
		readFixture(t, path, &report)
		for check := range report.Checks {
			delete(report.Checks, check)
			break
		}
		writeFixture(t, path, report)
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		item.SHA256 = digestBytes(payload)
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("structured report with a missing required check was accepted")
		}
	})
	t.Run("wrong_structured_server_image", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		item := &manifest.Attachments[0]
		path := filepath.Join(filepath.Dir(cfg.AttachmentManifest), item.Path)
		var report externalReport
		readFixture(t, path, &report)
		report.ServerImage = image("ghcr.io/owndock/owndock", "f")
		writeFixture(t, path, report)
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		item.SHA256 = digestBytes(payload)
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("structured report for another Server image was accepted")
		}
	})
	t.Run("reused_structured_check_digest", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest attachmentManifest
		readFixture(t, cfg.AttachmentManifest, &manifest)
		item := &manifest.Attachments[0]
		path := filepath.Join(filepath.Dir(cfg.AttachmentManifest), item.Path)
		var report externalReport
		readFixture(t, path, &report)
		var reused string
		for check, value := range report.Checks {
			if reused == "" {
				reused = value
				continue
			}
			report.Checks[check] = reused
			break
		}
		writeFixture(t, path, report)
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		item.SHA256 = digestBytes(payload)
		writeFixture(t, cfg.AttachmentManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("structured report reusing one evidence digest was accepted")
		}
	})
}

func TestVerifyRejectsMissingOrTamperedPhaseEvidence(t *testing.T) {
	t.Run("missing_phase", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest phaseManifest
		readFixture(t, cfg.PhaseManifest, &manifest)
		manifest.Files = manifest.Files[:len(manifest.Files)-1]
		writeFixture(t, cfg.PhaseManifest, manifest)
		if _, err := verify(cfg); err == nil {
			t.Fatal("incomplete phase manifest was accepted")
		}
	})
	t.Run("tampered_phase_file", func(t *testing.T) {
		cfg := validFixture(t)
		var manifest phaseManifest
		readFixture(t, cfg.PhaseManifest, &manifest)
		path := filepath.Join(filepath.Dir(cfg.PhaseManifest), manifest.Files[0].Path)
		if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verify(cfg); err == nil {
			t.Fatal("tampered raw phase evidence was accepted")
		}
	})
}

func TestVerifyRejectsTamperedRestoreClaims(t *testing.T) {
	t.Run("object_restore", func(t *testing.T) {
		cfg := validFixture(t)
		var evidence objectRestoreEvidence
		readFixture(t, cfg.ObjectRestore, &evidence)
		evidence.Logs[0].Found = false
		writeFixture(t, cfg.ObjectRestore, evidence)
		if _, err := verify(cfg); err == nil {
			t.Fatal("failed object restore check was accepted")
		}
	})
	t.Run("registry_restore", func(t *testing.T) {
		cfg := validFixture(t)
		var evidence registryRestoreEvidence
		readFixture(t, cfg.RegistryRestore, &evidence)
		evidence.Endpoints["registry_manifest"] = registryEndpointEvidence{
			Requests: 2, Failures: 1, ErrorRate: .5, P95MS: 10, Statuses: map[string]int{"available": 1}, Passed: true,
		}
		writeFixture(t, cfg.RegistryRestore, evidence)
		if _, err := verify(cfg); err == nil {
			t.Fatal("inconsistent Registry restore evidence was accepted")
		}
	})
}

func TestEvidenceFilesFailClosed(t *testing.T) {
	t.Run("private_non_overwriting_output", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bundle.json")
		value := bundle{SchemaVersion: "1.0.0", Passed: true}
		if err := emit(path, value); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("output mode = %o", info.Mode().Perm())
		}
		if err := emit(path, value); err == nil {
			t.Fatal("existing evidence was overwritten")
		}
	})
	t.Run("unknown_field", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "metadata.json")
		if err := os.WriteFile(path, []byte(`{"schema_version":"1.0.0","unknown":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var value observabilityMetadata
		if _, err := readJSON(path, &value); err == nil {
			t.Fatal("unknown JSON field was accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		directory := t.TempDir()
		target := filepath.Join(directory, "target.json")
		link := filepath.Join(directory, "link.json")
		if err := os.WriteFile(target, []byte(`{"schema_version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		var value observabilityMetadata
		if _, err := readJSON(link, &value); err == nil {
			t.Fatal("symlink evidence input was accepted")
		}
	})
}

func TestVerifyStoredBundleProducesReceiptAndRejectsDrift(t *testing.T) {
	cfg := validFixture(t)
	result, err := verify(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := emit(cfg.Output, result); err != nil {
		t.Fatal(err)
	}
	recomputed, err := verify(cfg)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifyStoredBundle(cfg.Output, recomputed)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.Passed || receipt.CandidateVersion != result.CandidateVersion || receipt.CandidateCommit != result.CandidateCommit || !digestPattern.MatchString(receipt.BundleSHA256) {
		t.Fatalf("unexpected verification receipt: %+v", receipt)
	}

	result.Evidence["logs"] = digest("different-summary")
	writeFixture(t, cfg.Output, result)
	if _, err := verifyStoredBundle(cfg.Output, recomputed); err == nil {
		t.Fatal("drifted production evidence bundle was accepted")
	}
}

func validFixture(t *testing.T) config {
	t.Helper()
	directory := t.TempDir()
	commit := strings.Repeat("a", 40)
	obsMetadata := observabilityMetadata{
		SchemaVersion: "1.0.0", RunID: "run-observability", CandidateVersion: "v1.2.3", CandidateCommit: commit,
		TopologyID: "topology-observability", TopologySHA256: digest("topology-observability"),
		ComponentImages: map[string]string{
			"server": image("ghcr.io/owndock/owndock", "1"), "agent": image("ghcr.io/owndock/owndock-agent", "2"),
			"collector": image("otel/opentelemetry-collector-contrib", "3"), "prometheus": image("prom/prometheus", "4"),
			"loki": image("grafana/loki", "5"), "tempo": image("grafana/tempo", "6"),
		},
	}
	registryMetadata := registryMetadata{
		SchemaVersion: "1.0.0", RunID: "run-registry", CandidateVersion: obsMetadata.CandidateVersion, CandidateCommit: commit,
		TopologyID: "topology-registry", TopologySHA256: digest("topology-registry"), StorageProvider: "customer-s3", RegistryReplicas: 2,
		ComponentImages: map[string]string{
			"server": image("ghcr.io/owndock/owndock", "1"), "distribution": image("docker.io/library/registry", "7"),
			"edge": image("docker.io/library/caddy", "8"),
		},
	}
	obsMetadataSHA, registryMetadataSHA := metadataDigest(obsMetadata), metadataDigest(registryMetadata)
	paths := config{
		ObservabilityMetadata: filepath.Join(directory, "observability-metadata.json"), RegistryMetadata: filepath.Join(directory, "registry-metadata.json"),
		ObservabilitySummary: filepath.Join(directory, "observability-summary.json"), LogsSummary: filepath.Join(directory, "logs-summary.json"),
		WebhookSummary: filepath.Join(directory, "webhook-summary.json"), AlertsSummary: filepath.Join(directory, "alerts-summary.json"),
		ObjectRestore: filepath.Join(directory, "object-restore.json"), RegistrySummary: filepath.Join(directory, "registry-summary.json"),
		RegistryRestore: filepath.Join(directory, "registry-restore.json"), PhaseManifest: filepath.Join(directory, "phases.json"),
		AttachmentManifest: filepath.Join(directory, "attachments.json"),
		Output:             filepath.Join(directory, "production-bundle.json"),
	}
	writeFixture(t, paths.ObservabilityMetadata, obsMetadata)
	writeFixture(t, paths.RegistryMetadata, registryMetadata)
	phaseFiles := phaseManifest{SchemaVersion: "1.0.0", CandidateVersion: obsMetadata.CandidateVersion, CandidateCommit: commit}
	observabilityPhases := writePhaseSet(t, directory, &phaseFiles, "observability", "healthy", "outage", "recovery")
	logsPhases := writePhaseSet(t, directory, &phaseFiles, "logs", "steady", "overflow", "revocation", "export_limit")
	webhookPhases := writePhaseSet(t, directory, &phaseFiles, "webhook", "success", "retry", "dead", "quiet")
	alertPhases := writePhaseSet(t, directory, &phaseFiles, "alerts", "opened", "provider_outage", "recovered", "retry", "dead", "binding_change")
	registryPhases := writePhaseSet(t, directory, &phaseFiles, "registry", "healthy", "outage", "recovery")
	writeFixture(t, paths.PhaseManifest, phaseFiles)
	writeFixture(t, paths.ObservabilitySummary, evidenceSummary{SchemaVersion: "1.0.0", MetadataSHA256: obsMetadataSHA, RunID: obsMetadata.RunID,
		Candidate: obsMetadata.CandidateVersion, Commit: commit, Phases: observabilityPhases, Passed: true})
	writeFixture(t, paths.LogsSummary, logsSummary{SchemaVersion: "1.0.0", MetadataSHA256: obsMetadataSHA, RunID: obsMetadata.RunID,
		Candidate: obsMetadata.CandidateVersion, Commit: commit, BaseOrigin: "https://owndock.example", ProjectID: "project-one",
		Phases: logsPhases, Passed: true})
	certificate := digest("certificate")
	writeFixture(t, paths.WebhookSummary, webhookSummary{SchemaVersion: "1.1.0", MetadataSHA256: obsMetadataSHA, RunID: obsMetadata.RunID,
		CandidateVersion: obsMetadata.CandidateVersion, CandidateCommit: commit, TLSCertificateSHA256: certificate,
		Modes: webhookPhases, Passed: true})
	writeFixture(t, paths.AlertsSummary, alertsSummary{SchemaVersion: "1.0.0", MetadataSHA256: obsMetadataSHA, RunID: obsMetadata.RunID,
		Candidate: obsMetadata.CandidateVersion, Commit: commit, BaseOrigin: "https://owndock.example", ProjectID: "project-one",
		RuleIdentity: digest("rule"), ChannelIdentity: digest("channel"), WebhookTLSCertificateSHA256: certificate,
		Phases: alertPhases, Passed: true})
	now := time.Now().UTC()
	writeFixture(t, paths.ObjectRestore, objectRestoreEvidence{SchemaVersion: "1.0.0", GeneratedAt: now, RestoreRunID: "restore-one",
		BaseOrigin: "https://restore.example", ProjectID: "project-one", MetadataSHA256: obsMetadataSHA, Metadata: obsMetadata,
		ManifestSHA256: digest("restore-manifest"), Logs: []restoreCheck{{IdentitySHA256: digest("log"), Found: true}},
		Traces: []restoreCheck{{IdentitySHA256: digest("trace"), Found: true}}, Passed: true})
	writeFixture(t, paths.RegistrySummary, evidenceSummary{SchemaVersion: "1.0.0", MetadataSHA256: registryMetadataSHA,
		RunID: registryMetadata.RunID, Phases: registryPhases, Passed: true})
	endpoints := map[string]registryEndpointEvidence{}
	for _, name := range []string{"control_plane_images", "registry_auth", "registry_manifest"} {
		endpoints[name] = registryEndpointEvidence{Requests: 2, ErrorRate: 0, P95MS: 10, Statuses: map[string]int{"available": 2}, Passed: true}
	}
	writeFixture(t, paths.RegistryRestore, registryRestoreEvidence{SchemaVersion: "1.0.0", GeneratedAt: now,
		BaseOrigin: "https://owndock.example", RegistryOrigin: "https://registry.example", ProjectID: "project-one",
		ImageIdentity: digest("image"), Phase: "restore", DurationMS: 1000, Concurrency: 2, MaximumP95MS: 2000,
		MaximumError: .01, MinimumSamples: 1, MetadataSHA256: registryMetadataSHA, Metadata: registryMetadata,
		Endpoints: endpoints, Passed: true})
	manifest := attachmentManifest{SchemaVersion: evidencecontract.AttachmentManifestSchemaVersion, CandidateVersion: obsMetadata.CandidateVersion, CandidateCommit: commit}
	for _, kind := range requiredAttachments {
		name := kind + ".json"
		profile := "default"
		if kind == "release_upgrade_rollback" {
			profile = "baseline"
		}
		checkNames, known := evidencecontract.RequiredReportChecks(kind, profile)
		if !known {
			t.Fatalf("missing report contract for %s/%s", kind, profile)
		}
		checks := make(map[string]string, len(checkNames))
		for _, check := range checkNames {
			checks[check] = digest("external-check:" + kind + ":" + check)
		}
		report := externalReport{
			SchemaVersion: evidencecontract.ExternalReportSchemaVersion, Kind: kind, Profile: profile,
			CandidateVersion: obsMetadata.CandidateVersion, CandidateCommit: commit,
			ServerImage: obsMetadata.ComponentImages["server"], EnvironmentSHA256: digest("environment:" + kind),
			StartedAt: now.Add(-time.Hour), CompletedAt: now.Add(-time.Minute), Checks: checks, Passed: true,
		}
		path := filepath.Join(directory, name)
		writeFixture(t, path, report)
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Attachments = append(manifest.Attachments, attachment{
			Kind: kind, Path: name, SHA256: digestBytes(payload),
			ReviewerIdentitySHA256: digest("reviewer:" + kind), ReviewedAt: now,
			ApprovalReferenceSHA256: digest("approval:" + kind),
		})
	}
	writeFixture(t, paths.AttachmentManifest, manifest)
	return paths
}

func writeFixture(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	payload = append(payload, '\n')
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFixture(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, value); err != nil {
		t.Fatal(err)
	}
}

func writePhaseSet(t *testing.T, directory string, manifest *phaseManifest, system string, phases ...string) map[string]string {
	t.Helper()
	result := make(map[string]string, len(phases))
	for _, phase := range phases {
		name := system + "-" + phase + ".json"
		payload := []byte(`{"system":"` + system + `","phase":"` + phase + `"}`)
		if err := os.WriteFile(filepath.Join(directory, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
		digest := digestBytes(payload)
		result[phase] = digest
		manifest.Files = append(manifest.Files, phaseEvidenceFile{System: system, Phase: phase, Path: name, SHA256: digest})
	}
	return result
}

func image(repository, fill string) string { return repository + "@sha256:" + strings.Repeat(fill, 64) }

func digest(value string) string { return digestBytes([]byte(value)) }

func digestBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}
