package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyPromotion(t *testing.T) {
	now := time.Date(2026, time.October, 3, 2, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	cfg := config{
		Bundle: filepath.Join(directory, "bundle.json"), Receipt: filepath.Join(directory, "receipt.json"),
		Version: "1.2.3", Commit: "0123456789abcdef0123456789abcdef01234567",
		ServerImage: "ghcr.io/owndock/owndock@sha256:" + repeat("a", 64), ReleaseUpgradeProfile: "baseline",
	}
	bundle := validBundle(cfg, now)
	writeJSON(t, cfg.Bundle, bundle)
	bundlePayload, err := os.ReadFile(cfg.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(bundlePayload)
	receipt := verificationReceipt{
		SchemaVersion: "1.0.0", VerifiedAt: now.Add(time.Minute), CandidateVersion: cfg.Version,
		CandidateCommit: cfg.Commit, BundleSHA256: "sha256:" + hex.EncodeToString(digest[:]), Passed: true,
	}
	writeJSON(t, cfg.Receipt, receipt)

	if err := verifyPromotion(cfg, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("valid promotion evidence was rejected: %v", err)
	}
	t.Run("accepts tag-prefixed evidence version", func(t *testing.T) {
		prefixed := validBundle(cfg, now)
		prefixed.CandidateVersion = "v" + cfg.Version
		writeJSON(t, cfg.Bundle, prefixed)
		bundlePayload, err := os.ReadFile(cfg.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(bundlePayload)
		prefixedReceipt := receipt
		prefixedReceipt.CandidateVersion = prefixed.CandidateVersion
		prefixedReceipt.BundleSHA256 = "sha256:" + hex.EncodeToString(digest[:])
		writeJSON(t, cfg.Receipt, prefixedReceipt)
		if err := verifyPromotion(cfg, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("tag-prefixed evidence version was rejected: %v", err)
		}
		writeJSON(t, cfg.Bundle, bundle)
		writeJSON(t, cfg.Receipt, receipt)
	})

	t.Run("wrong server image", func(t *testing.T) {
		changed := cfg
		changed.ServerImage = "ghcr.io/owndock/owndock@sha256:" + repeat("b", 64)
		if err := verifyPromotion(changed, now.Add(2*time.Minute)); err == nil {
			t.Fatal("bundle for another Server image was accepted")
		}
	})

	t.Run("tampered bundle", func(t *testing.T) {
		value := validBundle(cfg, now)
		value.StorageProviderID = "another-provider"
		writeJSON(t, cfg.Bundle, value)
		if err := verifyPromotion(cfg, now.Add(2*time.Minute)); err == nil {
			t.Fatal("bundle not bound by the receipt was accepted")
		}
	})

	t.Run("missing phase evidence", func(t *testing.T) {
		value := validBundle(cfg, now)
		delete(value.PhaseEvidence, requiredPhases[0])
		writeJSON(t, cfg.Bundle, value)
		if err := verifyPromotion(cfg, now.Add(2*time.Minute)); err == nil {
			t.Fatal("incomplete phase evidence was accepted")
		}
	})

	t.Run("wrong release upgrade profile", func(t *testing.T) {
		changed := cfg
		changed.ReleaseUpgradeProfile = "adjacent"
		if err := verifyPromotion(changed, now.Add(2*time.Minute)); err == nil {
			t.Fatal("baseline evidence was accepted for an adjacent release")
		}
	})
}

func validBundle(cfg config, now time.Time) productionBundle {
	attachments := digestMap(requiredAttachments)
	profiles := make(map[string]string, len(requiredAttachments))
	reviews := make(map[string]attachmentReview, len(requiredAttachments))
	for kind := range attachments {
		profiles[kind] = "default"
		reviews[kind] = attachmentReview{
			ReviewerIdentitySHA256: "sha256:" + repeat("b", 64), ReviewedAt: now,
			ApprovalReferenceSHA256: "sha256:" + repeat("c", 64),
		}
	}
	profiles["release_upgrade_rollback"] = "baseline"
	return productionBundle{
		SchemaVersion: "1.3.0", GeneratedAt: now, CandidateVersion: cfg.Version, CandidateCommit: cfg.Commit,
		ServerImage: cfg.ServerImage, ObservabilityRunID: "observability-run", ObservabilityTopologyID: "observability-topology",
		ObservabilityTopologySHA256: "sha256:" + repeat("d", 64), RegistryRunID: "registry-run",
		RegistryTopologyID: "registry-topology", RegistryTopologySHA256: "sha256:" + repeat("e", 64),
		StorageProviderID: "provider", RegistryReplicas: 2, Evidence: digestMap(requiredEvidence),
		PhaseEvidence: digestMap(requiredPhases), Attachments: attachments, ReportProfiles: profiles, AttachmentReviews: reviews, Passed: true,
	}
}

func digestMap(names []string) map[string]string {
	values := make(map[string]string, len(names))
	for _, name := range names {
		values[name] = "sha256:" + repeat("a", 64)
	}
	return values
}

func repeat(value string, count int) string {
	result := ""
	for index := 0; index < count; index++ {
		result += value
	}
	return result
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(payload, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
