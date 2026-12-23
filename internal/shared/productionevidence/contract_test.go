package productionevidence

import (
	"reflect"
	"strings"
	"testing"
)

func TestProductionEvidenceContract(t *testing.T) {
	expectedAttachments := []string{
		"release_architecture_acceptance",
		"managed_host_end_to_end_fault_injection",
		"control_plane_backup_failover",
		"release_upgrade_rollback",
		"build_environment_compatibility",
		"agent_log_fault_injection",
		"observability_provider_operations",
		"alert_replica_fault_injection",
		"registry_multi_host_fault_injection",
		"registry_provider_restore",
	}
	if BundleSchemaVersion != "1.3.0" || AttachmentManifestSchemaVersion != "1.3.0" ||
		ExternalReportSchemaVersion != "1.0.0" || VerificationReceiptSchemaVersion != "1.0.0" {
		t.Fatal("unexpected production evidence schema versions")
	}
	if !reflect.DeepEqual(RequiredAttachments(), expectedAttachments) {
		t.Fatalf("required production reports = %#v", RequiredAttachments())
	}
	for name, values := range map[string][]string{
		"evidence": RequiredEvidence(), "phases": RequiredPhases(), "attachments": RequiredAttachments(),
	} {
		seen := make(map[string]struct{}, len(values))
		for _, value := range values {
			if value == "" {
				t.Fatalf("%s contains an empty value", name)
			}
			if _, exists := seen[value]; exists {
				t.Fatalf("%s contains duplicate %q", name, value)
			}
			seen[value] = struct{}{}
		}
	}
	if len(RequiredEvidence()) != 11 || len(RequiredPhases()) != 20 || len(RequiredAttachments()) != 10 {
		t.Fatal("production evidence contract has an unexpected cardinality")
	}
	for _, kind := range RequiredAttachments() {
		profiles := RequiredReportProfiles(kind)
		if len(profiles) == 0 {
			t.Fatalf("%s has no report profile", kind)
		}
		for _, profile := range profiles {
			checks, ok := RequiredReportChecks(kind, profile)
			if !ok || len(checks) == 0 {
				t.Fatalf("%s/%s has no checks", kind, profile)
			}
			seen := map[string]struct{}{}
			for _, check := range checks {
				if check == "" {
					t.Fatalf("%s/%s has an empty check", kind, profile)
				}
				if _, exists := seen[check]; exists {
					t.Fatalf("%s/%s repeats check %s", kind, profile, check)
				}
				seen[check] = struct{}{}
			}
		}
	}
}

func TestProductionEvidenceSlicesAreDefensiveCopies(t *testing.T) {
	attachments := RequiredAttachments()
	attachments[0] = "mutated"
	if RequiredAttachments()[0] == "mutated" {
		t.Fatal("callers can mutate the production evidence contract")
	}
	checks, _ := RequiredReportChecks("release_architecture_acceptance", "default")
	checks[0] = "mutated"
	checksAgain, _ := RequiredReportChecks("release_architecture_acceptance", "default")
	if checksAgain[0] == "mutated" {
		t.Fatal("callers can mutate the report check contract")
	}
}

func TestValidCandidateVersionUsesStrictSemVer(t *testing.T) {
	t.Parallel()
	valid := []string{
		"0.0.0", "v1.2.3", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7",
		"1.0.0-x.7.z.92", "1.0.0-x-y-z.--", "1.0.0+20130313144700", "v1.0.0-beta+exp.sha.5114f85",
	}
	invalid := []string{
		"", "v", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x",
		"1.2.3-", "1.2.3+", "1.2.3-01", "1.2.3-alpha..1", "1.2.3+build..1",
		"1.2.3-alpha_beta", "1.2.3++build", "vv1.2.3", " 1.2.3", "1.2.3 ",
	}
	for _, value := range valid {
		if !ValidCandidateVersion(value) {
			t.Errorf("valid SemVer %q rejected", value)
		}
	}
	for _, value := range invalid {
		if ValidCandidateVersion(value) {
			t.Errorf("invalid SemVer %q accepted", value)
		}
	}
	if ValidCandidateVersion("1.2.3+" + strings.Repeat("a", 200)) {
		t.Error("overlong candidate version accepted")
	}
}
