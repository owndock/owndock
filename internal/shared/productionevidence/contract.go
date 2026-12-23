package productionevidence

import (
	"errors"
	"regexp"
	"time"

	"github.com/owndock/owndock/internal/shared/releaseidentity"
)

const (
	BundleSchemaVersion              = "1.3.0"
	AttachmentManifestSchemaVersion  = "1.3.0"
	ExternalReportSchemaVersion      = "1.0.0"
	VerificationReceiptSchemaVersion = "1.0.0"
	MaximumReportDuration            = 31 * 24 * time.Hour
)

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
)

type ExternalReport struct {
	SchemaVersion     string            `json:"schema_version"`
	Kind              string            `json:"kind"`
	Profile           string            `json:"profile"`
	CandidateVersion  string            `json:"candidate_version"`
	CandidateCommit   string            `json:"candidate_commit"`
	ServerImage       string            `json:"server_image"`
	EnvironmentSHA256 string            `json:"environment_sha256"`
	StartedAt         time.Time         `json:"started_at"`
	CompletedAt       time.Time         `json:"completed_at"`
	Checks            map[string]string `json:"checks"`
	Passed            bool              `json:"passed"`
}

type AttachmentManifest struct {
	SchemaVersion    string       `json:"schema_version"`
	CandidateVersion string       `json:"candidate_version"`
	CandidateCommit  string       `json:"candidate_commit"`
	Attachments      []Attachment `json:"attachments"`
}

type Attachment struct {
	Kind                    string    `json:"kind"`
	Path                    string    `json:"path"`
	SHA256                  string    `json:"sha256"`
	ReviewerIdentitySHA256  string    `json:"reviewer_identity_sha256"`
	ReviewedAt              time.Time `json:"reviewed_at"`
	ApprovalReferenceSHA256 string    `json:"approval_reference_sha256"`
}

var requiredEvidence = []string{
	"observability_metadata", "registry_metadata", "observability", "logs", "webhook", "alerts",
	"object_restore", "registry", "registry_restore", "phase_manifest", "attachment_manifest",
}

var requiredPhases = []string{
	"observability.healthy", "observability.outage", "observability.recovery",
	"logs.steady", "logs.overflow", "logs.revocation", "logs.export_limit",
	"webhook.success", "webhook.retry", "webhook.dead", "webhook.quiet",
	"alerts.opened", "alerts.provider_outage", "alerts.recovered", "alerts.retry", "alerts.dead", "alerts.binding_change",
	"registry.healthy", "registry.outage", "registry.recovery",
}

var requiredAttachments = []string{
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

var requiredReportChecks = map[string]map[string][]string{
	"release_architecture_acceptance": {"default": {
		"ubuntu_24_04_amd64", "ubuntu_24_04_arm64", "public_download", "online_signature_verification",
		"offline_signature_verification", "community_install", "agent_install", "host_baseline_recorded",
	}},
	"managed_host_end_to_end_fault_injection": {"default": {
		"two_independent_hosts", "agent_mtls", "deployment_isolation", "inventory_convergence", "terminal_revocation",
		"ingress_cutover", "network_partition_recovery", "process_restart_recovery", "backpressure_bounds", "browser_tls_lb_path",
	}},
	"control_plane_backup_failover": {"default": {
		"encrypted_backup", "offsite_retrieval", "empty_restore", "primary_failover", "tls_rotation",
		"rolling_maintenance", "secret_canary_scan",
	}},
	"release_upgrade_rollback": {
		"baseline": {"baseline_install", "baseline_backup_restore", "baseline_reproducibility"},
		"adjacent": {"previous_release_verified", "upgrade", "data_preserved", "failed_upgrade_recovery", "rollback", "forward_reapply"},
	},
	"build_environment_compatibility": {"default": {
		"supported_kernel", "ext4_quota", "xfs_quota", "lvm_or_cloud_volume", "firewall_dns", "private_registry",
		"dependency_sources", "artifact_retention_destruction", "secret_canary_scan",
	}},
	"agent_log_fault_injection": {"default": {
		"engine_disconnect", "export_backpressure", "cursor_disk_failure", "certificate_rotation", "resource_limits", "recovery",
	}},
	"observability_provider_operations": {"default": {
		"prometheus_capacity", "loki_retention_compaction", "tempo_capacity", "object_storage_versioning_audit",
		"isolated_restore", "rpo_rto", "production_bucket_unchanged",
	}},
	"alert_replica_fault_injection": {"default": {
		"evaluator_takeover", "notifier_takeover", "unique_delivery", "mongodb_failover",
	}},
	"registry_multi_host_fault_injection": {"default": {
		"two_hosts", "concurrent_uploads", "cross_replica_reads", "rolling_replica", "notification_retry",
		"storage_network_fault", "recovery",
	}},
	"registry_provider_restore": {"default": {
		"consistent_restore_point", "isolated_restore", "object_versioning", "rpo_rto", "production_bucket_unchanged",
	}},
}

func RequiredEvidence() []string { return append([]string(nil), requiredEvidence...) }

func RequiredPhases() []string { return append([]string(nil), requiredPhases...) }

func RequiredAttachments() []string { return append([]string(nil), requiredAttachments...) }

func RequiredReportChecks(kind, profile string) ([]string, bool) {
	profiles, ok := requiredReportChecks[kind]
	if !ok {
		return nil, false
	}
	checks, ok := profiles[profile]
	return append([]string(nil), checks...), ok
}

func RequiredReportProfiles(kind string) []string {
	profiles := requiredReportChecks[kind]
	result := make([]string, 0, len(profiles))
	for profile := range profiles {
		result = append(result, profile)
	}
	return result
}

// ValidCandidateVersion accepts SemVer 2.0.0 with an optional release-tag v
// prefix. It intentionally validates identifiers rather than relying on a
// permissive character-class regexp: empty identifiers and leading zeroes in
// numeric pre-release identifiers are not valid SemVer.
func ValidCandidateVersion(value string) bool {
	return releaseidentity.ValidCandidateVersion(value)
}

func ValidateExternalReport(value ExternalReport, kind, candidate, commit, serverImage string, now time.Time) error {
	checks, known := RequiredReportChecks(kind, value.Profile)
	_, startedOffset := value.StartedAt.Zone()
	_, completedOffset := value.CompletedAt.Zone()
	if !known || value.SchemaVersion != ExternalReportSchemaVersion || value.Kind != kind ||
		value.CandidateVersion != candidate || !ValidCandidateVersion(value.CandidateVersion) ||
		value.CandidateCommit != commit || !commitPattern.MatchString(value.CandidateCommit) ||
		value.ServerImage != serverImage || !imagePattern.MatchString(value.ServerImage) ||
		!digestPattern.MatchString(value.EnvironmentSHA256) || value.StartedAt.IsZero() || value.CompletedAt.IsZero() ||
		startedOffset != 0 || completedOffset != 0 || value.CompletedAt.Before(value.StartedAt) ||
		value.CompletedAt.Sub(value.StartedAt) > MaximumReportDuration || value.CompletedAt.After(now.Add(5*time.Minute)) ||
		!value.Passed || !exactUniqueReportChecks(value.Checks, checks, value.EnvironmentSHA256) {
		return errors.New("structured report identity, time window, check set, or pass result is invalid")
	}
	return nil
}

func exactUniqueReportChecks(values map[string]string, names []string, environmentDigest string) bool {
	if len(values) != len(names) {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, name := range names {
		digest := values[name]
		if !digestPattern.MatchString(digest) || digest == environmentDigest {
			return false
		}
		if _, exists := seen[digest]; exists {
			return false
		}
		seen[digest] = struct{}{}
	}
	return true
}
