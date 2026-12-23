package security

import (
	"context"
	"errors"
)

var (
	ErrUnauthenticated = errors.New("authentication is required")
	ErrForbidden       = errors.New("permission is denied")
)

type Role string

const (
	RoleOwner      Role = "owner"
	RoleMaintainer Role = "maintainer"
	RoleDeveloper  Role = "developer"
	RoleViewer     Role = "viewer"
)

func (r Role) Valid() bool {
	switch r {
	case RoleOwner, RoleMaintainer, RoleDeveloper, RoleViewer:
		return true
	default:
		return false
	}
}

type Permission string

const (
	PermissionProjectRead                Permission = "project.read"
	PermissionProjectCreate              Permission = "project.create"
	PermissionProjectMemberRead          Permission = "project_member.read"
	PermissionProjectMemberManage        Permission = "project_member.manage"
	PermissionApplicationRead            Permission = "application.read"
	PermissionApplicationWrite           Permission = "application.write"
	PermissionApplicationRouteRead       Permission = "application_route.read"
	PermissionApplicationRouteWrite      Permission = "application_route.write"
	PermissionReleaseRead                Permission = "release.read"
	PermissionReleaseCreate              Permission = "release.create"
	PermissionManagedHostRead            Permission = "managed_host.read"
	PermissionManagedHostWrite           Permission = "managed_host.write"
	PermissionRuntimeTargetRead          Permission = "runtime_target.read"
	PermissionRuntimeTargetWrite         Permission = "runtime_target.write"
	PermissionRegistryRead               Permission = "registry.read"
	PermissionRegistryWrite              Permission = "registry.write"
	PermissionInternalRegistryPush       Permission = "internal_registry.push"
	PermissionEnvironmentRead            Permission = "environment.read"
	PermissionEnvironmentWrite           Permission = "environment.write"
	PermissionDeploymentRead             Permission = "deployment.read"
	PermissionDeploymentCreate           Permission = "deployment.create"
	PermissionDeploymentCancel           Permission = "deployment.cancel"
	PermissionDeploymentRollback         Permission = "deployment.rollback"
	PermissionAuditRead                  Permission = "audit.read"
	PermissionRuntimeInventoryRead       Permission = "runtime_inventory.read"
	PermissionHostInventoryRead          Permission = "host_inventory.read"
	PermissionSourceRepositoryRead       Permission = "source_repository.read"
	PermissionSourceRepositoryWrite      Permission = "source_repository.write"
	PermissionBuildConfigurationRead     Permission = "build_configuration.read"
	PermissionBuildConfigurationWrite    Permission = "build_configuration.write"
	PermissionBuildRead                  Permission = "build.read"
	PermissionArtifactCreate             Permission = "artifact.create"
	PermissionArtifactEvidenceRead       Permission = "artifact_evidence.read"
	PermissionSignatureTrustPolicyRead   Permission = "signature_trust_policy.read"
	PermissionSignatureTrustPolicyWrite  Permission = "signature_trust_policy.write"
	PermissionSignatureVerificationWrite Permission = "signature_verification.write"
	PermissionVulnerabilityScanWrite     Permission = "vulnerability_scan.write"
	PermissionVulnerabilityWaiverRead    Permission = "vulnerability_waiver.read"
	PermissionVulnerabilityWaiverWrite   Permission = "vulnerability_waiver.write"
	PermissionDeploymentPolicyRead       Permission = "deployment_policy.read"
	PermissionDeploymentPolicyWrite      Permission = "deployment_policy.write"
	PermissionMonitoringRead             Permission = "monitoring.read"
	PermissionSLORead                    Permission = "slo.read"
	PermissionSLOManage                  Permission = "slo.manage"
	PermissionTraceRead                  Permission = "trace.read"
	PermissionLogRead                    Permission = "log.read"
	PermissionLogExport                  Permission = "log.export"
	PermissionAlertRead                  Permission = "alert.read"
	PermissionAlertRuleManage            Permission = "alert_rule.manage"
	PermissionAlertIncidentManage        Permission = "alert_incident.manage"
	PermissionAlertNotificationManage    Permission = "alert_notification.manage"
	PermissionDiagnosticRead             Permission = "diagnostic.read"
	PermissionDiagnosticRun              Permission = "diagnostic.run"
	PermissionBuildTrigger               Permission = "build.trigger"
	PermissionBuildTriggerManage         Permission = "build_trigger.manage"
	PermissionAutomaticDeploymentManage  Permission = "automatic_deployment.manage"
	PermissionTerminalContainerOpen      Permission = "terminal.container.open"
	PermissionTerminalHostOpen           Permission = "terminal.host.open"
	PermissionTerminalSessionRead        Permission = "terminal.session.read"
	PermissionTerminalSessionTerminate   Permission = "terminal.session.terminate"
	PermissionTerminalPolicyManage       Permission = "terminal.policy.manage"
	PermissionOrganizationManage         Permission = "organization.manage"
)

type Principal struct {
	UserID         string
	OrganizationID string
	Email          string
	DisplayName    string
	Locale         string
	Role           Role
	SessionID      string
}

func (p Principal) Valid() bool {
	return p.UserID != "" && p.OrganizationID != "" && p.SessionID != "" && p.Role.Valid()
}

func (p Principal) Require(permission Permission) error {
	if !p.Valid() {
		return ErrUnauthenticated
	}
	if allowed(p.Role, permission) {
		return nil
	}
	return ErrForbidden
}

func allowed(role Role, permission Permission) bool {
	if role == RoleOwner {
		return true
	}
	switch permission {
	case PermissionProjectRead, PermissionProjectMemberRead, PermissionApplicationRead,
		PermissionApplicationRouteRead, PermissionReleaseRead,
		PermissionRuntimeTargetRead, PermissionRegistryRead,
		PermissionEnvironmentRead, PermissionDeploymentRead,
		PermissionRuntimeInventoryRead, PermissionSourceRepositoryRead,
		PermissionBuildConfigurationRead, PermissionBuildRead, PermissionArtifactEvidenceRead,
		PermissionSignatureTrustPolicyRead, PermissionVulnerabilityWaiverRead,
		PermissionDeploymentPolicyRead, PermissionMonitoringRead, PermissionSLORead, PermissionTraceRead, PermissionLogRead,
		PermissionAlertRead:
		return role == RoleMaintainer || role == RoleDeveloper || role == RoleViewer
	case PermissionDiagnosticRead:
		return role == RoleMaintainer || role == RoleDeveloper || role == RoleViewer
	case PermissionLogExport:
		return role == RoleMaintainer
	case PermissionManagedHostRead, PermissionHostInventoryRead:
		return role == RoleMaintainer
	case PermissionApplicationWrite, PermissionReleaseCreate, PermissionArtifactCreate,
		PermissionDeploymentCreate, PermissionDeploymentCancel, PermissionInternalRegistryPush:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionRuntimeTargetWrite, PermissionRegistryWrite, PermissionEnvironmentWrite, PermissionDeploymentRollback, PermissionAuditRead:
		return role == RoleMaintainer
	case PermissionApplicationRouteWrite:
		return role == RoleMaintainer
	case PermissionProjectMemberManage:
		return role == RoleMaintainer
	case PermissionSourceRepositoryWrite:
		return role == RoleMaintainer
	case PermissionBuildTriggerManage:
		return role == RoleMaintainer
	case PermissionAutomaticDeploymentManage:
		return role == RoleMaintainer
	case PermissionAlertRuleManage:
		return role == RoleMaintainer
	case PermissionSLOManage:
		return role == RoleMaintainer
	case PermissionAlertNotificationManage:
		return role == RoleMaintainer
	case PermissionAlertIncidentManage:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionDiagnosticRun:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionSignatureTrustPolicyWrite:
		return role == RoleMaintainer
	case PermissionVulnerabilityWaiverWrite:
		return role == RoleMaintainer
	case PermissionDeploymentPolicyWrite:
		return role == RoleMaintainer
	case PermissionBuildConfigurationWrite:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionBuildTrigger, PermissionSignatureVerificationWrite, PermissionVulnerabilityScanWrite:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionTerminalContainerOpen, PermissionTerminalSessionRead,
		PermissionTerminalSessionTerminate:
		return role == RoleMaintainer || role == RoleDeveloper
	case PermissionTerminalHostOpen, PermissionTerminalPolicyManage:
		return role == RoleMaintainer
	case PermissionProjectCreate, PermissionOrganizationManage:
		return false
	default:
		return false
	}
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalKey{}).(Principal)
	return principal, ok && principal.Valid()
}
