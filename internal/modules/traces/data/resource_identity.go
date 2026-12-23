package data

import (
	"context"
	"errors"

	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	tracesservice "github.com/owndock/owndock/internal/modules/traces/service"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

type DeploymentGetter interface {
	Get(context.Context, string, string) (deploymentbiz.Deployment, error)
}

type RuntimeTargetGetter interface {
	GetRuntimeTarget(context.Context, string, string) (controlplanebiz.RuntimeTarget, error)
}

type TraceResourceResolver struct {
	deployments          DeploymentGetter
	targets              RuntimeTargetGetter
	telemetryIdentityKey []byte
}

func NewTraceResourceResolver(deployments DeploymentGetter, targets RuntimeTargetGetter, telemetryIdentityKey []byte) *TraceResourceResolver {
	return &TraceResourceResolver{deployments: deployments, targets: targets, telemetryIdentityKey: append([]byte(nil), telemetryIdentityKey...)}
}

func (r *TraceResourceResolver) ValidateTraceResource(ctx context.Context, identity tracesservice.TraceResourceIdentity) error {
	if r == nil || r.deployments == nil || r.targets == nil || len(r.telemetryIdentityKey) < 32 {
		return errors.New("trace resource resolver is unavailable")
	}
	deployment, err := r.deployments.Get(ctx, identity.ProjectID, identity.DeploymentID)
	if errors.Is(err, deploymentbiz.ErrNotFound) {
		return tracesservice.ErrTraceIdentityMismatch
	}
	if err != nil {
		return err
	}
	if deployment.OrganizationID != identity.OrganizationID || deployment.ApplicationID != identity.ApplicationID || deployment.EnvironmentID != identity.EnvironmentID ||
		deployment.ReleaseID != identity.ReleaseID || deployment.RuntimeTargetID != identity.RuntimeTargetID ||
		deployment.Status != deploymentbiz.StatusSucceeded {
		return tracesservice.ErrTraceIdentityMismatch
	}
	target, err := r.targets.GetRuntimeTarget(ctx, identity.ProjectID, identity.RuntimeTargetID)
	if errors.Is(err, controlplanebiz.ErrNotFound) {
		return tracesservice.ErrTraceIdentityMismatch
	}
	if err != nil {
		return err
	}
	if target.ManagedHostID != identity.ManagedHostID || target.ConnectionMode != runtimeaccess.ModeAgent {
		return tracesservice.ErrTraceIdentityMismatch
	}
	if !telemetryidentity.Verify(r.telemetryIdentityKey, telemetryidentity.Identity{
		OrganizationID: identity.OrganizationID, ProjectID: identity.ProjectID,
		ApplicationID: identity.ApplicationID, EnvironmentID: identity.EnvironmentID,
		ReleaseID: identity.ReleaseID, DeploymentID: identity.DeploymentID,
		RuntimeTargetID: identity.RuntimeTargetID, ManagedHostID: identity.ManagedHostID,
	}, identity.TelemetryProof) {
		return tracesservice.ErrTraceIdentityMismatch
	}
	return nil
}
