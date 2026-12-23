package data

import (
	"context"
	"errors"
	"strings"
	"testing"

	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	tracesservice "github.com/owndock/owndock/internal/modules/traces/service"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/telemetryidentity"
)

type deploymentGetterStub struct{ item deploymentbiz.Deployment }

func (s deploymentGetterStub) Get(context.Context, string, string) (deploymentbiz.Deployment, error) {
	return s.item, nil
}

type targetGetterStub struct{ item controlplanebiz.RuntimeTarget }

func (s targetGetterStub) GetRuntimeTarget(context.Context, string, string) (controlplanebiz.RuntimeTarget, error) {
	return s.item, nil
}

func TestTraceResourceResolverRequiresCurrentAgentDeploymentIdentity(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	identity := tracesservice.TraceResourceIdentity{OrganizationID: "org", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env", ReleaseID: "release", DeploymentID: "deployment", RuntimeTargetID: "target", ManagedHostID: "host"}
	identity.TelemetryProof, _ = telemetryidentity.Sign(key, telemetryidentity.Identity{
		OrganizationID: "org", ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID,
		EnvironmentID: identity.EnvironmentID, ReleaseID: identity.ReleaseID, DeploymentID: identity.DeploymentID,
		RuntimeTargetID: identity.RuntimeTargetID, ManagedHostID: identity.ManagedHostID,
	})
	resolver := NewTraceResourceResolver(
		deploymentGetterStub{item: deploymentbiz.Deployment{ID: "deployment", OrganizationID: "org", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env", ReleaseID: "release", RuntimeTargetID: "target", Status: deploymentbiz.StatusSucceeded}},
		targetGetterStub{item: controlplanebiz.RuntimeTarget{ID: "target", ProjectID: "project", ManagedHostID: "host", ConnectionMode: runtimeaccess.ModeAgent}},
		key,
	)
	if err := resolver.ValidateTraceResource(t.Context(), identity); err != nil {
		t.Fatal(err)
	}
	identity.ManagedHostID = "other-host"
	if err := resolver.ValidateTraceResource(t.Context(), identity); !errors.Is(err, tracesservice.ErrTraceIdentityMismatch) {
		t.Fatalf("error = %v, want identity mismatch", err)
	}
	identity.ManagedHostID = "host"
	identity.DeploymentID = "another-deployment"
	if err := resolver.ValidateTraceResource(t.Context(), identity); !errors.Is(err, tracesservice.ErrTraceIdentityMismatch) {
		t.Fatalf("spoofed proof error = %v, want identity mismatch", err)
	}
}
