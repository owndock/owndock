package biz

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"github.com/owndock/owndock/internal/shared/security"
	"testing"
)

func TestComposePlanValidation(t *testing.T) {
	step := ComposeStep{Application: "app", Release: "version", Bindings: runtimeidentity.Bindings{Networks: []string{"private"}}}
	plan := ComposePlan{Environment: "dev", Target: "docker", Steps: []ComposeStep{step}, Networks: []string{"private"}}
	if !plan.valid() {
		t.Fatal("valid project network rejected")
	}
	plan.Networks = []string{"private", "private"}
	if plan.valid() {
		t.Fatal("duplicate provisioning")
	}
	plan.Networks = []string{"unused"}
	if plan.valid() {
		t.Fatal("unused network")
	}
	plan.Networks = nil
	plan.Steps = append(plan.Steps, step)
	if plan.valid() {
		t.Fatal("duplicate app")
	}
}
func TestComposeRevokedMembershipStopsBeforeDispatch(t *testing.T) {
	c := Composer{Role: func(context.Context, string, string, string) (security.Role, error) { return security.RoleViewer, nil }}
	j := ComposeJob{ID: "id", Actor: "user", Org: "organization", Project: "project"}
	if !errors.Is(c.advance(t.Context(), &j), security.ErrForbidden) {
		t.Fatal("expected forbidden")
	}
}

func TestComposeStepUsesApplicationEnvironmentAndLegacyFallback(t *testing.T) {
	p := ComposePlan{Environment: "legacy", Steps: []ComposeStep{{Application: "api", Environment: "api-dev"}, {Application: "web", Environment: "web-dev"}, {Application: "worker"}}}
	if p.environment("api") != "api-dev" || p.environment("web") != "web-dev" || p.environment("worker") != "legacy" {
		t.Fatal("incorrect environment selection")
	}
}
