package data

import (
	"strings"
	"testing"

	"github.com/owndock/owndock/internal/modules/alerting/biz"
)

func TestApplyScopePresentationsUsesOnlyMatchingProjectResources(t *testing.T) {
	presentation := biz.ScopePresentation{}
	subjects := []scopePresentationSubject{{
		ProjectID:    "project-1",
		Scope:        biz.Scope{ApplicationID: "app-1", EnvironmentID: "env-1", ReleaseID: "release-1", RuntimeTargetID: "target-1"},
		Presentation: &presentation,
	}}
	digest := "registry.example.test/payments/api@sha256:" + strings.Repeat("a", 64)
	applyScopePresentations(subjects,
		map[string]namedScopeResourceDocument{"app-1": {ID: "app-1", ProjectID: "project-1", Name: " Payments API "}},
		map[string]namedScopeResourceDocument{"env-1": {ID: "env-1", ProjectID: "project-1", Name: "Production"}},
		map[string]releaseScopeResourceDocument{"release-1": {ID: "release-1", ProjectID: "project-1", ApplicationID: "app-1", ImageDigest: digest}},
		map[string]namedScopeResourceDocument{"target-1": {ID: "target-1", ProjectID: "project-1", Name: "Primary target"}},
	)

	if presentation.ApplicationName != "Payments API" || presentation.EnvironmentName != "Production" ||
		presentation.ReleaseImageDigest != digest || presentation.RuntimeTargetName != "Primary target" {
		t.Fatalf("presentation = %+v", presentation)
	}
}

func TestApplyScopePresentationsRejectsCrossProjectAndInvalidValues(t *testing.T) {
	presentation := biz.ScopePresentation{}
	subjects := []scopePresentationSubject{{
		ProjectID:    "project-1",
		Scope:        biz.Scope{ApplicationID: "app-1", EnvironmentID: "env-1", ReleaseID: "release-1", RuntimeTargetID: "target-1"},
		Presentation: &presentation,
	}}
	applyScopePresentations(subjects,
		map[string]namedScopeResourceDocument{"app-1": {ID: "app-1", ProjectID: "project-2", Name: "Foreign app"}},
		map[string]namedScopeResourceDocument{"env-1": {ID: "env-1", ProjectID: "project-1", Name: strings.Repeat("e", 201)}},
		map[string]releaseScopeResourceDocument{"release-1": {ID: "release-1", ProjectID: "project-1", ApplicationID: "app-2", ImageDigest: "registry.example.test/api@sha256:" + strings.Repeat("a", 64)}},
		map[string]namedScopeResourceDocument{"target-1": {ID: "target-1", ProjectID: "project-1", Name: "   "}},
	)

	if presentation != (biz.ScopePresentation{}) {
		t.Fatalf("untrusted presentation leaked = %+v", presentation)
	}
}

func TestValidScopeReleaseImageRejectsMutableAndMalformedReferences(t *testing.T) {
	valid := "registry.example.test/api@sha256:" + strings.Repeat("f", 64)
	if got := validScopeReleaseImage(valid); got != valid {
		t.Fatalf("valid image = %q", got)
	}
	for _, value := range []string{
		"registry.example.test/api:latest",
		"registry.example.test/api@sha256:" + strings.Repeat("g", 64),
		"@sha256:" + strings.Repeat("a", 64),
		strings.Repeat("r", 513),
	} {
		if got := validScopeReleaseImage(value); got != "" {
			t.Fatalf("invalid image %q accepted as %q", value, got)
		}
	}
}
