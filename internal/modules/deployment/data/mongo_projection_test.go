package data

import (
	"strings"
	"testing"

	"github.com/owndock/owndock/internal/modules/deployment/biz"
)

func TestApplyReleaseImageDigestsIsProjectAndApplicationScoped(t *testing.T) {
	image := "registry.example.test/team/api@sha256:" + strings.Repeat("a", 64)
	items := []biz.Deployment{
		{ID: "matching", ProjectID: "project-1", ApplicationID: "application-1", ReleaseID: "release-1"},
		{ID: "other-project", ProjectID: "project-2", ApplicationID: "application-1", ReleaseID: "release-1"},
		{ID: "other-application", ProjectID: "project-1", ApplicationID: "application-2", ReleaseID: "release-1"},
		{ID: "deleted", ProjectID: "project-1", ApplicationID: "application-1", ReleaseID: "release-deleted"},
	}
	applyReleaseImageDigests(items, map[string]releasePresentationDocument{
		"release-1": {ID: "release-1", ProjectID: "project-1", ApplicationID: "application-1", ImageDigest: "  " + image + "  "},
	})
	if items[0].ReleaseImageDigest != image {
		t.Fatalf("matching release image = %q", items[0].ReleaseImageDigest)
	}
	for _, item := range items[1:] {
		if item.ReleaseImageDigest != "" {
			t.Fatalf("cross-scope or missing release leaked into %s: %q", item.ID, item.ReleaseImageDigest)
		}
	}
}

func TestApplyReleaseImageDigestsRejectsOversizedPresentation(t *testing.T) {
	for _, image := range []string{strings.Repeat("x", 513), "release-1", "registry.example.test/team/api@sha256:" + strings.Repeat("G", 64)} {
		items := []biz.Deployment{{ID: "deployment-1", ProjectID: "project-1", ApplicationID: "application-1", ReleaseID: "release-1"}}
		applyReleaseImageDigests(items, map[string]releasePresentationDocument{
			"release-1": {ID: "release-1", ProjectID: "project-1", ApplicationID: "application-1", ImageDigest: image},
		})
		if items[0].ReleaseImageDigest != "" {
			t.Fatalf("invalid release image was exposed: %q", items[0].ReleaseImageDigest)
		}
	}
}
