package biz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type tagStub struct {
	repositoryStub
	referenced bool
	deleted    string
}

func (s *tagStub) Referenced(context.Context, string, string, string) (bool, error) {
	return s.referenced, nil
}
func (s *tagStub) MarkRemoved(_ context.Context, v ImageCandidate) error {
	s.deleted = v.EventID
	return nil
}
func (s *tagStub) Remove(_ context.Context, _ string, v ImageCandidate, a TokenAuthorization) error {
	if len(a.Access) != 1 || a.Access[0].Name != v.Repository || v.Tag != "old" {
		return ErrInvalidRequest
	}
	return nil
}
func TestCleanupRevalidatesEverySelection(t *testing.T) {
	now := time.Now()
	db := &tagStub{}
	for _, id := range []string{"new", "old", "stable"} {
		db.candidates = append(db.candidates, ImageCandidate{EventID: id, Tag: id, Repository: "projects/p/demo", ProjectID: "p", OrganizationID: "o", Digest: "sha256:" + strings.Repeat("a", 64), PushedAt: now.Add(-time.Hour * 48)})
	}
	log := &auditStub{}
	u := UseCase{config: Config{Enabled: true, PublicURL: "https://example.invalid"}, repository: db, audit: log, now: func() time.Time { return now }, newID: func() (string, error) { return "id", nil }}
	p := security.Principal{UserID: "owner", Role: security.RoleDeveloper, OrganizationID: "o", SessionID: "s"}
	run := func(ids ...string) error {
		_, err := u.Cleanup(t.Context(), p, "p", CleanupRequest{Keep: 1, Days: 1, EventIDs: ids}, "request", db)
		return err
	}
	if !errors.Is(run("old"), security.ErrForbidden) {
		t.Fatal("developer can delete")
	}
	p.Role = security.RoleMaintainer
	if run() != nil || run("old", "stable") == nil || run("new") == nil || run("old", "old") == nil || run("unknown") == nil || db.deleted != "" {
		t.Fatal("unsafe selection")
	}
	db.referenced = true
	if run("old") == nil {
		t.Fatal("artifact protection missing")
	}
	db.referenced = false
	if run("old") != nil || db.deleted != "old" || log.event.Action != "internal_registry.tag.delete.deleted" {
		t.Fatal("eligible tag not removed")
	}
}
