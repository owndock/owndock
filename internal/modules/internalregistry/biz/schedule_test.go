package biz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type scheduleStub struct {
	ScheduleStore
	item  Schedule
	saved bool
}

func (m *scheduleStub) ClaimDue(context.Context, time.Time, string) (Schedule, bool, error) {
	return m.item, true, nil
}
func (m *scheduleStub) Complete(_ context.Context, v Schedule, _ string) error {
	m.item = v
	m.saved = true
	return nil
}

func TestScheduledCleanup(t *testing.T) {
	now := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		role    security.Role
		result  string
		deleted int
		enabled bool
	}{
		{"authorized", security.RoleMaintainer, "succeeded", 1, true},
		{"revoked", security.RoleDeveloper, "unauthorized", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &tagStub{}
			for _, id := range []string{"new", "old", "stable"} {
				db.candidates = append(db.candidates, ImageCandidate{EventID: id, Tag: id, Repository: "projects/p/demo", ProjectID: "p", OrganizationID: "o", Digest: "sha256:" + strings.Repeat("a", 64), PushedAt: now.Add(-48 * time.Hour)})
			}
			u := &UseCase{config: Config{Enabled: true, PublicURL: "https://example.invalid"}, repository: db, audit: &auditStub{}, now: func() time.Time { return now }, newID: func() (string, error) { return "run", nil }}
			store := &scheduleStub{item: Schedule{Actor: "user", Organization: "o", Project: "p", Enabled: true, Keep: 1, Days: 1, Hour: 19}}
			s := Scheduler{Store: store, Client: db, Registry: u, Resolve: func(_ context.Context, org, project, actor string) (security.Role, error) {
				if org != "o" || project != "p" || actor != "user" {
					t.Fatal("wrong scope")
				}
				return tc.role, nil
			}}
			ok, err := s.ProcessOne(t.Context())
			if !ok || !store.saved || store.item.Result != tc.result || store.item.Deleted != tc.deleted || store.item.Enabled != tc.enabled {
				t.Fatalf("unexpected result %+v", store)
			}
			if tc.enabled {
				if err != nil || db.deleted != "old" || !store.item.Next.Equal(now.Add(24*time.Hour)) {
					t.Fatalf("run: %s %v %s", db.deleted, err, store.item.Next)
				}
			} else if !errors.Is(err, security.ErrForbidden) || db.deleted != "" || !store.item.Next.IsZero() {
				t.Fatal("revocation not enforced")
			}
		})
	}
}
