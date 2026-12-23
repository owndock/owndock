package worker

import (
	"context"
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/shared/rollout"
	"testing"
	"time"
)

type watchFixture struct {
	current biz.Deployment
	fail    bool
	missing bool
	stale   bool
	calls   int
	next    time.Time
}

func (f *watchFixture) ClaimWatch(context.Context, time.Time) (biz.Deployment, error) {
	return f.current, nil
}
func (f *watchFixture) WatchScope(context.Context, biz.Deployment) (biz.Deployment, string, []string, error) {
	if f.stale {
		return biz.Deployment{}, "", nil, biz.ErrStaleExecution
	}
	return biz.Deployment{ID: "old", ReleaseID: "stable"}, "host", []string{"shop"}, nil
}
func (f *watchFixture) SaveWatch(_ context.Context, _ biz.Deployment, r rollout.Report, next time.Time) error {
	f.current.Report = &r
	f.next = next
	return nil
}
func (f *watchFixture) ReadRollout(_ context.Context, _, _, id string, _ []string, _ time.Time, _ rollout.Policy) ([]rollout.Sample, error) {
	if f.missing {
		return nil, rollout.ErrRolloutSamples
	}
	s := rollout.Sample{Requests: 100, Host: "shop"}
	if id == "old" || f.fail {
		s.ErrorBPS = 500
	}
	return []rollout.Sample{s}, nil
}
func (f *watchFixture) RollbackWatched(_ context.Context, d biz.Deployment, release string) (biz.Deployment, error) {
	if d.ID != "new" || release != "stable" {
		return biz.Deployment{}, biz.ErrConflict
	}
	f.calls++
	return biz.Deployment{ID: "restore"}, nil
}
func TestWatchWindows(t *testing.T) {
	f := &watchFixture{current: biz.Deployment{ID: "new", ReleaseID: "bad", Rollout: rollout.Policy{Seconds: 60, Watch: true, ErrorBPS: 100, Minimum: 10}}}
	w := Watcher{Store: f, Metrics: f, Actions: f}
	check := func(state string, calls int) {
		t.Helper()
		if f.current.Report != nil {
			f.current.Report.Checked = time.Now().Add(-61 * time.Second)
		}
		if err := w.check(t.Context()); err != nil || f.current.Report.State != state || f.calls != calls {
			t.Fatal(err, f.current.Report, f.calls)
		}
	}
	check("healthy", 0)
	f.fail = true
	check("breach", 0)
	f.missing = true
	check("insufficient", 0)
	f.missing = false
	check("breach", 0)
	f.stale = true
	check("superseded", 0)
	f.stale = false
	check("breach", 0)
	check("requested", 1)
	if !f.next.IsZero() || f.current.Report.RollbackID != "restore" {
		t.Fatal(f.current.Report)
	}
}
