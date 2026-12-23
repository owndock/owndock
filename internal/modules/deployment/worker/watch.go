package worker

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/platform/polling"
	"github.com/owndock/owndock/internal/shared/rollout"
	"time"
)

type WatchMetrics interface {
	ReadRollout(context.Context, string, string, string, []string, time.Time, rollout.Policy) ([]rollout.Sample, error)
}
type Watcher struct {
	Store interface {
		ClaimWatch(context.Context, time.Time) (biz.Deployment, error)
		WatchScope(context.Context, biz.Deployment) (biz.Deployment, string, []string, error)
		SaveWatch(context.Context, biz.Deployment, rollout.Report, time.Time) error
	}
	Metrics WatchMetrics
	Actions interface {
		RollbackWatched(context.Context, biz.Deployment, string) (biz.Deployment, error)
	}
	OnError func(error)
}

func (w *Watcher) Run(ctx context.Context) error {
	return polling.Run(ctx, time.Second, 35*time.Second, w.check, nil, w.OnError)
}
func (w *Watcher) check(ctx context.Context) error {
	now := time.Now().UTC().Truncate(time.Millisecond)
	d, err := w.Store.ClaimWatch(ctx, now)
	if err != nil || d.ID == "" {
		return err
	}
	p := d.Rollout
	window := time.Duration(p.Seconds) * time.Second
	next := now.Add(window)
	report := rollout.Report{Checked: now, State: "insufficient"}
	old, host, names, err := w.Store.WatchScope(ctx, d)
	if errors.Is(err, biz.ErrStaleExecution) {
		report.State = "superseded"
		return w.Store.SaveWatch(ctx, d, report, time.Time{})
	}
	if err != nil {
		return errors.Join(err, w.Store.SaveWatch(ctx, d, report, next))
	}
	report.PreviousID = old.ID
	// Keep the final window before rollout as a fixed comparison. Its
	// availability and thresholds never affect the current decision.
	if d.Report != nil && d.Report.PreviousID == old.ID {
		report.Previous = d.Report.Previous
	}
	if old.ID != "" && len(report.Previous) == 0 {
		report.Previous, _ = w.Metrics.ReadRollout(ctx, d.OrganizationID, host, old.ID, names, d.CreatedAt, p)
	}
	report.Current, err = w.Metrics.ReadRollout(ctx, d.OrganizationID, host, d.ID, names, now, p)
	if err != nil || len(report.Current) != len(names) {
		return w.Store.SaveWatch(ctx, d, report, next)
	}
	switch rollout.Evaluate(report.Current, p) {
	case nil:
		report.State = "healthy"
	case rollout.ErrRolloutErrors:
		report.Reason = "5xx"
	case rollout.ErrRolloutLatency:
		report.Reason = "p95"
	}
	if report.Reason != "" {
		report.State = "breach"
		if old.ReleaseID == "" || old.ReleaseID == d.ReleaseID {
			report.State = "no_target"
		} else if d.Report != nil && d.Report.State == "breach" && d.Report.Reason == report.Reason && d.Report.PreviousID == old.ID && now.Sub(d.Report.Checked) >= window && now.Sub(d.Report.Checked) < 2*window {
			item, err := w.Actions.RollbackWatched(ctx, d, old.ReleaseID)
			switch {
			case errors.Is(err, biz.ErrStaleExecution):
				report.State = "superseded"
				next = time.Time{}
			case err != nil:
				report.State = "blocked"
			default:
				report.State = "requested"
				report.RollbackID = item.ID
				next = time.Time{}
			}
		}
	}
	return w.Store.SaveWatch(ctx, d, report, next)
}
