package worker

import (
	"context"
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"time"
)

type recoveryStore interface {
	PendingRecovery(context.Context) (biz.Deployment, error)
	FinishRecovery(context.Context, string) error
}

func (r *Runner) cancelWaiting(ctx context.Context, d biz.Deployment, now time.Time) error {
	if err := d.Transition(biz.StatusCanceled, now); err != nil {
		return err
	}
	_, err := r.saveState(ctx, d, d.Version, now, biz.AuditActionCanceled)
	return err
}
