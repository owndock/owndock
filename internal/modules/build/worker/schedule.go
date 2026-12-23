package worker

import (
	"context"
	"github.com/owndock/owndock/internal/platform/polling"
	"time"
)

type Scheduler struct {
	Once    func(context.Context) error
	OnError func(error)
}

func (s *Scheduler) Run(ctx context.Context) error {
	return polling.Run(ctx, 5*time.Second, 45*time.Second, s.Once, nil, s.OnError)
}
