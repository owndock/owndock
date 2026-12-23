// Package polling schedules bounded worker operations.
package polling

import (
	"context"
	"errors"
	"time"
)

// Run polls immediately and waits one interval after each attempt.
func Run(ctx context.Context, interval, timeout time.Duration, once func(context.Context) error, observe func(string, time.Duration), onError func(error)) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			startedAt := time.Now()
			operationContext, cancel := context.WithTimeout(ctx, timeout)
			err := once(operationContext)
			cancel()
			if observe != nil {
				observe(loopResult(err), time.Since(startedAt))
			}
			if err != nil && !errors.Is(err, context.Canceled) && onError != nil {
				onError(err)
			}
			timer.Reset(interval)
		}
	}
}

func loopResult(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "error"
	}
}
