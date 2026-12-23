package worker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/owndock/owndock/internal/platform/polling"
)

var ErrInvalidLoop = errors.New("runtime inventory worker loop is invalid")

type ErrorHandler func(error)

type OnceRunner interface {
	RunOnce(context.Context) error
}

type Loop struct {
	runner           OnceRunner
	pollInterval     time.Duration
	operationTimeout time.Duration
	concurrency      int
	onError          ErrorHandler
	observePoll      func(string, time.Duration)
}

func (l *Loop) WithObservability(observe func(string, time.Duration)) *Loop {
	l.observePoll = observe
	return l
}

func NewLoop(
	runner OnceRunner,
	pollInterval, operationTimeout time.Duration,
	concurrency int,
	onError ErrorHandler,
) (*Loop, error) {
	if runner == nil || pollInterval <= 0 || operationTimeout <= 0 ||
		concurrency < 1 || concurrency > 32 {
		return nil, ErrInvalidLoop
	}
	return &Loop{
		runner: runner, pollInterval: pollInterval,
		operationTimeout: operationTimeout, concurrency: concurrency,
		onError: onError,
	}, nil
}

func (l *Loop) Run(ctx context.Context) error {
	var workers sync.WaitGroup
	workers.Add(l.concurrency)
	for index := 0; index < l.concurrency; index++ {
		go func() {
			defer workers.Done()
			_ = polling.Run(ctx, l.pollInterval, l.operationTimeout, l.runner.RunOnce, l.observePoll, l.onError)
		}()
	}
	workers.Wait()
	return ctx.Err()
}
