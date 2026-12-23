package worker

import (
	"context"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/platform/polling"
)

type ErrorHandler func(error)

type Loop struct {
	runner           *Runner
	pollInterval     time.Duration
	operationTimeout time.Duration
	onError          ErrorHandler
	observePoll      func(string, time.Duration)
}

func (l *Loop) WithObservability(observe func(string, time.Duration)) *Loop {
	l.observePoll = observe
	return l
}

func NewLoop(runner *Runner, pollInterval, operationTimeout time.Duration, onError ErrorHandler) (*Loop, error) {
	if runner == nil || pollInterval <= 0 || operationTimeout <= 0 {
		return nil, errors.New("build worker loop configuration is invalid")
	}
	return &Loop{runner: runner, pollInterval: pollInterval, operationTimeout: operationTimeout, onError: onError}, nil
}

func (l *Loop) Run(ctx context.Context) error {
	return polling.Run(ctx, l.pollInterval, l.operationTimeout, l.runner.RunOnce, l.observePoll, l.onError)
}
