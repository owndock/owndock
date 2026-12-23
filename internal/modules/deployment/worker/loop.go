package worker

import (
	"context"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/platform/polling"
)

var (
	ErrMissingRunner       = errors.New("deployment runner is required")
	ErrInvalidPollInterval = errors.New("poll interval must be greater than zero")
)

type ErrorHandler func(error)

// Loop adapts RunOnce to the application lifecycle. It intentionally polls at
// a bounded interval so an empty queue cannot become a busy loop.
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

func NewLoop(
	runner *Runner,
	pollInterval, operationTimeout time.Duration,
	onError ErrorHandler,
) (*Loop, error) {
	if runner == nil {
		return nil, ErrMissingRunner
	}
	if pollInterval <= 0 {
		return nil, ErrInvalidPollInterval
	}
	if operationTimeout <= 0 {
		return nil, errors.New("operation timeout must be greater than zero")
	}
	return &Loop{
		runner: runner, pollInterval: pollInterval,
		operationTimeout: operationTimeout, onError: onError,
	}, nil
}

func (l *Loop) Run(ctx context.Context) error {
	return polling.Run(ctx, l.pollInterval, l.operationTimeout, l.runner.RunOnce, l.observePoll, l.onError)
}
