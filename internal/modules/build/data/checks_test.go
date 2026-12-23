package data

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/modules/build/biz"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckWave(t *testing.T) {
	var req biz.BuildExecutionRequest
	req.Ref = "refs/heads/main"
	req.Configuration.Pipeline = biz.Pipeline{Checks: []string{"a", "b", "c", "d"}, Rules: map[string]biz.CheckRule{"a": {When: "branch", Retries: 1}, "b": {Parallel: true}, "c": {When: "tag"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := make(chan struct{})
	var count atomic.Int32
	err := runChecks(ctx, req, func(name string, attempt int) error {
		switch name {
		case "a":
			if attempt == 0 {
				select {
				case <-start:
					return biz.ErrBuildExecutionFailed
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		case "b":
			close(start)
		case "c":
			t.Error("tag check on branch")
		case "d":
			if count.Load() != 2 {
				t.Error("missing barrier")
			}
		}
		count.Add(1)
		return nil
	})
	if err != nil || count.Load() != 3 {
		t.Fatal(err, count.Load())
	}
	req.Configuration.Pipeline.Checks = []string{"a"}
	count.Store(0)
	err = runChecks(ctx, req, func(string, int) error { count.Add(1); return biz.ErrBuildNetworkDenied })
	if !errors.Is(err, biz.ErrBuildNetworkDenied) || count.Load() != 1 {
		t.Fatal(err)
	}
}

func TestWaveConcurrencyLimit(t *testing.T) {
	for _, limit := range []int{1, 2, 3, 4} {
		var req biz.BuildExecutionRequest
		req.Configuration.Pipeline = biz.Pipeline{Limit: limit, Checks: []string{"a", "b", "c", "d"}, Rules: map[string]biz.CheckRule{"b": {Parallel: true}, "c": {Parallel: true}, "d": {Parallel: true}}}
		var running atomic.Int32
		barrier := make(chan struct{})
		var once sync.Once
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := runChecks(ctx, req, func(string, int) error {
			n := int(running.Add(1))
			defer running.Add(-1)
			if n > limit {
				t.Error("exceeded limit")
			}
			if n == limit {
				once.Do(func() { close(barrier) })
			}
			select {
			case <-barrier:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRetryKeepsOriginalChecks(t *testing.T) {
	req := biz.BuildExecutionRequest{Trigger: biz.BuildTriggerSourceRetry, OriginalTrigger: biz.BuildTriggerSourceWebhook, Ref: "refs/heads/main"}
	req.Configuration.Pipeline = biz.Pipeline{Checks: []string{"trigger", "again", "unrelated"}, Rules: map[string]biz.CheckRule{"trigger": {Sources: "webhook"}, "again": {Sources: "retry"}, "unrelated": {Sources: "manual"}}}
	var stages string
	err := runChecks(context.Background(), req, func(name string, _ int) error { stages += name; return nil })
	if err != nil || stages != "triggeragain" {
		t.Fatal(stages, err)
	}
}
