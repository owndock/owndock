package data

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/owndock/owndock/internal/modules/build/biz"
)

// Consecutive stages marked Parallel join the preceding wave. Always drain
// in-flight solves before returning or exporting an image.
func runChecks(ctx context.Context, req biz.BuildExecutionRequest, solve func(string, int) error) error {
	p := req.Configuration.Pipeline
	log := func(name, state string) {
		if req.LogSink != nil {
			req.LogSink(ctx, biz.BuildLogStageCheck, "check "+name+" "+state)
		}
	}
	run := func(name string) error {
		rule := p.Rules[name]
		// A whole-build retry must not drop a required check from the original run.
		matches := rule.Matches(req.Ref, req.Trigger)
		if req.Trigger == biz.BuildTriggerSourceRetry && !matches {
			original := req.OriginalTrigger
			if !original.Valid() || original == biz.BuildTriggerSourceRetry {
				rule.Sources = ""
			}
			matches = rule.Matches(req.Ref, original)
		}
		if !matches {
			log(name, "skipped")
			return nil
		}
		for attempt := 0; ; attempt++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			log(name, "started")
			err := solve(name, attempt)
			if err == nil {
				log(name, "passed")
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, biz.ErrBuildResourceLimit) || errors.Is(err, biz.ErrBuildNetworkDenied) || errors.Is(err, biz.ErrRegistryAuthentication) {
				log(name, "failed")
				return err
			}
			if attempt >= rule.Retries {
				log(name, "failed")
				return biz.ErrPipelineCheck
			}
			log(name, fmt.Sprintf("retry %d", attempt+1))
		}
	}
	limit := p.Limit
	if limit == 0 {
		limit = 2
	}
	slots := make(chan struct{}, limit)
	for i := 0; i < len(p.Checks); {
		end := i + 1
		for end < len(p.Checks) && p.Rules[p.Checks[end]].Parallel {
			end++
		}
		var wg sync.WaitGroup
		errs := make([]error, end-i)
		for j := i; j < end; j++ {
			slots <- struct{}{}
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-slots }(); errs[j-i] = run(p.Checks[j]) }()
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return err
		}
		i = end
	}
	return nil
}
