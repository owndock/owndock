package polling

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestLoopResultUsesBoundedOperationalOutcomes(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{want: "success"},
		{err: errors.New("failed"), want: "error"},
		{err: context.DeadlineExceeded, want: "timeout"},
		{err: context.Canceled, want: "canceled"},
	}
	for _, test := range tests {
		if got := loopResult(test.err); got != test.want {
			t.Errorf("loopResult(%v) = %q, want %q", test.err, got, test.want)
		}
	}
}

func TestRunBoundsAttemptsAndStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("worker failure")
	var outcomes []string
	var reported []error
	attempts := 0
	run := func(op context.Context) error {
		attempts++
		if _, ok := op.Deadline(); !ok {
			t.Fatal("missing operation deadline")
		}
		switch attempts {
		case 1:
			return failure
		case 2:
			<-op.Done()
			return op.Err()
		default:
			cancel()
			return op.Err()
		}
	}
	err := Run(ctx, time.Millisecond, 5*time.Millisecond, run, func(result string, _ time.Duration) { outcomes = append(outcomes, result) }, func(err error) { reported = append(reported, err) })
	if !errors.Is(err, context.Canceled) || !slices.Equal(outcomes, []string{"error", "timeout", "canceled"}) || !slices.Equal(reported, []error{failure, context.DeadlineExceeded}) {
		t.Fatalf("Run returned %v, observations %v, errors %v", err, outcomes, reported)
	}
}
