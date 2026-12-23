package worker

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/modules/deployment/data"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/transaction"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

var errBuildFailed = errors.New("prepare failed")

type failingExecutor struct{}

func (failingExecutor) Prepare(context.Context, biz.Deployment) error {
	return errBuildFailed
}
func (failingExecutor) Deploy(context.Context, biz.Deployment) error { return nil }
func (failingExecutor) Commit(context.Context, biz.Deployment) error { return nil }
func (failingExecutor) Cancel(context.Context, biz.Deployment) error { return nil }

type slowBuildExecutor struct{ duration time.Duration }

func (e slowBuildExecutor) Prepare(ctx context.Context, _ biz.Deployment) error {
	select {
	case <-time.After(e.duration):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (slowBuildExecutor) Deploy(context.Context, biz.Deployment) error { return nil }
func (slowBuildExecutor) Commit(context.Context, biz.Deployment) error { return nil }
func (slowBuildExecutor) Cancel(context.Context, biz.Deployment) error { return nil }

type retryCommitExecutor struct {
	commitCalls int
}

type retryDeployExecutor struct{ NoopExecutor }

func (retryDeployExecutor) Deploy(context.Context, biz.Deployment) error {
	return biz.ErrExecutionRetryable
}

func (*retryCommitExecutor) Prepare(context.Context, biz.Deployment) error { return nil }
func (*retryCommitExecutor) Deploy(context.Context, biz.Deployment) error  { return nil }
func (e *retryCommitExecutor) Commit(context.Context, biz.Deployment) error {
	e.commitCalls++
	if e.commitCalls == 1 {
		return errors.New("ambiguous commit response")
	}
	return nil
}
func (*retryCommitExecutor) Cancel(context.Context, biz.Deployment) error { return nil }

func newTestRunner(t *testing.T, repo biz.Repository, executor biz.Executor, now time.Time) *Runner {
	t.Helper()
	runner, err := NewRunner(repo, executor, "worker-1", time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func TestRunOnceCompletesQueuedDeployment(t *testing.T) {
	repo := data.NewMemoryRepository()
	item, err := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	if err := newTestRunner(t, repo, NoopExecutor{}, time.Unix(10, 0)).RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	items, err := repo.List(t.Context(), "", "", "")
	if err != nil || len(items) != 1 || items[0].Status != biz.StatusSucceeded {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
	if items[0].Lease.Owner != "" || items[0].Version != 9 {
		t.Fatalf("completed deployment metadata = %+v", items[0])
	}
}

func TestRunOnceKeepsAmbiguousCommitClaimable(t *testing.T) {
	repository := data.NewMemoryRepository()
	item, err := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(10, 0)
	executor := &retryCommitExecutor{}
	runner, err := NewRunner(repository, executor, "worker-1", time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.RunOnce(t.Context()); err == nil {
		t.Fatal("first commit unexpectedly succeeded")
	}
	items, _ := repository.List(t.Context(), "", "", "")
	if len(items) != 1 || items[0].Status != biz.StatusCommitting || items[0].Terminal() {
		t.Fatalf("deployment after ambiguous commit = %+v", items)
	}
	now = now.Add(2 * time.Minute)
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatalf("replayed commit error = %v", err)
	}
	items, _ = repository.List(t.Context(), "", "", "")
	if len(items) != 1 || items[0].Status != biz.StatusSucceeded || executor.commitCalls != 2 {
		t.Fatalf("deployment after replay = %+v, commit calls = %d", items, executor.commitCalls)
	}
}

func TestRunOnceKeepsAmbiguousDeployClaimable(t *testing.T) {
	repository := data.NewMemoryRepository()
	item, _ := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Unix(0, 0))
	if _, err := repository.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	err := newTestRunner(t, repository, retryDeployExecutor{}, time.Unix(10, 0)).RunOnce(t.Context())
	if !errors.Is(err, biz.ErrExecutionRetryable) {
		t.Fatalf("RunOnce() error = %v", err)
	}
	items, _ := repository.List(t.Context(), "", "", "")
	if len(items) != 1 || items[0].Status != biz.StatusDeploying || items[0].Terminal() {
		t.Fatalf("deployment after ambiguous deploy = %+v", items)
	}
}

func TestRunOnceTracesClaimedDeploymentWithoutTracingIdlePoll(t *testing.T) {
	repository := data.NewMemoryRepository()
	item, err := biz.New("app", "env", "main@abc", "deployment", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	item.ProjectID = "project"
	if _, err := repository.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	runner := newTestRunner(t, repository, NoopExecutor{}, time.Unix(10, 0)).
		WithObservability(provider.Tracer("deployment-worker"))
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Name() != "deployment.execute" ||
		spans[0].Status().Code != codes.Unset {
		t.Fatalf("ended spans = %+v", spans)
	}
}

func TestRunOnceMarksAndReportsBuildFailure(t *testing.T) {
	repo := data.NewMemoryRepository()
	item, _ := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Unix(0, 0))
	_, _ = repo.Create(t.Context(), item)
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	err := newTestRunner(t, repo, failingExecutor{}, time.Unix(10, 0)).
		WithObservability(provider.Tracer("deployment-worker")).
		RunOnce(t.Context())
	if !errors.Is(err, errBuildFailed) {
		t.Fatalf("RunOnce() error = %v", err)
	}
	items, _ := repo.List(t.Context(), "", "", "")
	if len(items) != 1 || items[0].Status != biz.StatusFailed ||
		items[0].FailureCategory != biz.FailureConfiguration {
		t.Fatalf("items = %+v", items)
	}
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Status().Code != codes.Error ||
		spans[0].Status().Description != "Deployment operation failed" {
		t.Fatalf("ended spans = %+v", spans)
	}
}

type workerAuditProbe struct {
	events []sharedaudit.Event
}

func (p *workerAuditProbe) Record(_ context.Context, event sharedaudit.Event) error {
	p.events = append(p.events, event)
	return nil
}

func TestRunOnceAuditsEveryWorkerStatusTransition(t *testing.T) {
	repository := data.NewMemoryRepository()
	item, err := biz.New("app", "env", "", "deployment", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	item.OrganizationID = "organization"
	item.ProjectID = "project"
	if _, err := repository.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	runner := newTestRunner(t, repository, NoopExecutor{}, time.Unix(10, 0))
	audits := &workerAuditProbe{}
	sequence := 0
	runner.WithAudit(transaction.Passthrough{}, audits, func() (string, error) {
		sequence++
		return fmt.Sprintf("audit-%d", sequence), nil
	})
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(audits.events) != 4 {
		t.Fatalf("audit events = %+v", audits.events)
	}
	want := []string{
		biz.AuditActionPreparing,
		biz.AuditActionDeploying,
		biz.AuditActionCommitting,
		biz.AuditActionSucceeded,
	}
	for index := range want {
		event := audits.events[index]
		if event.Action != want[index] || event.OrganizationID != "organization" ||
			event.ProjectID != "project" || event.ActorID != "system:worker-1" {
			t.Errorf("audit event %d = %+v", index, event)
		}
	}
}

func TestRunOnceCommitsControlPlaneInsideStatusTransaction(t *testing.T) {
	repository := data.NewMemoryRepository()
	item, _ := biz.New("app", "env", "", "deployment", time.Unix(0, 0))
	item.OrganizationID, item.ProjectID = "organization", "project"
	if _, err := repository.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	runner := newTestRunner(t, repository, NoopExecutor{}, time.Unix(10, 0))
	audits := &workerAuditProbe{}
	runner.WithAudit(transaction.Passthrough{}, audits, func() (string, error) { return "audit", nil })
	commitCalls := 0
	runner.WithControlPlaneCommitter(func(_ context.Context, deployment biz.Deployment) error {
		commitCalls++
		if deployment.Status != biz.StatusCommitting {
			t.Fatalf("control-plane deployment status = %s", deployment.Status)
		}
		return nil
	})
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commitCalls != 1 {
		t.Fatalf("control-plane commit calls = %d", commitCalls)
	}
}

func TestRunOnceRenewsLeaseDuringLongStep(t *testing.T) {
	repo := data.NewMemoryRepository()
	item, _ := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Now())
	if _, err := repo.Create(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	runner, err := NewRunner(
		repo, slowBuildExecutor{duration: 180 * time.Millisecond},
		"worker-1", 60*time.Millisecond, time.Now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	items, err := repo.List(t.Context(), "", "", "")
	if err != nil || len(items) != 1 || items[0].Status != biz.StatusSucceeded {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
	if items[0].Version <= 6 {
		t.Fatalf("version = %d, expected heartbeat renewals", items[0].Version)
	}
}

func TestRunOnceCompletesCancellation(t *testing.T) {
	repo := data.NewMemoryRepository()
	item, _ := biz.New("app-1", "env-1", "main@abc", "dep-1", time.Unix(0, 0))
	item.ProjectID = "project-1"
	item, err := repo.Create(t.Context(), item)
	if err != nil {
		t.Fatal(err)
	}
	if err := item.Cancel(time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Save(t.Context(), item, item.Version); err != nil {
		t.Fatal(err)
	}
	if err := newTestRunner(t, repo, NoopExecutor{}, time.Unix(10, 0)).RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	items, err := repo.List(t.Context(), "project-1", "", "")
	if err != nil || len(items) != 1 || items[0].Status != biz.StatusCanceled {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
}

func TestNewRunnerValidatesLeaseConfiguration(t *testing.T) {
	if _, err := NewRunner(nil, NoopExecutor{}, "worker-1", time.Minute, time.Now); !errors.Is(err, ErrMissingRepository) {
		t.Fatalf("repository error = %v", err)
	}
	if _, err := NewRunner(data.NewMemoryRepository(), nil, "worker-1", time.Minute, time.Now); !errors.Is(err, ErrMissingExecutor) {
		t.Fatalf("executor error = %v", err)
	}
	if _, err := NewRunner(data.NewMemoryRepository(), NoopExecutor{}, "", time.Minute, time.Now); !errors.Is(err, ErrInvalidWorkerID) {
		t.Fatalf("worker id error = %v", err)
	}
	if _, err := NewRunner(data.NewMemoryRepository(), NoopExecutor{}, "worker-1", 0, time.Now); !errors.Is(err, ErrInvalidLeaseTimeout) {
		t.Fatalf("lease duration error = %v", err)
	}
	if _, err := NewRunner(data.NewMemoryRepository(), NoopExecutor{}, "worker-1", time.Minute, nil); !errors.Is(err, ErrMissingClock) {
		t.Fatalf("clock error = %v", err)
	}
}

func TestRollingFollower(t *testing.T) {
	for _, status := range []biz.Status{biz.StatusFailed, biz.StatusSucceeded, biz.StatusCanceled} {
		t.Run(string(status), func(t *testing.T) {
			repo := data.NewMemoryRepository()
			now := time.Unix(100, 0)
			for i, id := range []string{"a", "b"} {
				d, err := biz.NewFormal(id, "project", "release", "app", "env", "target-"+id, id, now)
				if err != nil {
					t.Fatal(err)
				}
				d.SourceBuildID = "build"
				d.TriggerSource = biz.TriggerSourceAutomatic
				if i == 0 {
					d.Status = status
				} else {
					d.AfterID = "a"
				}
				if _, err = repo.Create(t.Context(), d); err != nil {
					t.Fatal(err)
				}
			}
			run := func(seconds int, want biz.Status) {
				if err := newTestRunner(t, repo, NoopExecutor{}, now.Add(time.Duration(seconds)*time.Second)).RunOnce(t.Context()); err != nil {
					t.Fatal(err)
				}
				got, err := repo.Get(t.Context(), "project", "b")
				if err != nil || got.Status != want {
					t.Fatalf("status %s want %s err %v", got.Status, want, err)
				}
			}
			if status == biz.StatusSucceeded {
				run(1, biz.StatusQueued)
				run(11, biz.StatusSucceeded)
			} else {
				run(1, biz.StatusCanceled)
			}
		})
	}
}
