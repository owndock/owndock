package biz

import (
	"context"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

type repositoryStub struct{ job Job }

func (r *repositoryStub) Create(_ context.Context, job Job, event audit.Event) (Job, error) {
	r.job = job
	if event.Action != "diagnostic_job.started" || event.ResourceID != job.ID {
		return Job{}, ErrInvalid
	}
	return job, nil
}
func (r *repositoryStub) Complete(_ context.Context, job Job, event audit.Event) (Job, error) {
	r.job = job
	if event.ResourceID != job.ID {
		return Job{}, ErrInvalid
	}
	return job, nil
}
func (r *repositoryStub) Get(context.Context, string, string, string) (Job, error) { return r.job, nil }
func (r *repositoryStub) List(context.Context, string, string, string, int) ([]Job, error) {
	return []Job{r.job}, nil
}

type resolverStub struct{ target Target }

func (r resolverStub) ResolveDiagnosticTarget(context.Context, string, string, string) (Target, error) {
	return r.target, nil
}

type executorStub struct{ target Target }

func (e *executorStub) ExecuteRouteDiagnostic(_ context.Context, _ string, _ time.Time, target Target) (agentprotocol.RouteDiagnosticResult, error) {
	e.target = target
	return agentprotocol.RouteDiagnosticResult{ResolvedAddresses: []string{"192.0.2.1"}, Steps: []agentprotocol.DiagnosticStep{
		{Name: "dns", Status: agentprotocol.DiagnosticStepSucceeded},
		{Name: "tcp", Status: agentprotocol.DiagnosticStepSucceeded},
		{Name: "tls", Status: agentprotocol.DiagnosticStepSkipped},
		{Name: "http", Status: agentprotocol.DiagnosticStepSucceeded, HTTPStatus: 200},
	}}, nil
}

func TestRunUsesOnlyResolvedRouteTargetAndPersistsEvidence(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	target := Target{OrganizationID: "org-1", ProjectID: "project-1", RouteID: "route-1",
		ApplicationID: "app-1", EnvironmentID: "env-1", RuntimeTargetID: "target-1",
		ManagedHostID: "host-1", Hostname: "app.example.com", Port: 80}
	repository, executor := &repositoryStub{}, &executorStub{}
	ids := []string{"job-1", "audit-1", "audit-2"}
	useCase, err := NewUseCase(repository, resolverStub{target}, executor, func() (string, error) {
		value := ids[0]
		ids = ids[1:]
		return value, nil
	}, func() time.Time { return now }, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	job, err := useCase.Run(t.Context(), security.Principal{UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleDeveloper}, "project-1", "route-1", "request-1")
	if err != nil || job.Status != StatusSucceeded || job.Hostname != target.Hostname ||
		executor.target != target || len(job.Steps) != 4 || job.ExpiresAt != now.Add(JobRetention) {
		t.Fatalf("Run() = %+v, target=%+v, err=%v", job, executor.target, err)
	}
}

func TestViewerCannotRunDiagnostic(t *testing.T) {
	useCase, err := NewUseCase(&repositoryStub{}, resolverStub{}, &executorStub{}, func() (string, error) { return "id", nil }, time.Now, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = useCase.Run(t.Context(), security.Principal{UserID: "user-1", OrganizationID: "org-1", SessionID: "session-1", Role: security.RoleViewer}, "project-1", "route-1", "request-1")
	if err != security.ErrForbidden {
		t.Fatalf("Run() error = %v", err)
	}
}
