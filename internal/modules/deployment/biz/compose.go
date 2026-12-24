package biz

import (
	"context"
	"errors"
	"fmt"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"github.com/owndock/owndock/internal/shared/security"
	"time"
)

func (p ComposePlan) environment(app string) string {
	for _, step := range p.Steps {
		if step.Application == app && step.Environment != "" {
			return step.Environment
		}
	}
	return p.Environment
}

type ComposeStep struct {
	Environment string
	Application string
	Release     string
	Bindings    runtimeidentity.Bindings
}
type ComposePlan struct {
	Environment string
	Target      string
	Volumes     []string
	Networks    []string
	Steps       []ComposeStep
}
type ComposeJob struct {
	Parent, Action, Failure string
	Baseline, Expected      []string
	Undo                    bool

	ID          string `bson:"_id"`
	Org         string `bson:"org"`
	Project     string `bson:"project"`
	Actor       string `bson:"actor"`
	Plan        ComposePlan
	Status      string
	Started     time.Time
	Completed   int
	Prepared    int
	Deployments []string
	Version     int64
}

type ComposeStore interface {
	Submit(context.Context, ComposeJob) (ComposeJob, error)
	Get(context.Context, string, string, string) (ComposeJob, error)
	History(context.Context, string, string, string) ([]ComposeJob, error)
	Claim(context.Context) (ComposeJob, error)
	Save(context.Context, ComposeJob) error
}
type Composer struct {
	Store    ComposeStore
	Deploy   *UseCase
	Role     func(context.Context, string, string, string) (security.Role, error)
	Resource func(context.Context, security.Principal, string, string, string, string, string, string) error
	Log      func(error)
}

func (p ComposePlan) valid() bool {
	if p.Environment == "" || p.Target == "" || len(p.Steps) < 1 || len(p.Steps) > 20 {
		return false
	}
	apps, resources := map[string]bool{}, map[string]bool{}
	for _, s := range p.Steps {
		if s.Application == "" || s.Release == "" || apps[s.Application] || !s.Bindings.Valid() {
			return false
		}
		apps[s.Application] = true
		for _, v := range s.Bindings.Mounts() {
			resources["v"+v.Volume] = true
		}
		for _, n := range s.Bindings.NetworkNames() {
			resources["n"+n] = true
		}
	}
	for k, list := range map[string][]string{"v": p.Volumes, "n": p.Networks} {
		for _, n := range list {
			if !resources[k+n] {
				return false
			}
			delete(resources, k+n)
		}
	}
	return true
}
func (c *Composer) Submit(ctx context.Context, p security.Principal, project, key string, plan ComposePlan) (ComposeJob, error) {
	var empty ComposeJob
	if err := p.Require(security.PermissionDeploymentCreate); err != nil {
		return empty, err
	}
	if len(plan.Volumes)+len(plan.Networks) > 0 && p.Require(security.PermissionRuntimeTargetWrite) != nil {
		return empty, security.ErrForbidden
	}
	if !plan.valid() || key == "" || len(key) > 128 {
		return empty, ErrInvalidStrategy
	}
	if err := c.Deploy.formalReferences.ValidateProject(ctx, p.OrganizationID, project); err != nil {
		return empty, err
	}
	for _, s := range plan.Steps {
		if err := c.Deploy.automaticReferences.ValidateAutomatic(ctx, project, s.Release, s.Application, plan.environment(s.Application), plan.Target); err != nil {
			return empty, err
		}
	}
	job := ComposeJob{ID: key, Org: p.OrganizationID, Project: project, Actor: p.UserID, Plan: plan, Status: "running", Started: time.Now().UTC(), Deployments: []string{}, Action: "deploy"}
	for _, step := range plan.Steps {
		if !step.Bindings.Empty() && p.Require(security.PermissionRuntimeTargetWrite) != nil {
			return empty, security.ErrForbidden
		}
		prior, err := c.current(ctx, p, project, plan, step.Application)
		if err != nil {
			return empty, err
		}
		job.Baseline = append(job.Baseline, prior.ID)
	}
	return c.Store.Submit(ctx, job)
}

func (c *Composer) current(ctx context.Context, p security.Principal, project string, plan ComposePlan, app string) (Deployment, error) {
	rows, err := c.Deploy.ListFormal(ctx, p, project, app, plan.environment(app))
	var last Deployment
	if err != nil {
		return last, err
	}
	for _, d := range rows {
		if d.RuntimeTargetID != plan.Target {
			continue
		}
		if !d.Terminal() {
			return last, ErrInvalidTransition
		}
		if d.Status == StatusSucceeded && (last.ID == "" || d.CutoverSequence > last.CutoverSequence) {
			last = d
		}
	}
	return last, nil
}

func (j ComposeJob) CanUndo() bool {
	if j.Undo || j.Status == "running" || j.Completed == 0 || len(j.Baseline) < j.Completed {
		return false
	}
	for _, id := range j.Baseline[:j.Completed] {
		if id == "" {
			return false
		}
	}
	return true
}
func (c *Composer) Action(ctx context.Context, p security.Principal, project, id, action, key string) (ComposeJob, error) {
	var zero ComposeJob
	if err := p.Require(security.PermissionDeploymentCreate); err != nil {
		return zero, err
	}
	if key == "" || len(key) > 128 {
		return zero, ErrInvalidIdempotencyKey
	}
	old, err := c.Store.Get(ctx, p.OrganizationID, project, id)
	if err != nil {
		return zero, err
	}
	if old.Status == "running" || len(old.Baseline) != len(old.Plan.Steps) {
		return zero, ErrInvalidTransition
	}
	job := ComposeJob{ID: key, Org: p.OrganizationID, Project: project, Actor: p.UserID, Plan: old.Plan, Status: "running", Started: time.Now().UTC(), Parent: id, Action: action, Deployments: []string{}}
	switch action {
	case "retry":
		if old.Status != "failed" {
			return zero, ErrInvalidTransition
		}
		job.Completed = old.Completed
		job.Prepared = old.Prepared
		job.Baseline = old.Baseline
		job.Expected = old.Expected
		job.Undo = old.Undo
		job.Deployments = append(job.Deployments, old.Deployments[:old.Completed]...)
	case "rollback":
		if !old.CanUndo() {
			return zero, ErrInvalidTransition
		}
		job.Undo = true
		job.Plan = ComposePlan{Target: old.Plan.Target, Environment: old.Plan.Environment}
		for i := old.Completed - 1; i >= 0; i-- {
			d, err := c.Deploy.GetFormal(ctx, p, project, old.Baseline[i])
			if err != nil {
				return zero, err
			}
			if d.Status != StatusSucceeded || d.ApplicationID != old.Plan.Steps[i].Application || d.EnvironmentID != old.Plan.environment(d.ApplicationID) || d.RuntimeTargetID != old.Plan.Target {
				return zero, ErrInvalidTransition
			}
			job.Plan.Steps = append(job.Plan.Steps, ComposeStep{Environment: d.EnvironmentID, Application: d.ApplicationID, Release: d.ReleaseID, Bindings: d.Bindings})
			job.Expected = append(job.Expected, old.Deployments[i])
			job.Baseline = append(job.Baseline, old.Deployments[i])
		}
	default:
		return zero, ErrInvalidStrategy
	}
	if job.Undo && p.Require(security.PermissionDeploymentRollback) != nil {
		return zero, security.ErrForbidden
	}
	for i, step := range job.Plan.Steps {
		if !step.Bindings.Empty() && p.Require(security.PermissionRuntimeTargetWrite) != nil {
			return zero, security.ErrForbidden
		}
		current, err := c.current(ctx, p, project, job.Plan, step.Application)
		if err != nil {
			return zero, err
		}
		expected := job.Baseline[i]
		if i < job.Completed {
			expected = job.Deployments[i]
		}
		if current.ID != expected {
			return zero, ErrInvalidTransition
		}
	}
	return c.Store.Submit(ctx, job)
}
func (c *Composer) advance(ctx context.Context, j *ComposeJob) error {
	role, err := c.Role(ctx, j.Org, j.Project, j.Actor)
	if err != nil {
		return err
	}
	p := security.Principal{OrganizationID: j.Org, UserID: j.Actor, Role: role, SessionID: "compose-" + j.ID}
	if j.Undo && p.Require(security.PermissionDeploymentRollback) != nil {
		return security.ErrForbidden
	}
	if err = p.Require(security.PermissionDeploymentCreate); err != nil {
		return err
	}
	plan := j.Plan
	idx := j.Completed
	if idx < 0 || idx >= len(plan.Steps) || j.Prepared < 0 || len(j.Deployments) < idx {
		return ErrInvalidStrategy
	}
	step := plan.Steps[idx]
	if len(j.Deployments) > idx {
		d, err := c.Deploy.GetFormal(ctx, p, j.Project, j.Deployments[idx])
		if err != nil {
			return err
		}
		if d.Status == StatusSucceeded {
			j.Completed++
			if j.Completed == len(plan.Steps) {
				j.Status = "succeeded"
			}
		} else if d.Terminal() || d.Status == StatusPendingApproval {
			j.Status = "failed"
			j.Failure = "deployment"
		}
		return nil
	}
	if err = c.Deploy.automaticReferences.ValidateAutomatic(ctx, j.Project, step.Release, step.Application, plan.environment(step.Application), plan.Target); err != nil {
		return err
	}
	if j.Prepared < len(plan.Volumes)+len(plan.Networks) {
		action, n := "volume_create", j.Prepared
		names := plan.Volumes
		if n >= len(names) {
			n -= len(names)
			action = "network_create"
			names = plan.Networks
		}
		if err = c.Resource(ctx, p, j.Project, plan.Target, "", action, names[n], j.ID); err != nil {
			return err
		}
		j.Prepared++
		return nil
	}
	key := fmt.Sprintf("compose-%s-%d", j.ID, idx)
	d, err := c.Deploy.repo.GetByIdempotency(ctx, j.Project, key)
	if errors.Is(err, ErrNotFound) {
		current, e := c.current(ctx, p, j.Project, plan, step.Application)
		if e != nil {
			return e
		}
		if len(j.Baseline) > idx && current.ID != j.Baseline[idx] {
			return ErrInvalidTransition
		}
		if j.Undo {
			if len(j.Expected) <= idx || current.ID != j.Expected[idx] {
				return ErrInvalidTransition
			}
			d, err = NewFormal("pending", j.Project, step.Release, step.Application, plan.environment(step.Application), plan.Target, key, c.Deploy.now())
			if err != nil {
				return err
			}
			d.ID, err = c.Deploy.newID()
			if err != nil {
				return err
			}
			d.Bindings = step.Bindings
			d.OrganizationID = j.Org
			d.Operation = OperationRollback
			d.SourceDeploymentID = current.ID
			d.ExpectedSequence = current.CutoverSequence
			if err = c.Deploy.evaluateAdmission(ctx, &d); err != nil {
				return err
			}
			d, err = c.Deploy.persistFormal(ctx, p, d, j.ID, AuditActionRollback)
		} else {
			d, err = c.Deploy.CreateFormal(ctx, p, j.Project, step.Release, step.Application, plan.environment(step.Application), plan.Target, key, j.ID, ReleaseOptions{Bindings: step.Bindings})
		}
	}
	if err == nil && (d.ApplicationID != step.Application || d.ReleaseID != step.Release || d.RuntimeTargetID != plan.Target || d.EnvironmentID != plan.environment(step.Application) || !d.Bindings.Equal(step.Bindings)) {
		return ErrIdempotencyMismatch
	}
	if err != nil {
		return err
	}
	j.Deployments = append(j.Deployments, d.ID)
	return nil
}
func (c *Composer) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		j, err := c.Store.Claim(ctx)
		if err != nil {
			c.Log(err)
			continue
		}
		if j.ID == "" {
			continue
		}
		task, cancel := context.WithTimeout(ctx, 25*time.Second)
		err = c.advance(task, &j)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			c.Log(err)
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			j.Status = "failed"
			j.Failure = "dispatch"
			if errors.Is(err, ErrInvalidTransition) || errors.Is(err, ErrStaleExecution) {
				j.Failure = "superseded"
			}
			if errors.Is(err, security.ErrForbidden) {
				j.Failure = "permission"
			}
			if j.Prepared < len(j.Plan.Networks)+len(j.Plan.Volumes) {
				j.Failure = "resource"
			}
		}
		if err = c.Store.Save(ctx, j); err != nil {
			c.Log(err)
		}
	}
}
