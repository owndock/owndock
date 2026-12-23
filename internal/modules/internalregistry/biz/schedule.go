package biz

import (
	"context"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/shared/audit"
	"github.com/owndock/owndock/internal/shared/security"
)

var ErrScheduleConflict = errors.New("cleanup schedule changed or running")

type Schedule struct {
	Organization, Project, Actor string
	Enabled                      bool
	Keep, Days, Hour             int
	Version                      int64
	Next, Last                   time.Time
	Result                       string
	Deleted, Failed              int
}

func (s Schedule) NextRun(now time.Time) time.Time {
	now = now.UTC()
	next := time.Date(now.Year(), now.Month(), now.Day(), s.Hour, 0, 0, 0, time.UTC)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next
}

type ScheduleStore interface {
	ReadSchedule(context.Context, string, string) (Schedule, error)
	SaveSchedule(context.Context, Schedule, time.Time) error
	ClaimDue(context.Context, time.Time, string) (Schedule, bool, error)
	Complete(context.Context, Schedule, string) error
}

type Scheduler struct {
	Registry *UseCase
	Store    ScheduleStore
	Client   TagClient
	Resolve  func(context.Context, string, string, string) (security.Role, error)
	OnError  func(error)
}

func (s *Scheduler) Policy(ctx context.Context, p security.Principal, project string, update *Schedule, requestID string) (Schedule, error) {
	if err := p.Require(security.PermissionRegistryWrite); err != nil {
		return Schedule{}, err
	}
	if s == nil || !s.Registry.config.Enabled {
		return Schedule{}, ErrDisabled
	}
	if !repositoryComponent.MatchString(project) {
		return Schedule{}, ErrInvalidRequest
	}
	role, err := s.Resolve(ctx, p.OrganizationID, project, p.UserID)
	if err != nil {
		return Schedule{}, err
	}
	p.Role = role
	if err = p.Require(security.PermissionRegistryWrite); err != nil {
		return Schedule{}, err
	}
	if update != nil {
		v := *update
		if !validRetention(v.Keep, v.Days) || v.Hour < 0 || v.Hour > 23 || v.Version < 0 {
			return Schedule{}, ErrInvalidRequest
		}
		v.Organization, v.Project, v.Actor = p.OrganizationID, project, p.UserID
		now := s.Registry.now().UTC()
		if v.Enabled {
			v.Next = v.NextRun(now)
		}
		action := "disable_requested"
		if v.Enabled {
			action = "enable_requested"
		}
		if err = s.record(ctx, v, requestID, action); err != nil {
			return Schedule{}, err
		}
		if err = s.Store.SaveSchedule(ctx, v, now); err != nil {
			return Schedule{}, err
		}
	}
	return s.Store.ReadSchedule(ctx, p.OrganizationID, project)
}

func (s *Scheduler) record(ctx context.Context, v Schedule, request, action string) error {
	id, err := s.Registry.newID()
	if err != nil {
		return err
	}
	return s.Registry.audit.Record(ctx, audit.Event{ID: id, OrganizationID: v.Organization, ProjectID: v.Project, ActorID: v.Actor, RequestID: request, ResourceType: "registry_cleanup_schedule", ResourceID: v.Project, Action: "internal_registry.schedule." + action, CreatedAt: s.Registry.now().UTC()})
}

func (s *Scheduler) execute(ctx context.Context, v *Schedule, token string) error {
	role, err := s.Resolve(ctx, v.Organization, v.Project, v.Actor)
	if err != nil {
		return err
	}
	p := security.Principal{OrganizationID: v.Organization, UserID: v.Actor, Role: role, SessionID: token}
	if err = p.Require(security.PermissionRegistryWrite); err != nil {
		return err
	}
	if err = s.record(ctx, *v, token, "started"); err != nil {
		return err
	}
	req := CleanupRequest{Keep: v.Keep, Days: v.Days}
	plan, err := s.Registry.Cleanup(ctx, p, v.Project, req, token, s.Client)
	if err != nil {
		return err
	}
	// Candidates are newest first. Keep the batch within the manual API limit.
	for i := len(plan) - 1; i >= 0 && len(req.EventIDs) < 20; i-- {
		if plan[i].Status == "eligible" {
			req.EventIDs = append(req.EventIDs, plan[i].EventID)
		}
	}
	if len(req.EventIDs) == 0 {
		return nil
	}
	results, err := s.Registry.Cleanup(ctx, p, v.Project, req, token, s.Client)
	for _, item := range results {
		if item.Status == "deleted" {
			v.Deleted++
		} else {
			v.Failed++
		}
	}
	return err
}

func (s *Scheduler) ProcessOne(ctx context.Context) (bool, error) {
	token, err := s.Registry.newID()
	if err != nil {
		return false, err
	}
	v, ok, err := s.Store.ClaimDue(ctx, s.Registry.now().UTC(), token)
	if err != nil || !ok {
		return false, err
	}
	v.Deleted, v.Failed = 0, 0
	run, cancel := context.WithTimeout(ctx, 5*time.Minute)
	err = s.execute(run, &v, token)
	cancel()
	v.Last = s.Registry.now().UTC()
	v.Next = v.NextRun(v.Last)
	v.Result = "succeeded"
	if err != nil || v.Failed > 0 {
		v.Result = "failed"
	}
	if errors.Is(err, security.ErrForbidden) || errors.Is(err, security.ErrUnauthenticated) {
		v.Result = "unauthorized"
		v.Enabled = false
		v.Next = time.Time{}
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	return true, errors.Join(err, s.Store.Complete(finish, v, token), s.record(finish, v, token, v.Result))
}

func (s *Scheduler) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		for i := 0; i < 32 && ctx.Err() == nil; i++ {
			op, cancel := context.WithTimeout(ctx, 5*time.Minute)
			ok, err := s.ProcessOne(op)
			cancel()
			if err != nil && ctx.Err() == nil {
				s.OnError(err)
			}
			if !ok {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
