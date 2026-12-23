package biz

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"regexp"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

type TargetLookup interface {
	ProjectExists(context.Context, string, string) (bool, error)
	RuntimeTargetExecution(context.Context, string, string) (runtimeaccess.Connection, error)
}

func (u *ViewUseCase) WithTargets(t TargetLookup) *ViewUseCase { u.targets = t; return u }

type ContainerController interface {
	Supports(Resource) bool
	Change(context.Context, Resource, string) error
}

var runtimeIDPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func (u *ViewUseCase) WithController(c ContainerController) *ViewUseCase { u.controller = c; return u }
func (u *ViewUseCase) CanControl(r Resource) bool {
	return u.controller != nil && r.Kind == KindContainer && r.Managed && r.DeploymentID != "" && runtimeIDPattern.MatchString(r.RuntimeID) && u.controller.Supports(r)
}
func (u *ViewUseCase) ChangeContainer(ctx context.Context, p security.Principal, project, target, id, action, requestID string) error {
	return u.ChangeResource(ctx, p, project, target, id, action, "", requestID)
}
func (u *ViewUseCase) ChangeResource(ctx context.Context, p security.Principal, project, target, id, action, name, requestID string) error {
	if err := p.Require(security.PermissionRuntimeTargetWrite); err != nil {
		return err
	}
	if !validID(project) || !validID(target) {
		return ErrInvalidViewQuery
	}
	host := ""
	if name != "" {
		if !runtimeidentity.ValidResourceAction(action, name, id != "") || u.targets == nil || u.controller == nil {
			return ErrInvalidViewQuery
		}
		exists, err := u.targets.ProjectExists(ctx, p.OrganizationID, project)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		conn, err := u.targets.RuntimeTargetExecution(ctx, project, target)
		if err != nil || conn.Mode != runtimeaccess.ModeAgent || conn.ManagedHostID == "" {
			return ErrNotFound
		}
		host = conn.ManagedHostID
		if id == "" {
			return u.applyControl(ctx, p, Resource{OrganizationID: p.OrganizationID, ProjectID: project, RuntimeTargetID: target, ManagedHostID: conn.ManagedHostID}, action, name, requestID)
		}
	} else if action != "start" && action != "stop" && action != "restart" {
		return ErrInvalidViewQuery
	}
	if !runtimeIDPattern.MatchString(id) {
		return ErrInvalidViewQuery
	}
	return u.withContainer(ctx, p, project, target, id, host, func(r Resource) error { return u.applyControl(ctx, p, r, action, name, requestID) })
}
func (u *ViewUseCase) withContainer(ctx context.Context, p security.Principal, project, target, id, host string, apply func(Resource) error) error {
	q := ViewQuery{RuntimeTargetID: target, Kind: KindContainer, Limit: MaximumPageSize}
	for {
		page, err := u.repository.ListProject(ctx, p.OrganizationID, project, q)
		if err != nil {
			return err
		}
		for _, state := range page.Items {
			r := state.Resource
			if (host != "" && r.ManagedHostID != host) || r.RuntimeID != id || r.ProjectID != project || r.OrganizationID != p.OrganizationID || r.RuntimeTargetID != target || state.Presence != PresencePresent || !u.CanControl(r) {
				continue
			}
			return apply(r)
		}
		if page.NextCursor == "" || page.NextCursor == q.Cursor {
			return ErrNotFound
		}
		q.Cursor = page.NextCursor
	}
}

func (u *ViewUseCase) applyControl(ctx context.Context, p security.Principal, r Resource, action, name, requestID string) error {
	kind, verb, id := "container", action, r.RuntimeID
	if name != "" {
		kind, verb, _ = strings.Cut(action, "_")
		id = runtimeidentity.ResourceName(r.OrganizationID, r.ProjectID, r.ManagedHostID, r.RuntimeTargetID, name)
	}
	record := func(c context.Context, suffix string) error {
		return u.record(c, p, r.ProjectID, kind+"."+verb+"."+suffix, kind, id, requestID)
	}
	if err := record(ctx, "requested"); err != nil {
		return err
	}
	command, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var err error
	if name == "" {
		err = u.controller.Change(command, r, action)
	} else if c, ok := u.controller.(interface {
		Resource(context.Context, Resource, string, string) error
	}); ok {
		err = c.Resource(command, r, action, name)
	} else {
		err = ErrViewUnavailable
	}
	result := "succeeded"
	if err != nil {
		result = "failed"
	}
	auditCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer done()
	if e := record(auditCtx, result); e != nil {
		return e
	}
	return err
}

func (u *ViewUseCase) Workspace(ctx context.Context, p security.Principal, project, target, id, action, requestID string, t agentprotocol.ContainerTask) (*agentprotocol.ContainerView, error) {
	if err := p.Require(security.PermissionRuntimeTargetWrite); err != nil {
		return nil, err
	}
	var payload []byte
	if t.Transfer != nil {
		v := *t.Transfer
		if action == "put_part" {
			data, err := base64.StdEncoding.Strict().DecodeString(t.Data)
			if err != nil || len(data) > 512<<10 || int64(len(data)) != min(512<<10, v.Size-v.Offset) {
				return nil, ErrInvalidViewQuery
			}
			payload = data
			t.Data = base64.StdEncoding.EncodeToString(data[:min(32768, len(data))])
		}
		if !t.Valid(action) {
			return nil, ErrInvalidViewQuery
		}
		v.ID = fmt.Sprintf("%x", sha256.Sum256([]byte(p.OrganizationID+"\x00"+p.SessionID+"\x00"+v.ID)))[:32]
		t.Transfer = &v
	}
	if !validID(project) || !validID(target) || !runtimeIDPattern.MatchString(id) || !t.Valid(action) {
		return nil, ErrInvalidViewQuery
	}
	var view *agentprotocol.ContainerView
	err := u.withContainer(ctx, p, project, target, id, "", func(r Resource) error {
		ctl, ok := u.controller.(interface {
			Workspace(context.Context, Resource, string, string, *agentprotocol.ContainerTask) (*agentprotocol.ContainerView, error)
		})
		if !ok {
			return ErrViewUnavailable
		}
		record := func(suffix string) error {
			if t.Transfer != nil && suffix == "requested" && t.Transfer.Offset != 0 && action != "cancel_part" {
				return nil
			}
			return u.record(ctx, p, project, "container."+action+"."+suffix, "container", id, requestID)
		}
		if err := record("requested"); err != nil {
			return err
		}
		command, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var received []byte
		for {
			result, err := ctl.Workspace(command, r, action, "", &t)
			if err != nil || result == nil {
				_ = record("failed")
				return ErrViewUnavailable
			}
			view = result
			v := t.Transfer
			if v == nil || action == "cancel_part" {
				break
			}
			if action == "get_part" && v.Offset == 0 {
				v.Size = view.Size
			}
			n := min(int64(32768), v.Size-v.Offset)
			if view.Size != v.Size || n < 0 {
				_ = record("failed")
				return ErrViewUnavailable
			}
			if action == "get_part" {
				chunk, err := base64.StdEncoding.Strict().DecodeString(view.Data)
				if err != nil || int64(len(chunk)) != n {
					_ = record("failed")
					return ErrViewUnavailable
				}
				received = append(received, chunk...)
			} else {
				payload = payload[n:]
			}
			v.Offset += n
			if v.Offset == v.Size || len(received) == 512<<10 || action == "put_part" && len(payload) == 0 {
				if action == "get_part" {
					view.Data = base64.StdEncoding.EncodeToString(received)
				}
				if v.Offset < v.Size {
					return nil
				}
				break
			}
			if action == "put_part" {
				t.Data = base64.StdEncoding.EncodeToString(payload[:min(32768, len(payload))])
			}
		}
		return record("succeeded")
	})
	return view, err
}
