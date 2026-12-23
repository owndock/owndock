package data

import (
	"context"
	managed "github.com/owndock/owndock/internal/modules/managedhost/biz"
	"github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"strings"
)

type AgentControl struct {
	dispatcher managed.AgentCommandDispatcher
	newID      func() (string, error)
}

func NewAgentControl(d managed.AgentCommandDispatcher, id func() (string, error)) *AgentControl {
	return &AgentControl{d, id}
}
func (a *AgentControl) Supports(r biz.Resource) bool {
	d, ok := a.dispatcher.(interface{ SupportsContainerControl(string) bool })
	return ok && !strings.Contains(r.Name, "-replica-") && !strings.Contains(r.Name, "-previous-") && !strings.Contains(r.Name, "-candidate-") && d.SupportsContainerControl(r.ManagedHostID)
}
func (a *AgentControl) Change(ctx context.Context, r biz.Resource, action string) error {
	return a.Resource(ctx, r, action, "")
}
func (a *AgentControl) Resource(ctx context.Context, r biz.Resource, action, name string) error {
	_, err := a.Workspace(ctx, r, action, name, nil)
	return err
}
func (a *AgentControl) Workspace(ctx context.Context, r biz.Resource, action, name string, t *agentprotocol.ContainerTask) (*agentprotocol.ContainerView, error) {
	if !a.Supports(r) {
		return nil, biz.ErrViewUnavailable
	}
	id, err := a.newID()
	if err != nil {
		return nil, biz.ErrViewUnavailable
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, biz.ErrViewUnavailable
	}
	res, err := a.dispatcher.Dispatch(ctx, r.ManagedHostID, agentprotocol.AgentCommand{ID: id, Deadline: deadline, Kind: agentprotocol.AgentCommandContainerControl, Control: &agentprotocol.ContainerControl{OrganizationID: r.OrganizationID, ProjectID: r.ProjectID, ManagedHostID: r.ManagedHostID, RuntimeTargetID: r.RuntimeTargetID, DeploymentID: r.DeploymentID, RuntimeID: r.RuntimeID, Action: action, Name: name, Task: t}})
	if err != nil || res.Status != agentprotocol.AgentCommandSucceeded {
		return nil, biz.ErrViewUnavailable
	}
	return res.View, nil
}
