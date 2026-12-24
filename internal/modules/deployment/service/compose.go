package service

import (
	"github.com/owndock/owndock/internal/modules/deployment/biz"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

type composeStep struct {
	Environment string                   `json:"environment_id,omitempty"`
	Application string                   `json:"application_id"`
	Release     string                   `json:"release_id"`
	Bindings    runtimeidentity.Bindings `json:"bindings,omitzero"`
}
type composePlan struct {
	Environment string        `json:"environment_id"`
	Target      string        `json:"runtime_target_id"`
	Volumes     []string      `json:"create_volumes,omitempty"`
	Networks    []string      `json:"create_networks,omitempty"`
	Steps       []composeStep `json:"steps"`
}

func (c composePlan) domain() biz.ComposePlan {
	p := biz.ComposePlan{Environment: c.Environment, Target: c.Target, Volumes: c.Volumes, Networks: c.Networks}
	for _, step := range c.Steps {
		p.Steps = append(p.Steps, biz.ComposeStep(step))
	}
	return p
}
func composeResponse(j biz.ComposeJob) map[string]any {
	p := composePlan{Environment: j.Plan.Environment, Target: j.Plan.Target, Volumes: j.Plan.Volumes, Networks: j.Plan.Networks}
	for _, step := range j.Plan.Steps {
		p.Steps = append(p.Steps, composeStep(step))
	}
	return map[string]any{"id": j.ID, "action": j.Action, "parent": j.Parent, "failure": j.Failure, "can_rollback": j.CanUndo(), "can_retry": j.Status == "failed" && len(j.Baseline) == len(j.Plan.Steps), "plan": p, "started": j.Started, "status": j.Status, "completed": j.Completed, "deployments": j.Deployments}
}
