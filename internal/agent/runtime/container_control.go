package agentruntime

import (
	"context"
	"github.com/moby/moby/client"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"strings"
)

type controlEngine interface {
	ContainerStop(context.Context, string, client.ContainerStopOptions) (client.ContainerStopResult, error)
	ContainerRestart(context.Context, string, client.ContainerRestartOptions) (client.ContainerRestartResult, error)
}

func (e *DockerExecutor) controlContainer(ctx context.Context, x agentprotocol.ContainerControl, results ...*agentprotocol.AgentCommandResult) bool {
	engine, err := e.newDeploymentEngine(e.socketPath)
	if err != nil {
		return false
	}
	defer engine.Close()
	if x.Name != "" && x.RuntimeID == "" {
		return changeResource(ctx, engine, x)
	}
	ctl, ok := engine.(controlEngine)
	if !ok {
		return false
	}
	r, err := engine.ContainerInspect(ctx, x.RuntimeID, client.ContainerInspectOptions{})
	if err != nil || r.Container.ID != x.RuntimeID || r.Container.Config == nil {
		return false
	}
	l := r.Container.Config.Labels
	name, err := runtimeidentity.ContainerName(x.ProjectID, l[applicationLabel], l[environmentLabel], x.RuntimeTargetID)
	if err != nil || name != strings.TrimPrefix(r.Container.Name, "/") || l[organizationLabel] != x.OrganizationID || l[projectLabel] != x.ProjectID || l[managedHostLabel] != x.ManagedHostID || l[runtimeTargetLabel] != x.RuntimeTargetID || l[deploymentLabel] != x.DeploymentID {
		return false
	}
	if x.Task != nil {
		if len(results) != 1 {
			return false
		}
		if x.Action == "replicas" || x.Action == "autoscale" || x.Action == "inspect" || x.Action == "limits" {
			e.scaling.mu.Lock()
			defer e.scaling.mu.Unlock()
			key := strings.TrimPrefix(r.Container.Name, "/")
			old := e.scaling.rules[key].Task
			if x.Action == "replicas" {
				if !x.Task.Valid(x.Action) || e.ingress == nil || old != nil && old.Scale != nil {
					return false
				}
				if x.Task.Replicas != nil {
					if !canReplicate(r.Container) || !e.routeReplicas(ctx, l[deploymentLabel], nil, true, false) {
						return false
					}
				} else if old != nil {
					if !e.routeReplicas(ctx, l[deploymentLabel], nil, false, false) || !removeCopies(ctx, engine, key, x, 1) {
						return false
					}
				}
				if !e.scaling.configure(key, x) {
					return false
				}
				x.Action = "inspect"
				x.Task = &agentprotocol.ContainerTask{}
			}
			if x.Action == "autoscale" {
				if old != nil && old.Replicas != nil {
					return false
				}
				if !x.Task.Valid(x.Action) || r.Container.HostConfig == nil || (x.Task.Scale != nil && r.Container.HostConfig.NanoCPUs < 10000000) || !e.scaling.configure(key, x) {
					return false
				}
				x.Action = "inspect"
				x.Task = &agentprotocol.ContainerTask{}
			}
			if x.Action == "limits" && old != nil && old.Replicas != nil {
				return false
			}
			if x.Action == "limits" && e.scaling.rules[key].Task != nil && r.Container.HostConfig != nil && x.Task.CPU != r.Container.HostConfig.NanoCPUs/1000000 {
				return false
			}
			view, ok := workspace(ctx, engine, x, r, &e.transfers)
			if ok {
				if t := e.scaling.rules[key].Task; t != nil {
					view.Scale = t.Scale
					view.Replicas = t.Replicas
					if t.Replicas != nil {
						view.Ready = e.scaling.ready[key]
					}
				}
				results[0].View = view
			}
			return ok
		}
		view, ok := workspace(ctx, engine, x, r, &e.transfers)
		if ok {
			results[0].View = view
		}
		return ok
	}
	if x.Name != "" {
		return changeResource(ctx, engine, x)
	}
	if x.Action == "stop" || x.Action == "restart" {
		e.scaling.mu.Lock()
		defer e.scaling.mu.Unlock()
		if rule := e.scaling.rules[name].Task; rule != nil && rule.Replicas != nil {
			if !e.routeReplicas(ctx, x.DeploymentID, nil, false, false) || !removeCopies(ctx, engine, name, x, 1) {
				return false
			}
		}
	}
	switch x.Action {
	case "start":
		_, err = engine.ContainerStart(ctx, x.RuntimeID, client.ContainerStartOptions{})
	case "stop":
		_, err = ctl.ContainerStop(ctx, x.RuntimeID, client.ContainerStopOptions{})
	case "restart":
		_, err = ctl.ContainerRestart(ctx, x.RuntimeID, client.ContainerRestartOptions{})
	default:
		return false
	}
	return err == nil
}
