package biz

import (
	"context"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/shared/rollout"
)

type RolloutMetrics interface {
	CheckRollout(ctx context.Context, organizationID, managedHostID, deploymentID string, hosts []string, until time.Time, policy rollout.Policy) error
}

func (c *CutoverCoordinator) WithRolloutMetrics(m RolloutMetrics) { c.metrics = m }

func (c *CutoverCoordinator) prepareStages(ctx context.Context, t CutoverTransaction) (GatewayObservation, error) {
	d := t.Desired
	p := t.Request.Rollout
	if !p.Valid(t.Request.Strategy) || p != d.Rollout || d.Strategy != t.Request.Strategy {
		return GatewayObservation{}, ErrGatewayConfiguration
	}
	if p == (rollout.Policy{}) {
		return c.gateway.Prepare(ctx, d)
	}
	targets := map[string]string{}
	for _, route := range d.Routes {
		if route.DeploymentID == t.Request.DeploymentID && route.RuntimeTargetID == t.Request.RuntimeTargetID {
			targets[route.RouteID] = route.Hostname
		}
	}
	hosts := make([]string, 0, len(d.ProbeRouteIDs))
	for _, id := range d.ProbeRouteIDs {
		if targets[id] == "" {
			return GatewayObservation{}, ErrGatewayConfiguration
		}
		hosts = append(hosts, targets[id])
	}
	if p.Monitored() && c.metrics == nil {
		return GatewayObservation{}, rollout.ErrRolloutSamples
	}
	if len(hosts) == 0 {
		return GatewayObservation{}, ErrGatewayUnavailable
	}
	var final GatewayObservation
	for _, weight := range p.Weights(d.Strategy) {
		d.Stage = weight
		obs, err := c.gateway.Prepare(ctx, d)
		if err != nil {
			return GatewayObservation{}, err
		}
		if obs.HostRevision != d.HostRevision || obs.ConfigDigest == "" || final.ConfigDigest != "" && obs != final {
			return GatewayObservation{}, ErrGatewayFenceConflict
		}
		final = obs
		if p.Monitored() {
			if err = c.metrics.CheckRollout(ctx, t.Request.OrganizationID, t.Request.ManagedHostID, t.Request.DeploymentID, hosts, time.Now().UTC(), p); err != nil {
				return GatewayObservation{}, errors.Join(ErrGatewayBackendUnhealthy, err)
			}
		}
	}
	return final, nil
}
