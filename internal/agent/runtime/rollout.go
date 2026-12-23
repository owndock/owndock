package agentruntime

import (
	"context"
	"fmt"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/rollout"
	"net"
	"slices"
	"time"
)

type caddyPolicy struct {
	Policy  string `json:"policy"`
	Weights []int  `json:"weights"`
}
type caddyBalancing struct {
	SelectionPolicy caddyPolicy `json:"selection_policy"`
}

type trafficStage struct {
	stable agentprotocol.IngressCommand
	weight int
}

// Unchanged routes keep their original destinations. Only the public
// handler is split. The private health handler always targets the candidate.
func (s trafficStage) configure(next agentprotocol.IngressCommand, routes []caddyRoute) error {
	old := s.stable
	if old.Validate() != nil || next.Strategy == "" || old.HostRevision >= next.HostRevision || len(old.Routes) != len(next.Routes) ||
		!(s.weight == 0 || next.Strategy == rollout.Canary && (s.weight < 100 && slices.Contains(next.Rollout.Weights(next.Strategy), s.weight))) {
		return ErrIngressConfiguration
	}
	for i, candidate := range next.Routes {
		prior := old.Routes[i]
		if !slices.Contains(next.ProbeRouteIDs, candidate.RouteID) {
			if prior != candidate {
				return ErrIngressConfiguration
			}
			continue
		}
		if prior.RouteID != candidate.RouteID || prior.Hostname != candidate.Hostname || prior.RuntimeTargetID != candidate.RuntimeTargetID ||
			prior.TLSMode != candidate.TLSMode || prior.DeploymentID == candidate.DeploymentID || prior.CutoverSequence >= candidate.CutoverSequence {
			return ErrIngressConfiguration
		}
		handler := &routes[2*i+1].Handle[0]
		stable := caddyUpstream{Dial: net.JoinHostPort(prior.BackendAlias, fmt.Sprint(prior.BackendPort))}
		if s.weight == 0 {
			handler.Upstreams = []caddyUpstream{stable}
		} else {
			handler.Upstreams = append(handler.Upstreams, stable)
			handler.LoadBalancing = &caddyBalancing{SelectionPolicy: caddyPolicy{Policy: "weighted_round_robin", Weights: splitWeights(s.weight)}}
		}
	}
	return nil
}

type progressiveGateway interface {
	StageTraffic(context.Context, agentprotocol.IngressCommand, agentprotocol.IngressCommand) error
	ObserveCandidate(context.Context, agentprotocol.IngressCommand) error
}

func (g *CaddyGateway) StageTraffic(ctx context.Context, old, next agentprotocol.IngressCommand) error {
	steps := []int{0}
	if next.Stage > 0 {
		weights := next.Rollout.Weights(next.Strategy)
		if next.Stage != weights[0] {
			steps = nil
		}
		if next.Stage < 100 {
			steps = append(steps, next.Stage)
		}
	} else if next.Strategy == rollout.Canary {
		steps = append(steps, 10, 50)
	}
	for _, weight := range steps {
		data, id, err := buildTrafficConfig(g.adminSocket, next, &trafficStage{old, weight})
		if err != nil {
			return err
		}
		if _, err = g.loadConfig(ctx, next, data, id); err != nil {
			return err
		}
		probe := next
		if weight == 0 {
			probe.Rollout.Seconds = 0
		}
		if err = g.observeWindow(ctx, next, probe.Rollout.Seconds); err != nil {
			return err
		}
	}
	return nil
}

func (g *CaddyGateway) ObserveCandidate(ctx context.Context, c agentprotocol.IngressCommand) error {
	return g.observeWindow(ctx, c, c.Rollout.Seconds)
}
func (g *CaddyGateway) observeWindow(ctx context.Context, c agentprotocol.IngressCommand, seconds int) error {
	deadline := time.Now().Add(time.Duration(max(4, seconds)) * time.Second)
	for i := 0; ; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ErrIngressGatewayUnavailable
			case <-time.After(min(2*time.Second, time.Until(deadline))):
			}
		}
		if err := g.Probe(ctx, c); err != nil {
			return err
		}
		if i >= 2 && !time.Now().Before(deadline) {
			return nil
		}
	}
}
func splitWeights(n int) []int {
	a, b := n, 100
	for b != 0 {
		a, b = b, a%b
	}
	return []int{n / a, (100 - n) / a}
}
