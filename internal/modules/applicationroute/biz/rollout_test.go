package biz

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/shared/rollout"
	"slices"
	"testing"
	"time"
)

type gateFixture struct {
	cutoverGatewayStub
	stages []int
	fail   int
}

func (f *gateFixture) Prepare(ctx context.Context, d HostDesiredConfig) (GatewayObservation, error) {
	f.stages = append(f.stages, d.Stage)
	return f.cutoverGatewayStub.Prepare(ctx, d)
}
func (f *gateFixture) CheckRollout(_ context.Context, org, host, deployment string, hosts []string, _ time.Time, _ rollout.Policy) error {
	if org != "organization-1" || host != "host-1" || !slices.Equal(hosts, []string{"shop"}) {
		return errors.New("wrong scope")
	}
	if f.fail == len(f.stages) {
		return errors.New("over threshold")
	}
	return nil
}
func TestGateStopsPromotionAndRestores(t *testing.T) {
	for _, fail := range []int{0, 1, 2, 3} {
		req := validCutoverRequest()
		req.Strategy = rollout.Canary
		req.Rollout = rollout.Policy{Seconds: 45, Steps: "7,35", Minimum: 10, ErrorBPS: 100}
		d := HostDesiredConfig{HostRevision: 2, ManagedHostID: req.ManagedHostID, Strategy: req.Strategy, Rollout: req.Rollout, ProbeRouteIDs: []string{"route"}, Routes: []GatewayRoute{{RouteID: "route", Hostname: "shop", DeploymentID: req.DeploymentID, RuntimeTargetID: req.RuntimeTargetID}}}
		store := &cutoverStoreStub{transaction: CutoverTransaction{Request: req, Desired: d}}
		g := &gateFixture{fail: fail}
		c, _ := NewCutoverCoordinator(store, g)
		c.WithRolloutMetrics(g)
		err := c.Prepare(t.Context(), req.DeploymentID)
		want := []int{7, 35, 100}
		if fail != 0 {
			want = want[:fail]
			if !errors.Is(err, ErrGatewayBackendUnhealthy) || g.abortCalls != 1 {
				t.Fatal(fail, err)
			}
		} else if err != nil || g.abortCalls != 0 {
			t.Fatal(err)
		}
		if !slices.Equal(g.stages, want) {
			t.Fatal(g.stages)
		}
	}
}
