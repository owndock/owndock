package agentruntime

import (
	"context"
	"errors"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"testing"
)

func rolloutCommand(t *testing.T, n uint64, id, strategy string) agentprotocol.IngressCommand {
	t.Helper()
	r := ingressRoute("shop", 1, id, n)
	r.TLSMode = agentprotocol.IngressTLSDisabled
	cmd := ingressCommand(t, n, []agentprotocol.IngressRoute{r})
	cmd.ProbeRouteIDs = []string{"shop"}
	cmd.Strategy = strategy
	cmd.ConfigDigest, _ = cmd.DesiredDigest()
	if cmd.Validate() != nil {
		t.Fatal("bad command")
	}
	return cmd
}
func TestTrafficStages(t *testing.T) {
	old := rolloutCommand(t, 1, "stable", "")
	next := rolloutCommand(t, 2, "candidate", "canary")
	seen := map[string]bool{}
	for _, w := range []int{0, 10, 50, 100} {
		var stage *trafficStage
		if w != 100 {
			stage = &trafficStage{old, w}
		}
		_, id, err := buildTrafficConfig(DefaultCaddyAdminSocket, next, stage)
		if err != nil || seen[id] {
			t.Fatal(w, err)
		}
		seen[id] = true
	}
	next.Strategy = "blue_green"
	next.ConfigDigest, _ = next.DesiredDigest()
	if _, _, err := buildTrafficConfig(DefaultCaddyAdminSocket, next, &trafficStage{old, 10}); err == nil {
		t.Fatal("blue-green traffic split")
	}
	next.Routes[0].Hostname = "other.example.com"
	next.ConfigDigest, _ = next.DesiredDigest()
	if _, _, err := buildTrafficConfig(DefaultCaddyAdminSocket, next, &trafficStage{old, 0}); err == nil {
		t.Fatal("unrelated route")
	}
}

type rolloutStub struct {
	ingressGatewayStub
	active    string
	failStage bool
}

func (g *rolloutStub) Apply(ctx context.Context, c agentprotocol.IngressCommand) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	g.active = c.ConfigDigest
	return g.active, nil
}
func (g *rolloutStub) StageTraffic(_ context.Context, _, _ agentprotocol.IngressCommand) error {
	g.active = "split"
	if g.failStage {
		return ErrIngressBackendUnhealthy
	}
	return nil
}
func (g *rolloutStub) ObserveCandidate(context.Context, agentprotocol.IngressCommand) error {
	return ErrIngressBackendUnhealthy
}
func TestRolloutRestoresLastCommitted(t *testing.T) {
	for _, strategy := range []string{"blue_green", "canary"} {
		for _, failStage := range []bool{true, false} {
			dir := restrictedTempDirectory(t)
			store, err := NewFileIngressFenceStore(dir, 4)
			if err != nil {
				t.Fatal(err)
			}
			g := &rolloutStub{failStage: failStage}
			e, _ := NewIngressExecutor(store, g)
			old := rolloutCommand(t, 1, "stable", "")
			next := rolloutCommand(t, 2, "candidate", strategy)
			if _, err = e.Prepare(t.Context(), next); err == nil || g.active != "" {
				t.Fatal("missing stable accepted")
			}
			if _, err = e.Prepare(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			if _, err = e.Commit(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			if _, err = e.Prepare(t.Context(), next); !errors.Is(err, ErrIngressBackendUnhealthy) || g.active != old.ConfigDigest {
				t.Fatal("rollback failed", err)
			}
			if _, err = e.Commit(t.Context(), next); err == nil {
				t.Fatal("promoted failed rollout")
			}
			reloaded, err := NewFileIngressFenceStore(dir, 4)
			if err != nil {
				t.Fatal(err)
			}
			if c, ok := reloaded.Committed(); !ok || c.ConfigDigest != old.ConfigDigest {
				t.Fatal("lost stable")
			}
		}
	}
}
