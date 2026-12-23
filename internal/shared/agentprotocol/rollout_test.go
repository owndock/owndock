package agentprotocol

import "testing"

func TestRolloutWireAndDigest(t *testing.T) {
	alias, _ := DeploymentBackendAlias("deploy-2")
	c := IngressCommand{Strategy: "canary", HostRevision: 2, ProbeRouteIDs: []string{"route-1"}, Routes: []IngressRoute{{RouteID: "route-1", Revision: 1, DeploymentID: "deploy-2", CutoverSequence: 2, RuntimeTargetID: "target-1", Hostname: "test.example.org", BackendAlias: alias, BackendPort: 8080, TLSMode: IngressTLSDisabled}}}
	c.Rollout.Seconds = 60
	c.Rollout.Minimum = 5
	c.Rollout.ErrorBPS = 100
	before, _ := c.DesiredDigest()
	c.Rollout.Watch = true
	c.ConfigDigest, _ = c.DesiredDigest()
	if before == c.ConfigDigest {
		t.Fatal("watch flag missing from digest")
	}
	doc := NewCommandDocument(AgentCommand{Ingress: &c})
	got := doc.Domain().Ingress
	if got == nil || got.Strategy != "canary" || got.Validate() != nil {
		t.Fatal("strategy not preserved")
	}
	for _, s := range []string{"", "blue_green", "unknown"} {
		got.Strategy = s
		if got.Validate() == nil {
			t.Fatal("changed strategy accepted", s)
		}
	}
}
