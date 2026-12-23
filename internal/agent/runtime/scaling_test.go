package agentruntime

import (
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"testing"
	"time"
)

func TestCPUScaleWindows(t *testing.T) {
	var s cpuSample
	policy := agentprotocol.CPUScale{Min: 350, Max: 450}
	now := time.Now()
	var used uint64
	sample := func(load, quota int64) int64 {
		now = now.Add(15 * time.Second)
		used += uint64(load) * 15000000
		return s.next("active", now, used, quota, policy)
	}
	for i := 0; i < 3; i++ {
		if sample(390, 400) != 400 {
			t.Fatal("early scale")
		}
	}
	if sample(390, 400) != 450 {
		t.Fatal("scale up bound")
	}
	s.changed = now
	for i := 0; i < 12; i++ {
		if sample(10, 450) != 450 {
			t.Fatalf("early scale down %d", i)
		}
	}
	if sample(10, 450) != 350 {
		t.Fatal("scale down bound")
	}
	if s.next("new", now, 0, 400, policy) != 400 || s.streak != 0 {
		t.Fatal("replacement inherited load")
	}
}
