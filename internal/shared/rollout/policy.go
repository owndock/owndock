package rollout

import (
	"errors"
	"strconv"
	"strings"
)

// Policy is copied by value through build snapshots, deployment retries and
// fenced cutovers. Empty fields retain the original private-probe behavior.
type Policy struct {
	Watch    bool   `json:"watch,omitempty" bson:"watch,omitempty"`
	Steps    string `json:"steps,omitempty" bson:"steps,omitempty"`
	Seconds  int    `json:"seconds,omitempty" bson:"seconds,omitempty"`
	ErrorBPS int    `json:"error_bps,omitempty" bson:"error_bps,omitempty"`
	P95MS    int    `json:"p95_ms,omitempty" bson:"p95_ms,omitempty"`
	Minimum  int    `json:"minimum,omitempty" bson:"minimum,omitempty"`
}

func (p Policy) Monitored() bool { return p.ErrorBPS != 0 || p.P95MS != 0 }
func (p Policy) Weights(strategy string) []int {
	if strategy != Canary {
		return []int{100}
	}
	if p.Steps == "" {
		return []int{10, 50, 100}
	}
	parts := strings.Split(p.Steps, ",")
	if len(parts) > 5 {
		return nil
	}
	out := make([]int, 0, len(parts)+1)
	last := 0
	for _, v := range parts {
		n, err := strconv.Atoi(v)
		if err != nil || n <= last || n >= 100 || strconv.Itoa(n) != v {
			return nil
		}
		out = append(out, n)
		last = n
	}
	return append(out, 100)
}
func (p Policy) Valid(strategy string) bool {
	if !Valid(strategy) {
		return false
	}
	if p == (Policy{}) {
		return true
	}
	if strategy == "" || strategy != Canary && p.Steps != "" || len(p.Steps) > 14 {
		return false
	}
	weights := p.Weights(strategy)
	if len(weights) == 0 || p.Seconds < 0 || p.Seconds > 180 || p.Seconds != 0 && p.Seconds < 4 || len(weights)*p.Seconds > 360 {
		return false
	}
	if !p.Monitored() {
		return !p.Watch && p.Minimum == 0
	}
	return p.ErrorBPS >= 0 && p.ErrorBPS <= 10000 && p.P95MS >= 0 && p.P95MS <= 60000 && p.Seconds >= 45 && p.Minimum >= 1 && p.Minimum <= 1000000
}

var (
	ErrRolloutSamples = errors.New("rollout has insufficient fresh ingress samples")
	ErrRolloutErrors  = errors.New("rollout exceeds HTTP 5xx threshold")
	ErrRolloutLatency = errors.New("rollout exceeds P95 latency threshold")
)
