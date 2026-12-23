package rollout

import (
	"slices"
	"testing"
)

func TestPolicy(t *testing.T) {
	p := Policy{Steps: "7,23,64", Seconds: 60, ErrorBPS: 150, P95MS: 250, Minimum: 20}
	if !p.Valid(Canary) || p.Valid(BlueGreen) || p.Valid("") || !slices.Equal(p.Weights(Canary), []int{7, 23, 64, 100}) {
		t.Fatal(p)
	}
	for _, bad := range []Policy{{Watch: true}, {Steps: "0"}, {Steps: "-1"}, {Steps: "01"}, {Steps: "5,5"}, {Steps: "50,10"}, {Steps: "100"}, {Steps: "1,2,3,4,5,6"}, {Seconds: 1}, {Seconds: 44, ErrorBPS: 100, Minimum: 10}, {Seconds: 60, P95MS: 100}, {Seconds: 180, Steps: "10,20"}} {
		if bad.Valid(Canary) {
			t.Fatal(bad)
		}
	}
}
