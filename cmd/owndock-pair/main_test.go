package main

import (
	"strings"
	"testing"
)

func TestFailoverAndDrain(t *testing.T) {
	var p policy
	for i, v := range []bool{false, false, true, true, true, false} {
		if p.step(true, i >= 3) != v {
			t.Fatal(i)
		}
	}
	for i := 0; i < 4; i++ {
		if p.step(false, false) {
			t.Fatal("cannot schedule without primary")
		}
	}
}
func TestNeverRelayPeerBack(t *testing.T) {
	if len((state{Peer: "peer", Spare: "extra"}).destinations(true)) != 0 {
		t.Fatal("recursive forwarding")
	}
	s := state{Local: "self", Peer: "peer"}
	if len(s.destinations(false)) != 2 || len(s.destinations(true)) != 1 {
		t.Fatal("invalid routing")
	}
}
func TestPinnedConfig(t *testing.T) {
	key := strings.Repeat("a", 32)
	c := config{key, key, key, key, "sha256:" + key + key, "/", 8080}
	if !c.valid() {
		t.Fatal("valid config")
	}
	c.Image = "latest"
	if c.valid() {
		t.Fatal("tag accepted")
	}
}
