package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPairVersionScopeAndSafety(t *testing.T) {
	dir := t.TempDir()
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	c := pairCatalog{Organization: "org", Updated: time.Now().Unix(), Items: []pairCandidate{{Key: a, Safe: true}, {Key: b}}}
	write := func() {
		raw, _ := json.Marshal(c)
		if err := os.WriteFile(filepath.Join(dir, "pair-catalog.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	r := pairRule{Key: a, Listen: 20800, Port: 8080, Enabled: true, Spare: true, Health: "/"}
	check := func(expected int) {
		t.Helper()
		if got := savePair(dir, "org", r); got != expected {
			t.Fatalf("got %d want %d", got, expected)
		}
	}
	if readPairs(dir, "another") != nil {
		t.Fatal("cross-org catalog")
	}
	check(202)
	check(409)
	r.Key = b
	check(422)
	r.Spare = false
	check(409)
	r.Listen = 20803
	check(202)
	r.Version = 1
	r.Listen = 20806
	check(409)
	r.Key = strings.Repeat("c", 32)
	check(422)
	r.Key = a
	if err := os.WriteFile(filepath.Join(dir, "pair-rules.json"), []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	check(503)
	c.Updated -= 60
	write()
	check(503)
}

func TestDynamicPortBounds(t *testing.T) {
	for port, want := range map[int]bool{20800: true, 20809: true, 20801: false, 20992: false, 20993: false, 21000: true, 21063: true, 21064: false, 65535: false} {
		if validPairPort(port) != want {
			t.Errorf("unexpected port policy %d", port)
		}
	}
}
