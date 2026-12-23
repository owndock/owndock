package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	contract "github.com/owndock/owndock/internal/shared/productionevidence"
)

func TestPrivatePlan(t *testing.T) {
	for _, mode := range []string{"baseline", "adjacent"} {
		dir := filepath.Join(t.TempDir(), "inputs")
		if err := initPlan(dir, mode); err != nil {
			t.Fatal(err)
		}
		if initPlan(dir, mode) == nil {
			t.Fatal("overwrote plan")
		}
		b, e := os.ReadFile(filepath.Join(dir, "release_upgrade_rollback", "checks.json"))
		if e != nil || strings.Contains(string(b), "baseline_install") != (mode == "baseline") {
			t.Fatal("wrong profile", e)
		}
		run := func() error { return phases(dir, "1.0.0", strings.Repeat("a", 40)) }
		if run() == nil {
			t.Fatal("accepted missing evidence")
		}
		for _, name := range contract.RequiredPhases() {
			if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(`{"phase":"`+name+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := run(); err != nil {
			t.Fatal(err)
		}
		if run() == nil {
			t.Fatal("overwrote phases")
		}
	}
}
