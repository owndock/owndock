package biz

import (
	"strings"
	"testing"
)

func TestPipelineValidationAndSnapshot(t *testing.T) {
	for _, bad := range []Pipeline{{Checks: []string{"test", "test"}}, {Checks: []string{"test"}, Target: "test"}, {Target: "../bad"}, {Checks: []string{"run command"}}, {Args: map[string]string{"HTTP_PROXY": "a"}}, {Args: map[string]string{"APP_MODE": strings.Repeat("x", 129)}}} {
		if bad.Valid() {
			t.Fatalf("accepted %#v", bad)
		}
	}
	c := BuildConfiguration{Pipeline: Pipeline{Checks: []string{"test"}, Args: map[string]string{"APP_MODE": "ci"}}}
	snapshot := c.Snapshot()
	c.Pipeline.Checks[0] = "other"
	c.Pipeline.Args["APP_MODE"] = "other"
	if snapshot.Pipeline.Checks[0] != "test" || snapshot.Pipeline.Args["APP_MODE"] != "ci" {
		t.Fatal("mutable pipeline snapshot")
	}
}

func TestPipelineRules(t *testing.T) {
	p := Pipeline{Checks: []string{"lint", "test", "docs"}, Rules: map[string]CheckRule{"test": {Parallel: true, When: "branch", Retries: 2}}}
	if !p.Valid() {
		t.Fatal("valid pair rejected")
	}
	for key, rule := range map[string]CheckRule{"lint": {Parallel: true}, "unknown": {}, "test": {Retries: 3}} {
		q := p.Clone()
		q.Rules[key] = rule
		if q.Valid() || !p.Valid() {
			t.Fatal("invalid rule or shallow clone", key)
		}
	}
	for _, rule := range []CheckRule{{When: "expr"}, {Retries: -1}} {
		q := p.Clone()
		q.Rules["test"] = rule
		if q.Valid() {
			t.Fatal(rule)
		}
	}
}

func TestPipelineFilters(t *testing.T) {
	r := CheckRule{When: "branch", Include: "qa/*,main", Exclude: "qa/private/*", Sources: "manual,webhook"}
	for ref, want := range map[string]bool{"refs/heads/qa/a/b": true, "refs/heads/main": true, "refs/heads/qa/private/a": false, "refs/tags/main": false, "refs/heads/domain": false} {
		if r.Matches(ref, BuildTriggerSourceManual) != want || r.Matches(ref, BuildTriggerSourceSchedule) {
			t.Fatal(ref)
		}
	}
	for _, rule := range []CheckRule{{Sources: "unknown"}, {Include: "a,,b"}, {Exclude: "[a]"}} {
		if rule.validFilters() {
			t.Fatal(rule)
		}
	}
}
