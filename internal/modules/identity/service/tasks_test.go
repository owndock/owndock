package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackgroundTasks(t *testing.T) {
	dir := t.TempDir()
	for f, v := range map[string]string{
		"migration-request.json": `{"id":"foreign","organization_id":"other","name":"hidden"}`,
		"request.json":           `{"action":"backup"}`,
		"placement-policy.json":  `{"name":"demo","count":2,"updated":15}`,
		"ci-weight-abc.json":     `{"percent":75,"updated":13}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := opsStatus{Jobs: []opsJob{{Started: 3, Actor: "timer", Action: "backup", State: "ok"}}, Moves: []moveTask{{ID: "move", Time: 10, State: "copying", Completed: 1, Total: 2}}, Placement: &placementStatus{Name: "demo", State: "degraded", Local: true, Desired: 2, Updated: 16}, Traffic: []trafficStatus{{Key: "abc", Percent: 50, Updated: 16}}}
	loadTasks(dir, "org", &s)
	if len(s.Tasks) != 5 || s.Tasks[0].State != "queued" || s.Tasks[1].State != "degraded" || s.Tasks[2].State != "running" || s.Tasks[3].Completed != 1 || !s.Tasks[4].Scheduled {
		t.Fatalf("%+v", s.Tasks)
	}
}

func TestCancelOnlyUnclaimedMatchingTask(t *testing.T) {
	dir := t.TempDir()
	id := "1234567890abcdef1234567890abcdef"
	file := filepath.Join(dir, "request.json")
	if err := os.WriteFile(file, []byte(`{"id":"`+id+`","organization_id":"a","action":"backup"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if cancelQueued(dir, "b", id, "actor") {
		t.Fatal("foreign request")
	}
	running := filepath.Join(dir, "backup-running.json")
	if err := os.Rename(file, running); err != nil {
		t.Fatal(err)
	}
	if cancelQueued(dir, "a", id, "actor") {
		t.Fatal("canceled running task")
	}
	if err := os.Rename(running, file); err != nil {
		t.Fatal(err)
	}
	if !cancelQueued(dir, "a", id, "actor") || cancelQueued(dir, "a", id, "actor") {
		t.Fatal("cancel not exclusive")
	}
	var status opsStatus
	loadTasks(dir, "a", &status)
	if len(status.Tasks) != 1 || status.Tasks[0].State != "cancelled" {
		t.Fatalf("%+v", status.Tasks)
	}
}
