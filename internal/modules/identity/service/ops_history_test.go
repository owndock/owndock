package service

import (
	"os"
	"testing"
)

func TestOpsHistory(t *testing.T) {
	dir := t.TempDir()
	path := historyFile(dir, "one")
	for i := range 1002 {
		if err := recordEvent(path, opsEvent{At: int64(i), Accepted: i%2 == 0}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := readHistory(path)
	if err != nil || len(rows) != 1000 || rows[0].At != 1001 || rows[999].At != 2 || !rows[1].Accepted {
		t.Fatal("incorrect retention/order")
	}
	if rows, err = readHistory(historyFile(dir, "two")); err != nil || len(rows) > 0 {
		t.Fatal("org isolation")
	}
	if err = os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if recordEvent(path, opsEvent{}) == nil {
		t.Fatal("overwrote corrupt history")
	}
}

func TestMoveSteps(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"mine": `{"state":"validating","organization_id":"one","time":1}
{"state":"copying","completed":1,"total":2,"time":2}
{"state":`,
		"mixed": `{"state":"validating","organization_id":"two","time":3}
{"state":"active","organization_id":"one","time":4}`,
	} {
		if err := os.WriteFile(dir+"/migration-"+name+".jsonl", []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var status opsStatus
	loadMoves(dir, "one", &status)
	if len(status.Moves) != 1 || len(status.Moves[0].Steps) != 2 || status.Moves[0].Steps[1].Completed != 1 {
		t.Fatalf("unexpected steps %+v", status.Moves)
	}
}
