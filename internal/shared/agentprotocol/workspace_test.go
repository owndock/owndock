package agentprotocol

import (
	"strings"
	"testing"
)

func TestFileAndLimitConstraints(t *testing.T) {
	for _, test := range []struct {
		a  string
		t  ContainerTask
		ok bool
	}{
		{"write", ContainerTask{Mount: "/mnt/data", File: "config.txt", Text: "demo"}, true},
		{"read", ContainerTask{Mount: "/etc", File: "file"}, false},
		{"write", ContainerTask{Mount: "/data", File: "../file"}, false},
		{"write", ContainerTask{Mount: "/data", File: "file", Text: strings.Repeat("a", 8193)}, false},
		{"limits", ContainerTask{CPU: 500, Memory: 256}, true},
		{"limits", ContainerTask{CPU: 500, Memory: 1}, false},
	} {
		if test.t.Valid(test.a) != test.ok {
			t.Fatalf("invalid validation for %s", test.a)
		}
	}
}
func TestWorkspaceBounds(t *testing.T) {
	for _, bad := range []string{"/root", "..", "nested/..", "one//two", "./file", "test/", "a/b/c/d/e/f/g/h/i"} {
		if (ContainerTask{Mount: "/data", Dir: bad}).Valid("files") {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"***", "AA==\n", strings.Repeat("AAAA", 10923)} {
		if (ContainerTask{Mount: "/data", File: "raw", Data: bad}).Valid("upload") {
			t.Fatal("invalid upload")
		}
	}
	for _, bad := range []CPUScale{{Min: 0, Max: 100}, {Min: 300, Max: 300}, {Min: 500, Max: 100}, {Min: 10, Max: 64001}} {
		if (ContainerTask{Scale: &bad}).Valid("autoscale") {
			t.Fatal("invalid scale")
		}
	}
}

func TestReplicaAndPartValidation(t *testing.T) {
	for _, b := range []Replicas{{0, 1}, {2, 1}, {1, 9}} {
		if (ContainerTask{Replicas: &b}).Valid("replicas") {
			t.Fatal(b)
		}
	}
	tsk := ContainerTask{Transfer: &Transfer{ID: strings.Repeat("1", 32), Size: 3}, Mount: "/data", File: "a.bin", Data: "YWJj"}
	if !tsk.Valid("put_part") || tsk.Valid("get_part") {
		t.Fatal("invalid direction")
	}
	tsk.Transfer.Size = MaxTransfer + 1
	if tsk.Valid("put_part") {
		t.Fatal("oversize")
	}
	tsk.Transfer.Size = 3
	tsk.Transfer.Offset = -1
	if tsk.Valid("put_part") {
		t.Fatal("negative position")
	}
}
