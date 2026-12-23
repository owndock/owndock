package agentruntime

import (
	"bytes"
	"encoding/base64"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"os"
	"strings"
	"testing"
)

func TestAtomicFileParts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/original", []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	var p transferPool
	task := agentprotocol.ContainerTask{Mount: "/data", File: "original", Transfer: &agentprotocol.Transfer{ID: strings.Repeat("1", 32), Size: 65536}, Data: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32768))}
	x := agentprotocol.ContainerControl{Action: "put_part", RuntimeID: "one", Task: &task}
	call := func(want bool) {
		t.Helper()
		if !task.Valid(x.Action) || p.part(dir, x, &agentprotocol.ContainerView{}) != want {
			t.Fatal(x.Action)
		}
	}
	call(true)
	call(false)
	task.Transfer.Offset = 32768
	x.RuntimeID = "two"
	call(false)
	x.RuntimeID = "one"
	task.File = "other"
	call(false)
	task.File = "original"
	x.Action = "cancel_part"
	task.Data = ""
	call(true)
	files, _ := os.ReadDir(dir)
	data, _ := os.ReadFile(dir + "/original")
	if len(files) != 1 || string(data) != "original" {
		t.Fatal("partial upload visible")
	}
	if err := os.Symlink("/etc", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	x.Action = "get_part"
	task.Dir = "link"
	task.File = "hosts"
	task.Transfer.Offset = 0
	call(false)
}
func TestResumeAndFinalReplay(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	pool := new(transferPool)
	restart := func() {
		pool.shutdown()
		pool = new(transferPool)
		if err := pool.restore(state, "org", "host"); err != nil {
			t.Fatal(err)
		}
	}
	restart()
	defer func() { pool.shutdown() }()
	v := &agentprotocol.Transfer{ID: strings.Repeat("a", 32), Size: 17 * 32768, Resume: true}
	task := agentprotocol.ContainerTask{Mount: "/data", File: "resume.bin", Transfer: v}
	x := agentprotocol.ContainerControl{Action: "put_part", Task: &task, RuntimeID: "one"}
	for _, op := range []string{"put_part", "get_part"} {
		x.Action = op
		if op == "get_part" {
			v.ID = strings.Repeat("b", 32)
		}
		for _, index := range []int{0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16} {
			if index == 16 || index == 0 {
				restart()
			}
			v.Offset = int64(index) * 32768
			raw := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(index)}, 32768))
			task.Data = ""
			if op == "put_part" {
				task.Data = raw
			}
			out := agentprotocol.ContainerView{}
			if !pool.part(dir, x, &out) || op == "get_part" && out.Data != raw {
				t.Fatalf("%s %d", op, index)
			}
		}
	}
	if err := os.WriteFile(dir+"/resume.bin", []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if pool.part(dir, x, &agentprotocol.ContainerView{}) {
		t.Fatal("accepted replaced content")
	}
}

func TestRestartRejectsReplacedPartialFile(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	var p, q transferPool
	if err := p.restore(state, "org", "host"); err != nil {
		t.Fatal(err)
	}
	v := &agentprotocol.Transfer{ID: strings.Repeat("c", 32), Size: 65536, Resume: true}
	x := agentprotocol.ContainerControl{Action: "put_part", RuntimeID: "one", Task: &agentprotocol.ContainerTask{File: "file", Mount: "/data", Transfer: v, Data: base64.StdEncoding.EncodeToString(make([]byte, 32768))}}
	if !p.part(dir, x, &agentprotocol.ContainerView{}) {
		t.Fatal("first block")
	}
	name := dir + "/" + p.active[v.ID].temp
	p.shutdown()
	if err := os.Rename(name, name+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, make([]byte, 32768), 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.restore(state, "org", "host"); err != nil {
		t.Fatal(err)
	}
	defer q.shutdown()
	v.Offset = 32768
	if q.part(dir, x, &agentprotocol.ContainerView{}) {
		t.Fatal("accepted replacement")
	}
}
