package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type backgroundTask struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	State     string `json:"state"`
	Target    string `json:"target"`
	Updated   int64  `json:"updated"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
	Scheduled bool   `json:"scheduled"`
	Snapshot  string `json:"snapshot,omitempty"`
	Source    string `json:"source,omitempty"`
}

func loadTasks(dir, org string, s *opsStatus) {
	tasks := make([]backgroundTask, 0, len(s.Jobs)+len(s.Moves))
	for _, j := range s.Jobs {
		tasks = append(tasks, backgroundTask{ID: fmt.Sprintf("%s-%d", j.Action, j.Started), Kind: j.Action, State: j.State, Target: j.Source, Updated: j.Started, Scheduled: j.Actor == "timer", Snapshot: j.Snapshot})
	}
	for _, m := range s.Moves {
		tasks = append(tasks, backgroundTask{ID: m.ID, Kind: "migrate", State: m.State, Target: m.Name, Source: m.Src, Updated: int64(m.Time), Completed: m.Completed, Total: m.Total})
	}
	files := []string{"request.json", "migration-request.json", "migration-running.json", "backup-running.json"}
	cancelled, _ := filepath.Glob(filepath.Join(dir, "cancelled-*.json"))
	for _, f := range cancelled {
		files = append(files, filepath.Base(f))
	}
	for _, file := range files {
		path := filepath.Join(dir, file)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		var q struct {
			ID       string `json:"id"`
			Action   string `json:"action"`
			Org      string `json:"organization_id"`
			Name     string `json:"name"`
			Snapshot string `json:"snapshot"`
		}
		if json.Unmarshal(raw, &q) != nil {
			continue
		}
		if q.Org != "" && q.Org != org {
			continue
		}
		state := "queued"
		if strings.HasPrefix(file, "cancelled-") {
			state = "cancelled"
		}
		if strings.HasSuffix(file, "-running.json") {
			state = "running"
		}
		if strings.HasPrefix(file, "migration-") || (state == "cancelled" && q.Action == "") {
			if q.Org != org {
				continue
			}
			q.Action = "migrate"
			if _, err := os.Stat(filepath.Join(dir, "migration-"+q.ID+".jsonl")); err == nil {
				continue
			}
		} else if q.Action != "backup" && q.Action != "restore" && q.Action != "db_backup" && q.Action != "db_restore" && q.Action != "db_plan" {
			continue
		}
		tasks = append(tasks, backgroundTask{ID: q.ID, Kind: q.Action, State: state, Target: q.Name, Updated: st.ModTime().Unix(), Snapshot: q.Snapshot})
	}
	for _, route := range s.Traffic {
		var policy struct {
			Percent int   `json:"percent"`
			Updated int64 `json:"updated"`
		}
		b, err := os.ReadFile(filepath.Join(dir, "ci-weight-"+route.Key+".json"))
		if err != nil || json.Unmarshal(b, &policy) != nil {
			continue
		}
		state := "running"
		if route.Updated >= policy.Updated && route.Percent == policy.Percent {
			state = "ok"
		}
		tasks = append(tasks, backgroundTask{ID: "traffic-" + route.Key, Kind: "traffic", Target: route.Name, State: state, Completed: route.Percent, Total: policy.Percent, Updated: policy.Updated})
	}
	if v := s.Placement; v != nil {
		var policy struct {
			Name    string `json:"name"`
			Count   int    `json:"count"`
			Updated int64  `json:"updated"`
		}
		b, err := os.ReadFile(filepath.Join(dir, "placement-policy.json"))
		if err == nil && json.Unmarshal(b, &policy) == nil && policy.Name == v.Name {
			ready := 0
			if v.Local {
				ready++
			}
			if v.Aliyun {
				ready++
			}
			state := "running"
			if v.Updated >= policy.Updated && ready == policy.Count && v.Desired == policy.Count {
				state = "ok"
			} else if v.State == "degraded" {
				state = "degraded"
			}
			tasks = append(tasks, backgroundTask{ID: "placement-" + v.Name, Kind: "placement", Target: v.Name, State: state, Completed: ready, Total: policy.Count, Updated: policy.Updated})
		}
	}
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].Updated > tasks[j].Updated })
	s.Tasks = tasks
}

// Serialize cancellation and submission. The worker atomically renames a
// request before executing it, so only a still queued request can be canceled.
func cancelQueued(dir, org, id, actor string) bool {
	if !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(id) {
		return false
	}
	for _, name := range []string{"request.json", "migration-request.json"} {
		path := filepath.Join(dir, name)
		b, e := os.ReadFile(path)
		var q struct {
			ID  string `json:"id"`
			Org string `json:"organization_id"`
		}
		if e != nil || json.Unmarshal(b, &q) != nil || q.ID != id || q.Org != org {
			continue
		}
		archive := filepath.Join(dir, "cancelled-"+id+".json")
		if os.Rename(path, archive) != nil {
			return false
		}
		_ = os.WriteFile(archive+".actor", []byte(actor), 0600)
		return true
	}
	return false
}
