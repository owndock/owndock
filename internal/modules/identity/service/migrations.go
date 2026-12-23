package service

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

type moveStep struct {
	State     string  `json:"state"`
	Time      float64 `json:"time"`
	Completed int     `json:"completed"`
	Total     int     `json:"total"`
}

type moveTask struct {
	Steps     []moveStep `json:"steps,omitempty"`
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Src       string     `json:"src"`
	Org       string     `json:"organization_id"`
	State     string     `json:"state"`
	Time      float64    `json:"time"`
	Total     int        `json:"total"`
	Completed int        `json:"completed"`
}

func loadMoves(dir, org string, s *opsStatus) {
	b, err := os.ReadFile(filepath.Join(dir, "migration-plan.json"))
	var plan moveTask
	if err == nil && json.Unmarshal(b, &plan) == nil && plan.Org == org && plan.Name != "" {
		s.Plan = plan.Name
		s.Source = plan.Src
	}
	for _, n := range []string{"migration-request.json", "migration-running.json"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			s.Moving = true
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "migration-*.jsonl"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var task moveTask
		var steps []moveStep
		for _, line := range bytes.Split(raw, []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			next := task
			if json.Unmarshal(line, &next) != nil {
				break
			}
			if next.Org != "" && next.Org != org {
				task = moveTask{}
				break
			}
			task = next
			if task.Org == org && task.State != "" && task.Time > 0 {
				steps = append(steps, moveStep{State: task.State, Time: task.Time, Completed: task.Completed, Total: task.Total})
				if len(steps) > 64 {
					steps = steps[1:]
				}
			}
		}
		if task.Org == org && task.State != "" {
			task.Steps = steps
			task.ID = filepath.Base(file)
			s.Moves = append(s.Moves, task)
		}
	}
	sort.Slice(s.Moves, func(i, j int) bool { return s.Moves[i].Time > s.Moves[j].Time })
	if len(s.Moves) > 30 {
		s.Moves = s.Moves[:30]
	}
}
func enqueueMove(dir, name, org, actor string) error {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".move-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(map[string]string{"id": hex.EncodeToString(token[:]), "organization_id": org, "actor": actor, "name": name})
	if e := f.Close(); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), filepath.Join(dir, "migration-request.json"))
}
