package service

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type opsEvent struct {
	At       int64  `json:"at"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Request  string `json:"request"`
	Before   *int   `json:"before,omitempty"`
	After    *int   `json:"after,omitempty"`
	Accepted bool   `json:"accepted"`
}

func historyFile(dir, org string) string {
	return filepath.Join(dir, fmt.Sprintf("ops-history-%x.json", sha256.Sum256([]byte(org))))
}

func readHistory(path string) ([]opsEvent, error) {
	var rows []opsEvent
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// The shared directory lock serializes changes across API replicas. Readers see a complete snapshot even during a write.
func recordEvent(path string, event opsEvent) error {
	rows, err := readHistory(path)
	if err != nil {
		return err
	}
	if len(rows) >= 1000 {
		// Preserve evicted events before publishing the new recent window.
		journal, err := os.OpenFile(path+"."+time.Now().UTC().Format("2006-01")+".ndjson", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		for _, row := range rows[999:] {
			if err = json.NewEncoder(journal).Encode(row); err != nil {
				journal.Close()
				return err
			}
		}
		err = journal.Sync()
		if closeErr := journal.Close(); closeErr != nil {
			return closeErr
		}
		if err != nil {
			return err
		}
		rows = rows[:999]
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ops-history-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(append([]opsEvent{event}, rows...))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

type archiveReport struct {
	Sealed   string `json:"sealed_sha256,omitempty"`
	Org      string `json:"organization_id"`
	Count    int    `json:"count"`
	Verified int64  `json:"verified"`
	Snapshot string `json:"snapshot"`
	Digest   string `json:"sha256"`
}

func verifiedArchive(dir, org string) *archiveReport {
	path := filepath.Join(dir, "audit-archive", fmt.Sprintf("%x", sha256.Sum256([]byte(org))), "status.json")
	b, err := os.ReadFile(path)
	var report archiveReport
	if err != nil || json.Unmarshal(b, &report) != nil || report.Org != org || report.Count < 1 || report.Verified <= 0 || !snapshotID.MatchString(report.Snapshot) || !snapshotID.MatchString(report.Digest) {
		return nil
	}
	if !snapshotID.MatchString(report.Sealed) {
		report.Sealed = ""
	}
	return &report
}
