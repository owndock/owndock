package service

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/gofrs/flock"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/shared/security"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type recoveryItem struct {
	Node    string `json:"node,omitempty"`
	ID      string `json:"id"`
	Source  string `json:"source"`
	Engine  string `json:"engine"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	Expires int64  `json:"expires"`
	Target  int64  `json:"target"`
	State   string `json:"state"`
}
type recoveryCatalog struct {
	Renewable     bool             `json:"renewable,omitempty"`
	RetentionDays []int            `json:"retention_days,omitempty"`
	Windows       []recoveryItem   `json:"windows"`
	Instances     []recoveryItem   `json:"instances"`
	Errors        map[string]int64 `json:"errors"`
}
type databaseSource struct {
	Continuous bool `json:"continuous"`

	Container string `json:"container"`
	Database  string `json:"database"`
	User      string `json:"user"`
	Hour      int    `json:"hour"`
	Days      int    `json:"days"`
	Version   int    `json:"version"`

	Engine    string `json:"engine"`
	Scheduled bool   `json:"scheduled"`
}
type opsJob struct {
	Node       string `json:"node,omitempty"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	Finished   int64  `json:"finished,omitempty"`
	Days       int    `json:"days,omitempty"`
	Source     string `json:"source,omitempty"`
	Engine     string `json:"engine,omitempty"`

	Action   string `json:"action"`
	Snapshot string `json:"snapshot"`
	State    string `json:"state"`
	Size     int64  `json:"size"`
	Started  int64  `json:"started"`
	Records  int64  `json:"records"`
	Actor    string `json:"actor"`
}
type placementStatus struct {
	Name    string `json:"name"`
	Port    int    `json:"port"`
	Desired int    `json:"desired"`
	Local   bool   `json:"local"`
	Aliyun  bool   `json:"aliyun"`
	State   string `json:"state"`
	Updated int64  `json:"updated"`
}
type trafficStatus struct {
	Drained []string `json:"drained,omitempty"`
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Port    int      `json:"port"`
	Local   bool     `json:"local"`
	Aliyun  bool     `json:"aliyun"`
	Standby bool     `json:"standby"`
	Percent int      `json:"percent"`
	Updated int64    `json:"updated"`
}
type hostCapacity struct {
	CPU     int64 `json:"cpu_milli"`
	Memory  int64 `json:"memory_bytes"`
	Disk    int64 `json:"disk_bytes"`
	Updated int64 `json:"updated"`
	Online  bool  `json:"online"`
}
type releaseEntry struct {
	At      string `json:"at"`
	Action  string `json:"action"`
	Server  string `json:"server"`
	Worker  string `json:"worker,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}
type upgradeStatus struct {
	State   string `json:"state"`
	Digest  string `json:"digest"`
	Updated int64  `json:"updated"`
}
type opsStatus struct {
	Upgrade            *upgradeStatus            `json:"upgrade,omitempty"`
	Drills             []opsJob                  `json:"drills,omitempty"`
	Recovery           *recoveryCatalog          `json:"recovery,omitempty"`
	Pairs              *pairCatalog              `json:"pairs,omitempty"`
	Releases           []releaseEntry            `json:"releases,omitempty"`
	Settings           *opsSettings              `json:"settings,omitempty"`
	Applied            int                       `json:"applied_version,omitempty"`
	Archive            *archiveReport            `json:"archive,omitempty"`
	History            []opsEvent                `json:"history,omitempty"`
	HistoryUnavailable bool                      `json:"history_unavailable,omitempty"`
	Tasks              []backgroundTask          `json:"tasks"`
	Plan               string                    `json:"migration_plan,omitempty"`
	Source             string                    `json:"migration_source,omitempty"`
	Moving             bool                      `json:"moving"`
	Moves              []moveTask                `json:"migrations,omitempty"`
	Capacity           map[string]hostCapacity   `json:"capacity,omitempty"`
	Traffic            []trafficStatus           `json:"traffic,omitempty"`
	Placement          *placementStatus          `json:"placement,omitempty"`
	Disks              map[string]int            `json:"disks"`
	Updated            int64                     `json:"updated"`
	Next               int64                     `json:"next_backup"`
	Probes             map[string]int            `json:"probes"`
	Pending            int                       `json:"pending"`
	Delivered          int                       `json:"delivered"`
	Databases          map[string]databaseSource `json:"databases,omitempty"`
	Jobs               []opsJob                  `json:"jobs"`
}

var snapshotID = regexp.MustCompile("^[0-9a-f]{64}$")

func (s *HTTP) opsCenter(w http.ResponseWriter, r *http.Request) {
	p, ok := security.PrincipalFromContext(r.Context())
	if !ok || p.Role != security.RoleOwner || p.OrganizationID == "" || p.OrganizationID != opsOwner(os.Getenv("OWNDOCK_OPS_DIR")) {
		httpx.ErrorRequest(w, r, 403, "forbidden")
		return
	}
	dir := os.Getenv("OWNDOCK_OPS_DIR")
	unavailable := func() { httpx.ErrorRequest(w, r, 503, "ops_unavailable") }
	if !filepath.IsAbs(dir) {
		unavailable()
		return
	}
	if r.Method == http.MethodPost {
		lock := flock.New(filepath.Join(dir, ".ops-write.lock"))
		locked, err := lock.TryLockContext(r.Context(), 20*time.Millisecond)
		if err != nil || !locked {
			unavailable()
			return
		}
		defer lock.Unlock()
	}
	raw, err := os.ReadFile(filepath.Join(dir, "status.json"))
	var status opsStatus
	if err != nil || json.Unmarshal(raw, &status) != nil || status.Updated == 0 {
		unavailable()
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, "placement-status.json")); err == nil {
		var v placementStatus
		if json.Unmarshal(b, &v) == nil && v.Name != "" {
			status.Placement = &v
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "ci-status-*.json"))
	for _, file := range files {
		var v struct {
			trafficStatus
			Org string `json:"organization_id"`
		}
		b, e := os.ReadFile(file)
		if e == nil && json.Unmarshal(b, &v) == nil && v.Org == p.OrganizationID && regexp.MustCompile("^[a-f0-9]{20}$").MatchString(v.Key) && filepath.Base(file) == "ci-status-"+v.Key+".json" {
			status.Traffic = append(status.Traffic, v.trafficStatus)
		}
	}
	var report struct {
		Org   string                  `json:"organization_id"`
		Hosts map[string]hostCapacity `json:"hosts"`
	}
	if b, e := os.ReadFile(filepath.Join(dir, "capacity-status.json")); e == nil && json.Unmarshal(b, &report) == nil && report.Org == p.OrganizationID {
		status.Capacity = report.Hosts
		for id, h := range report.Hosts {
			age := time.Now().Unix() - h.Updated
			if age < 0 || age > 30 || !h.Online {
				delete(status.Capacity, id)
			}
		}
	}
	status.Pairs = readPairs(dir, p.OrganizationID)
	status.Settings, err = settingsFor(dir)
	if err != nil {
		unavailable()
		return
	}
	loadMoves(dir, p.OrganizationID, &status)
	loadTasks(dir, p.OrganizationID, &status)
	w.Header().Set("Cache-Control", "no-store")
	history := historyFile(dir, p.OrganizationID)
	if r.Method == http.MethodGet {
		if status.Settings != nil {
			if lines, e := os.ReadFile(filepath.Join(dir, "releases")); e == nil {
				for _, line := range strings.Split(string(lines), "\n") {
					fields := strings.Fields(line)
					if len(fields) != 3 && len(fields) != 5 {
						continue
					}
					item := releaseEntry{At: fields[0], Action: fields[1], Server: fields[2]}
					if len(fields) == 5 {
						item.Worker, item.Gateway = fields[3], fields[4]
					}
					status.Releases = append(status.Releases, item)
				}
			}
		}
		status.Archive = verifiedArchive(dir, p.OrganizationID)
		status.History, err = readHistory(history)
		status.HistoryUnavailable = err != nil
		if r.URL.Query().Get("history") != "extended" && len(status.History) > 200 {
			status.History = status.History[:200]
		}
		httpx.JSON(w, 200, status)
		return
	}
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, 405, "method_not_allowed")
		return
	}
	if time.Since(time.Unix(status.Updated, 0)) > 90*time.Second {
		unavailable()
		return
	}
	var req struct {
		RetentionDays int             `json:"retention_days"`
		Target        int64           `json:"target"`
		Plan          *databaseSource `json:"plan"`
		Pair          *pairRule       `json:"pair"`
		Settings      *opsSettings    `json:"settings"`
		Percent       *int            `json:"percent"`
		Name          string          `json:"name"`
		Count         *int            `json:"count"`
		Action        string          `json:"action"`
		Snapshot      string          `json:"snapshot"`
	}
	if !httpx.DecodeRequest(w, r, &req) {
		return
	}
	if req.RetentionDays != 0 && ((req.Action != "db_replay" && req.Action != "db_renew") || status.Recovery == nil || !slices.Contains(status.Recovery.RetentionDays, req.RetentionDays) || !slices.Contains([]int{1, 7, 14, 30}, req.RetentionDays)) {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	if (req.Plan != nil) != (req.Action == "db_plan") {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	if req.Action != "configure" && req.Settings != nil {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	event := opsEvent{At: time.Now().UnixMilli(), Actor: p.UserID, Request: httpx.RequestIDFromContext(r.Context()), Action: req.Action}
	if (req.Pair != nil) != (req.Action == "pair") {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	switch req.Action {
	case "pair":
		event.Target = req.Pair.Key
	case "configure":
		if status.Settings == nil || req.Settings == nil || !req.Settings.valid() || req.Name != "" || req.Snapshot != "" || req.Percent != nil || req.Count != nil {
			httpx.ErrorRequest(w, r, 422, "invalid_request")
			return
		}
		event.Before = &status.Settings.Version
		event.Target = "settings"
	case "api_upgrade":
		if status.Upgrade == nil || status.Upgrade.State != "ready" || !snapshotID.MatchString(req.Snapshot) || req.Snapshot != status.Upgrade.Digest {
			httpx.ErrorRequest(w, r, 422, "invalid_request")
			return
		}
		event.Target = req.Snapshot
	case "db_renew", "db_replay", "db_start", "db_stop", "db_delete":
		event.Target = req.Name + "@" + req.Snapshot
	case "db_plan":
		event.Target = req.Name
	case "db_backup", "db_restore":
		event.Target = req.Name
		if req.Action == "db_restore" && snapshotID.MatchString(req.Snapshot) {
			event.Target += "@" + req.Snapshot
		}
	case "backup":
	case "restore":
		if snapshotID.MatchString(req.Snapshot) {
			event.Target = req.Snapshot
		}
	case "traffic":
		for _, v := range status.Traffic {
			if v.Key == req.Name {
				event.Target = v.Name
				event.Before = &v.Percent
				event.After = req.Percent
			}
		}
	case "placement":
		if status.Placement != nil && status.Placement.Name == req.Name {
			event.Target = req.Name
			event.Before = &status.Placement.Desired
			event.After = req.Count
		}
	case "migrate":
		if req.Name == status.Plan {
			event.Target = req.Name
		}
	case "cancel":
		for _, v := range status.Tasks {
			if v.ID == req.Name {
				event.Target = v.ID
			}
		}
	default:
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	save := func() {
		if err := recordEvent(history, event); err != nil {
			log.Printf("ops audit write failed request=%q action=%s actor=%q accepted=%t: %v", event.Request, event.Action, event.Actor, event.Accepted, err)
		}
	}
	defer func() {
		if !event.Accepted {
			save()
		}
	}()
	accepted := func() { event.Accepted = true; save(); httpx.JSON(w, 202, map[string]bool{"accepted": true}) }
	if req.Action == "pair" {
		switch savePair(dir, p.OrganizationID, *req.Pair) {
		case 202:
			accepted()
		case 409:
			httpx.ErrorRequest(w, r, 409, "version_conflict")
		case 422:
			httpx.ErrorRequest(w, r, 422, "invalid_request")
		default:
			unavailable()
		}
		return
	}
	if req.Action == "configure" {
		if req.Settings.Version != status.Settings.Version {
			httpx.ErrorRequest(w, r, 409, "version_conflict")
			return
		}
		req.Settings.Version++
		event.After = &req.Settings.Version
		if saveSettings(dir, *req.Settings) != nil {
			unavailable()
			return
		}
		accepted()
		return
	}
	if req.Action == "cancel" {
		if req.Percent != nil || req.Count != nil || req.Snapshot != "" || !cancelQueued(dir, p.OrganizationID, req.Name, p.UserID) {
			httpx.ErrorRequest(w, r, 409, "ops_busy")
			return
		}
		accepted()
		return
	}
	if req.Action == "migrate" {
		if req.Name == "" || req.Name != status.Plan || req.Snapshot != "" || req.Count != nil || req.Percent != nil {
			httpx.ErrorRequest(w, r, 422, "invalid_request")
			return
		}
		if status.Moving || enqueueMove(dir, req.Name, p.OrganizationID, p.UserID) != nil {
			httpx.ErrorRequest(w, r, 409, "ops_busy")
			return
		}
		accepted()
		return
	}
	if req.Action == "traffic" {
		if req.Percent != nil && *req.Percent >= 0 && *req.Percent <= 100 && req.Count == nil && req.Snapshot == "" {
			for _, v := range status.Traffic {
				if v.Key != req.Name || time.Since(time.Unix(v.Updated, 0)) > 20*time.Second {
					continue
				}
				if (*req.Percent == 0 && !v.Aliyun) || (*req.Percent == 100 && !v.Local) {
					break
				}
				f, e := os.CreateTemp(dir, ".traffic-*")
				if e != nil {
					unavailable()
					return
				}
				defer os.Remove(f.Name())
				e = json.NewEncoder(f).Encode(map[string]any{"percent": *req.Percent, "actor": p.UserID, "updated": time.Now().Unix()})
				if f.Close() != nil || e != nil || os.Rename(f.Name(), filepath.Join(dir, "ci-weight-"+v.Key+".json")) != nil {
					unavailable()
					return
				}
				accepted()
				return
			}
		}
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	if req.Percent != nil {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	if req.Action == "placement" {
		if status.Placement == nil || time.Since(time.Unix(status.Placement.Updated, 0)) > 90*time.Second {
			unavailable()
			return
		}
		if req.Snapshot != "" || req.Name != status.Placement.Name || req.Count == nil || *req.Count < 0 || *req.Count > 2 {
			httpx.ErrorRequest(w, r, 422, "invalid_request")
			return
		}
		f, err := os.CreateTemp(dir, ".placement-*")
		if err != nil {
			unavailable()
			return
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(map[string]any{"name": req.Name, "count": *req.Count, "actor": p.UserID, "updated": time.Now().Unix()})
		if f.Close() != nil || err != nil || os.Rename(f.Name(), filepath.Join(dir, "placement-policy.json")) != nil {
			unavailable()
			return
		}
		accepted()
		return
	}
	recovering := req.Action == "db_renew" || req.Action == "db_replay" || req.Action == "db_stop" || req.Action == "db_start" || req.Action == "db_delete"
	native := recovering || req.Action == "db_plan" || req.Action == "db_backup" || req.Action == "db_restore"
	_, registered := status.Databases[req.Name]
	if native && (!registered && !recovering && req.Plan == nil || !regexp.MustCompile("^[a-z][a-z0-9-]{0,47}$").MatchString(req.Name)) || !native && req.Name != "" || req.Count != nil || req.Percent != nil {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	valid := req.Action == "api_upgrade" || (req.Action == "backup" || req.Action == "db_backup") && req.Snapshot == ""
	if req.Target != 0 && req.Action != "db_replay" && req.Action != "db_renew" {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	if recovering && status.Recovery != nil && regexp.MustCompile("^[0-9a-f]{32}$").MatchString(req.Snapshot) {
		rows := status.Recovery.Instances
		if req.Action == "db_replay" {
			rows = status.Recovery.Windows
		}
		for _, row := range rows {
			if row.Source != req.Name || row.ID != req.Snapshot || row.Expires <= time.Now().Unix() {
				continue
			}
			switch req.Action {
			case "db_replay":
				valid = req.Target >= row.Start && req.Target <= row.End && len(status.Recovery.Instances) < 3
			case "db_renew":
				valid = status.Recovery.Renewable && req.RetentionDays > 0 && row.Expires == req.Target && (row.State == "running" || row.State == "exited")
			case "db_start":
				valid = row.State == "exited"
			case "db_stop":
				valid = row.State == "running"
			case "db_delete":
				valid = true
			}
		}
	}
	if v := req.Plan; v != nil {
		old := status.Databases[req.Name]
		ident := regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_]{0,62}$")
		valid = req.Snapshot == "" && v.Version == old.Version && v.Hour >= 0 && v.Hour < 24 && v.Days >= 1 && v.Days <= 90 &&
			(v.Engine == "mysql" || v.Engine == "postgres" || v.Engine == "mongo") && ident.MatchString(v.Database) && ident.MatchString(v.User) &&
			v.Container != "od-cloud-db" && regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$").MatchString(v.Container) &&
			(!registered || (old.Engine == v.Engine && old.Container == v.Container && old.User == v.User && old.Database == v.Database))
	}
	busy := func() { httpx.ErrorRequest(w, r, 409, "ops_busy") }
	for _, job := range status.Jobs {
		if job.State == "running" {
			busy()
			return
		}
		days := job.Days
		if days == 0 {
			days = 14
		}
		if ((req.Action == "restore" && job.Action == "backup") || (req.Action == "db_restore" && job.Action == "db_backup" && job.Source == req.Name && job.Engine == status.Databases[req.Name].Engine && job.Started > time.Now().Add(-time.Duration(days)*24*time.Hour).Unix())) && job.State == "ok" && job.Snapshot == req.Snapshot && snapshotID.MatchString(req.Snapshot) {
			valid = true
		}
	}
	if !valid {
		httpx.ErrorRequest(w, r, 422, "invalid_request")
		return
	}
	f, err := os.CreateTemp(dir, ".request-*")
	if err != nil {
		unavailable()
		return
	}
	defer os.Remove(f.Name())
	var token [16]byte
	if _, err = rand.Read(token[:]); err != nil {
		f.Close()
		unavailable()
		return
	}
	err = json.NewEncoder(f).Encode(map[string]any{"retention_days": req.RetentionDays, "target": req.Target, "plan": req.Plan, "id": hex.EncodeToString(token[:]), "organization_id": p.OrganizationID, "action": req.Action, "name": req.Name, "snapshot": req.Snapshot, "actor": p.UserID})
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		unavailable()
		return
	}
	if err = publishRequest(dir, f.Name()); os.IsExist(err) {
		busy()
		return
	} else if err != nil {
		unavailable()
		return
	}
	accepted()
}

// Keep no-overwrite semantics and persist the directory entry before acknowledging.
func publishRequest(dir, path string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = os.Link(path, filepath.Join(dir, "request.json")); err != nil {
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	return d.Sync()
}
