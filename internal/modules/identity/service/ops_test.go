package service

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

func TestOpsCenterIsolation(t *testing.T) {
	d := t.TempDir()
	t.Setenv("OWNDOCK_OPS_DIR", d)
	t.Setenv("OWNDOCK_OPS_ORG", "demo")
	snap := strings.Repeat("a", 64)
	write := func(updated int64) {
		status := opsStatus{Updated: updated, Databases: map[string]databaseSource{"sales": {Engine: "mysql"}, "other": {Engine: "mysql"}}, Jobs: []opsJob{{Action: "db_backup", Started: updated, State: "ok", Source: "sales", Engine: "mysql", Snapshot: strings.Repeat("d", 64)}, {State: "ok", Action: "backup", Snapshot: snap}}}
		b, _ := json.Marshal(status)
		if err := os.WriteFile(filepath.Join(d, "status.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now().Unix())
	check := func(org string, role security.Role, body string, want int) {
		method := "POST"
		if body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/api/v1/ops-center", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(security.WithPrincipal(r.Context(), security.Principal{UserID: "tester", SessionID: "sid", OrganizationID: org, Role: role}))
		w := httptest.NewRecorder()
		(&HTTP{}).opsCenter(w, r)
		if w.Code != want {
			t.Errorf("%s %s expected %d got %d %s", org, role, want, w.Code, w.Body.String())
		}
	}
	owner := security.RoleOwner
	if err := os.WriteFile(filepath.Join(d, "migration-plan.json"), []byte(`{"name":"fixture","organization_id":"demo","src":"local"}`), 0600); err != nil {
		t.Fatal(err)
	}
	move := `{"action":"migrate","name":"fixture"}`
	check("other", owner, move, 403)
	check("demo", security.RoleMaintainer, move, 403)
	check("demo", owner, `{"action":"migrate","name":"unapproved"}`, 422)
	check("demo", owner, move, 202)
	check("demo", owner, move, 409)
	key := "1234567890abcdef1234"
	if err := os.WriteFile(filepath.Join(d, "ci-status-"+key+".json"), []byte(fmt.Sprintf(`{"key":"%s","organization_id":"demo","updated":%d,"local":true}`, key, time.Now().Unix())), 0600); err != nil {
		t.Fatal(err)
	}
	traffic := `{"action":"traffic","name":"` + key + `","percent":75}`
	check("other", owner, traffic, 403)
	check("demo", security.RoleMaintainer, traffic, 403)
	check("demo", owner, strings.Replace(traffic, "75}", "101}", 1), 422)
	check("demo", owner, strings.Replace(traffic, "75}", "0}", 1), 422)
	check("demo", owner, traffic, 202)
	check("other", owner, "", 403)
	check("demo", security.RoleMaintainer, "", 403)
	check("demo", owner, "", 200)
	check("demo", owner, `{"action":"db_backup","name":"unknown"}`, 422)
	check("demo", security.RoleMaintainer, `{"action":"db_backup","name":"sales"}`, 403)
	check("demo", owner, `{"action":"db_restore","name":"other","snapshot":"`+strings.Repeat("d", 64)+`"}`, 422)
	check("demo", owner, `{"action":"db_restore","name":"sales","snapshot":"`+strings.Repeat("d", 64)+`"}`, 202)
	if err := os.Remove(filepath.Join(d, "request.json")); err != nil {
		t.Fatal(err)
	}
	check("demo", owner, `{"action":"restore","snapshot":"../../other"}`, 422)
	check("demo", owner, `{"action":"restore","snapshot":"`+strings.Repeat("b", 64)+`"}`, 422)
	check("demo", owner, `{"action":"restore","snapshot":"`+snap+`"}`, 202)
	check("demo", owner, `{"action":"backup"}`, 409)
	if err := os.WriteFile(filepath.Join(d, "placement-status.json"), []byte(fmt.Sprintf(`{"updated":%d,"name":"app"}`, time.Now().Unix())), 0600); err != nil {
		t.Fatal(err)
	}
	check("demo", security.RoleMaintainer, `{"action":"placement","name":"app","count":2}`, 403)
	check("demo", owner, `{"action":"placement","name":"other","count":2}`, 422)
	check("demo", owner, `{"action":"placement","name":"app","count":3}`, 422)
	check("demo", owner, `{"action":"placement","name":"app","count":2}`, 202)
	write(1)
	check("demo", owner, `{"action":"backup"}`, 503)
}

func TestCommunitySettings(t *testing.T) {
	d := t.TempDir()
	t.Setenv("OWNDOCK_OPS_MODE", "community")
	t.Setenv("OWNDOCK_OPS_DIR", d)
	for name, content := range map[string]string{"organization": "org", "status.json": fmt.Sprintf(`{"updated":%d}`, time.Now().Unix())} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"action":"configure","settings":{"version":1,"interval_hours":12,"retain":4,"disk_threshold":80,"automatic":true}}`
	for _, tc := range []struct {
		org  string
		body string
		code int
	}{{"other", body, 403}, {"org", "", 200}, {"org", strings.Replace(body, "80", "100", 1), 422}, {"org", body, 202}, {"org", body, 409}} {
		method := "POST"
		if tc.body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/api/v1/ops-center", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(security.WithPrincipal(r.Context(), security.Principal{UserID: "owner", Role: security.RoleOwner, OrganizationID: tc.org, SessionID: "session"}))
		w := httptest.NewRecorder()
		(&HTTP{}).opsCenter(w, r)
		if w.Code != tc.code {
			t.Fatalf("want %d got %d %s", tc.code, w.Code, w.Body.String())
		}
	}
	v, err := settingsFor(d)
	if err != nil || v.Version != 2 || v.Interval != 12 {
		t.Fatal(v, err)
	}
}

func TestRecoveryRetentionAdmission(t *testing.T) {
	for _, days := range []int{0, 1, 7, 14, 30, 2, -1, 31} {
		t.Run(fmt.Sprint(days), func(t *testing.T) {
			d := t.TempDir()
			t.Setenv("OWNDOCK_OPS_DIR", d)
			t.Setenv("OWNDOCK_OPS_ORG", "demo")
			id := strings.Repeat("b", 32)
			now := time.Now().Unix()
			b, err := json.Marshal(opsStatus{Updated: now, Recovery: &recoveryCatalog{RetentionDays: []int{1, 7, 30}, Windows: []recoveryItem{{ID: id, Source: "shop", Start: 10, End: 20, Expires: now + 60}}}})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(d, "status.json"), b, 0600); err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`{"action":"db_replay","name":"shop","snapshot":"%s","target":15,"retention_days":%d}`, id, days)
			r := httptest.NewRequest("POST", "/api/v1/ops-center", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r = r.WithContext(security.WithPrincipal(r.Context(), security.Principal{UserID: "tester", SessionID: "sid", OrganizationID: "demo", Role: security.RoleOwner}))
			w := httptest.NewRecorder()
			(&HTTP{}).opsCenter(w, r)
			if days != 0 && days != 1 && days != 7 && days != 30 {
				if w.Code != 422 {
					t.Fatalf("unsupported TTL: %d", w.Code)
				}
				return
			}
			if w.Code != 202 {
				t.Fatalf("request refused %d", w.Code)
			}
			raw, err := os.ReadFile(filepath.Join(d, "request.json"))
			var job struct {
				Days int `json:"retention_days"`
			}
			if err != nil || json.Unmarshal(raw, &job) != nil || job.Days != days {
				t.Fatal("wrong queued TTL")
			}
		})
	}
}

func TestPairUpgradeAndRenewal(t *testing.T) {
	d := t.TempDir()
	t.Setenv("OWNDOCK_OPS_DIR", d)
	t.Setenv("OWNDOCK_OPS_ORG", "demo")
	now := time.Now().Unix()
	id := strings.Repeat("b", 32)
	digest := strings.Repeat("c", 64)
	status := opsStatus{Updated: now, Upgrade: &upgradeStatus{State: "ready", Digest: digest}, Recovery: &recoveryCatalog{Renewable: true, RetentionDays: []int{7}, Instances: []recoveryItem{{ID: id, Source: "shop", State: "running", Expires: now + 600}}}}
	raw, _ := json.Marshal(status)
	if err := os.WriteFile(filepath.Join(d, "status.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	catalog, _ := json.Marshal(pairCatalog{Organization: "demo", Updated: now, Items: []pairCandidate{{Key: id}}})
	if err := os.WriteFile(filepath.Join(d, "pair-catalog.json"), catalog, 0600); err != nil {
		t.Fatal(err)
	}
	pair := fmt.Sprintf(`{"action":"pair","pair":{"key":"%s","port":80,"listen":21000,"enabled":true,"health":"/"}}`, id)
	for _, tc := range []struct {
		body string
		want int
	}{
		{pair, 202}, {pair, 409}, {`{"action":"pair","pair":{}}`, 422},
		{`{"action":"backup","pair":{}}`, 422}, {`{"action":"backup","settings":{}}`, 422}, {`{"action":"db_plan"}`, 422},
		{`{"action":"backup","target":1}`, 422},
		{`{"action":"db_plan","name":"shop","plan":{"engine":"mysql","container":"shop","database":"shop","user":"dbuser","hour":4,"days":7}}`, 202},
		{fmt.Sprintf(`{"action":"db_start","name":"shop","snapshot":"%s"}`, id), 422},
		{fmt.Sprintf(`{"action":"db_stop","name":"shop","snapshot":"%s"}`, id), 202},
		{fmt.Sprintf(`{"action":"db_delete","name":"shop","snapshot":"%s"}`, id), 202},
		{fmt.Sprintf(`{"action":"db_stop","name":"other","snapshot":"%s"}`, id), 422},
		{fmt.Sprintf(`{"action":"api_upgrade","snapshot":"%s"}`, strings.Repeat("a", 64)), 422},
		{fmt.Sprintf(`{"action":"db_renew","snapshot":"%s","name":"shop","retention_days":7,"target":1}`, id), 422},
		{fmt.Sprintf(`{"action":"db_renew","snapshot":"%s","name":"shop","retention_days":7,"target":%d}`, id, now+600), 202},
		{fmt.Sprintf(`{"action":"api_upgrade","snapshot":"%s"}`, digest), 202},
	} {
		r := httptest.NewRequest("POST", "/api/v1/ops-center", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(security.WithPrincipal(r.Context(), security.Principal{UserID: "tester", SessionID: "sid", OrganizationID: "demo", Role: security.RoleOwner}))
		w := httptest.NewRecorder()
		(&HTTP{}).opsCenter(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s got %d", tc.body, w.Code)
		}
		if w.Code == 202 && tc.body != pair {
			if err := os.Remove(filepath.Join(d, "request.json")); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDurablePublication(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "candidate")
	if err := publishRequest(filepath.Join(dir, "missing"), file); err == nil {
		t.Fatal("missing directory")
	}
	for i, body := range []string{"first", "second"} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		err := publishRequest(dir, file)
		if i == 0 && err != nil || i == 1 && !os.IsExist(err) {
			t.Fatal(i, err)
		}
		if i == 0 {
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Fatal("temporary link remains")
			}
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "request.json"))
	if err != nil || string(b) != "first" {
		t.Fatal("overwrote pending task")
	}
}
