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
		status := opsStatus{Updated: updated, Jobs: []opsJob{{State: "ok", Action: "backup", Snapshot: snap}}}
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
