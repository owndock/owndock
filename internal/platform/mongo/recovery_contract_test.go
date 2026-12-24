package mongo

import (
	"context"
	"encoding/base64"
	"github.com/owndock/owndock/internal/modules/terminal/biz"
	"github.com/owndock/owndock/internal/modules/terminal/data"
	"github.com/owndock/owndock/internal/platform/mongopage"
	"github.com/owndock/owndock/internal/shared/listpage"
	"github.com/owndock/owndock/internal/shared/security"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"go.mongodb.org/mongo-driver/v2/bson"
	driver "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"strings"
	"testing"
	"time"
)

func assertRecoveryContracts(t *testing.T, ctx context.Context, db *driver.Database) {
	t.Helper()
	t.Setenv("OWNDOCK_TERMINAL_TOTP_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	p := security.Principal{OrganizationID: "test", UserID: "owner", SessionID: "first", Email: "owner@example.invalid"}
	store := data.AdminOTP{DB: db}
	manage := func(action, code string, success bool) biz.EnrollmentResult {
		t.Helper()
		result, err := store.Manage(ctx, p, biz.Enrollment{Action: action, Code: code})
		if (err == nil) != success {
			t.Fatalf("action %s unexpected result %v", action, err)
		}
		return result
	}
	if manage("status", "", true).Bound {
		t.Fatal("unexpected binding")
	}
	manage("unbind", "", false)
	key, err := otp.NewKeyFromURL(manage("bind", "", true).URI)
	if err != nil {
		t.Fatal(err)
	}
	code := func() string {
		c, e := totp.GenerateCode(key.Secret(), time.Now())
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	p.SessionID = "second"
	manage("confirm", code(), false)
	p.SessionID = "first"
	manage("confirm", "invalid", false)
	if time.Now().Unix()%30 == 29 {
		time.Sleep(time.Second)
	}
	if !manage("confirm", code(), true).Bound || !manage("status", "", true).Bound || store.ActiveAt(ctx, p, time.Unix(0, 0)) || !store.ActiveAt(ctx, p, time.Now()) {
		t.Fatal("binding lifecycle")
	}
	manage("bind", "", false)
	manage("reset", "invalid", false)
	for _, action := range []string{"reset", "unbind"} {
		if _, err = db.Collection("terminal_totp_counters").DeleteOne(ctx, bson.M{"_id": "test_owner"}); err != nil {
			t.Fatal(err)
		}
		if time.Now().Unix()%30 == 29 {
			time.Sleep(time.Second)
		}
		manage(action, code(), true)
	}
	if manage("status", "", true).Bound || store.ActiveAt(ctx, p, time.Now()) {
		t.Fatal("revocation")
	}
	c := db.Collection("page_contract")
	for _, id := range []string{"a", "b", "c"} {
		_, err = c.InsertOne(ctx, bson.M{"_id": id, "name": "API.*", "status": "ready", "stage": "development", "enabled": true, "connection_mode": "agent", "scopes": bson.A{bson.M{"application_id": "app"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, elig := range strings.Fields("ready readyAgent enabled development activeHost succeeded online") {
		q := listpage.Query{Collection: c.Name(), Search: "api.*", Limit: 1, After: "a", ID: "b", AllowedProjects: []string{"b", "c"}, ApplicationID: "app", Eligibility: elig}
		cursor, e := mongopage.Find(listpage.With(ctx, q), c, nil, options.Find(), "name")
		if e != nil {
			t.Fatal(e)
		}
		var rows []bson.M
		if e = cursor.All(ctx, &rows); e != nil {
			t.Fatal(e)
		}
		if elig == "succeeded" || elig == "online" {
			if len(rows) != 0 {
				t.Fatal(elig)
			}
		} else if len(rows) != 1 || rows[0]["_id"] != "b" {
			t.Fatal(elig, rows)
		}
	}
}
