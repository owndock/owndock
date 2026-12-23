package biz

import (
	"testing"
	"time"
)

func TestUTCCron(t *testing.T) {
	ref := "refs/heads/main"
	refs := []string{ref}
	now := time.Date(2026, 12, 25, 18, 1, 0, 0, time.FixedZone("UTC+8", 28800))
	s := Schedule{Ref: ref, Cron: "0 9 * * 1-5"}
	if !s.Valid(refs) || !s.Next(now, time.Time{}).Equal(time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)) {
		t.Fatal(s.Next(now, time.Time{}))
	}
	for _, expr := range []string{"* * * *", "@every 1m", "0 0 31 2 *", "CRON_TZ=UTC * * * * *", "*/0 * * * *", "60 * * * *"} {
		s.Cron = expr
		if s.Valid(refs) {
			t.Fatal(expr)
		}
	}
	s.Cron = "*/5 * * * *"
	s.Minutes = 5
	if s.Valid(refs) {
		t.Fatal("mixed schedule")
	}
	s.Cron = ""
	if !s.Next(now, now.Add(-12*time.Minute)).Equal(now.Add(3 * time.Minute)) {
		t.Fatal("drift")
	}
}
