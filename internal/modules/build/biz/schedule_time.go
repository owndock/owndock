package biz

import (
	"regexp"
	"time"

	"github.com/robfig/cron/v3"
)

var utcCron = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
var cronFields = regexp.MustCompile("^[0-9*,/ -]+$")

func (s Schedule) Enabled() bool { return s != (Schedule{}) }

// Next skips missed slots. Interval schedules retain their original anchor.
func (s Schedule) Next(now, anchor time.Time) time.Time {
	now = now.UTC()
	if s.Cron != "" {
		if s.Minutes != 0 || len(s.Cron) > 128 || !cronFields.MatchString(s.Cron) {
			return time.Time{}
		}
		expr, err := utcCron.Parse(s.Cron)
		if err != nil {
			return time.Time{}
		}
		return expr.Next(now)
	}
	if s.Minutes < 1 || s.Minutes > 43200 {
		return time.Time{}
	}
	interval := time.Duration(s.Minutes) * time.Minute
	if anchor.IsZero() {
		return now.Add(interval)
	}
	if anchor.After(now) {
		return anchor
	}
	return anchor.Add((now.Sub(anchor)/interval + 1) * interval)
}
