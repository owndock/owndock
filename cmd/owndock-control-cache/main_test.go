package main

import (
	"context"
	"errors"
	"go.mongodb.org/mongo-driver/v2/bson"
	"os"
	"testing"
)

func TestProfile(t *testing.T) {
	for _, tc := range []struct {
		start, end int64
		writes     int
		ok         bool
	}{
		{256, 128, 1, true}, {128, 128, 0, true}, {64, 64, 0, true}, {512, 512, 0, false}, {0, 0, 0, false}, {256, 256, 1, false}, {256, -1, 1, false},
	} {
		n := 0
		err := tune(func(d bson.D, s *status) error {
			if s == nil {
				if d[0].Key != "setParameter" || d[1].Value != "cache_size=128M" {
					t.Fatal("unexpected write")
				}
				n++
				if tc.end < 0 {
					return errors.New("failed")
				}
				return nil
			}
			s.Engine.Name = "wiredTiger"
			s.Wired.Cache.Max = tc.start << 20
			if n > 0 {
				s.Wired.Cache.Max = tc.end << 20
			}
			return nil
		})
		if (err == nil) != tc.ok || n != tc.writes {
			t.Fatal(tc, err, n)
		}
	}
	if tune(func(bson.D, *status) error { return errors.New("offline") }) == nil {
		t.Fatal("missing server")
	}
}

func TestFailClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := t.TempDir() + "/absent"
	if apply(ctx, path) == nil {
		t.Fatal("missing file accepted")
	}
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if apply(ctx, path) == nil {
		t.Fatal("cancelled operation")
	}
}
func TestReleaseIdle(t *testing.T) {
	for _, size := range []int64{0, 64, 128, 256} {
		n := 0
		err := releaseIdle(func(cmd bson.D, out *status) error {
			if out != nil {
				out.Engine.Name = "wiredTiger"
				out.Wired.Cache.Max = size << 20
				return nil
			}
			if cmd[1].Key != "tcmallocAggressiveMemoryDecommit" || cmd[1].Value != 1 {
				t.Fatal(cmd)
			}
			n++
			return nil
		})
		if err != nil || (n == 1) != (size == 128) {
			t.Fatal(size, n)
		}
	}
	if releaseIdle(func(bson.D, *status) error { return errors.New("offline") }) == nil {
		t.Fatal("offline")
	}
}
