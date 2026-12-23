package data

import (
	"context"
	"errors"
	"testing"

	"github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
)

func TestViewCursorRoundTrip(t *testing.T) {
	want := viewCursor{
		Version: 1, RuntimeTargetID: "target-1", Kind: biz.KindContainer,
		Name: "api", RuntimeID: "container-1",
	}
	encoded, err := encodeViewCursor(want)
	if err != nil {
		t.Fatalf("encodeViewCursor() error = %v", err)
	}
	got, err := decodeViewCursor(encoded)
	if err != nil {
		t.Fatalf("decodeViewCursor() error = %v", err)
	}
	if got != want {
		t.Fatalf("decoded cursor = %+v, want %+v", got, want)
	}
	for _, invalid := range []string{"not-base64!", "e30", "bnVsbA"} {
		if _, err := decodeViewCursor(invalid); !errors.Is(err, biz.ErrInvalidViewQuery) {
			t.Errorf("decodeViewCursor(%q) error = %v", invalid, err)
		}
	}
}

func TestSummarizeProjectsRejectsUnboundedOrInvalidScopeWithoutQuery(t *testing.T) {
	repository := &MongoViewRepository{}
	if summary, err := repository.SummarizeProjects(context.Background(), "organization-1", nil); err != nil || summary != (biz.ContainerHealthSummary{}) {
		t.Fatalf("empty scope = %+v, %v", summary, err)
	}
	if _, err := repository.SummarizeProjects(context.Background(), " organization-1", []string{"project-1"}); !errors.Is(err, biz.ErrInvalidViewQuery) {
		t.Fatalf("invalid Organization error = %v", err)
	}
	tooMany := make([]string, maximumOverviewProjects+1)
	for index := range tooMany {
		tooMany[index] = "project-1"
	}
	if _, err := repository.SummarizeProjects(context.Background(), "organization-1", tooMany); !errors.Is(err, biz.ErrInvalidViewQuery) {
		t.Fatalf("unbounded Project scope error = %v", err)
	}
}

func TestSummarizeContainersSeparatesPresenceStateAndHealth(t *testing.T) {
	buckets := make([]containerSummaryBucket, 5)
	buckets[0].ID.Presence, buckets[0].ID.State, buckets[0].ID.Health, buckets[0].Count = biz.PresencePresent, "running", "healthy", 4
	buckets[1].ID.Presence, buckets[1].ID.State, buckets[1].ID.Health, buckets[1].Count = biz.PresencePresent, "running", "", 2
	buckets[2].ID.Presence, buckets[2].ID.State, buckets[2].ID.Health, buckets[2].Count = biz.PresencePresent, "restarting", "starting", 1
	buckets[3].ID.Presence, buckets[3].ID.State, buckets[3].ID.Health, buckets[3].Count = biz.PresencePresent, "dead", "unhealthy", 3
	buckets[4].ID.Presence, buckets[4].ID.State, buckets[4].ID.Health, buckets[4].Count = biz.PresenceAbsent, "exited", "", 2

	got := summarizeContainers(buckets)
	want := biz.ContainerHealthSummary{
		Total: 12, Present: 10, Absent: 2, Running: 6, Restarting: 1,
		Exited: 3, Healthy: 4, Unhealthy: 3, Starting: 1, NoHealthcheck: 2,
	}
	if got != want {
		t.Fatalf("summarizeContainers() = %+v, want %+v", got, want)
	}
}
