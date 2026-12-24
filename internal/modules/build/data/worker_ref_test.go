package data

import (
	"github.com/owndock/owndock/internal/modules/build/biz"
	"testing"
)

func TestWorkerRefScope(t *testing.T) {
	t.Setenv("OWNDOCK_WORKER_SOURCE_ID", "pinned")
	s := biz.SourceRepository{ID: "other"}
	if _, _, ok := workerRef(t.Context(), s, nil, "refs/heads/main", ""); ok {
		t.Fatal("intercepted another source")
	}
	s.ID = "pinned"
	if _, err, ok := workerRef(t.Context(), s, nil, "refs/heads/main", ""); !ok || err != biz.ErrRevisionResolveUnavailable {
		t.Fatal("did not fail closed")
	}
}
