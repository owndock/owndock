package agenttelemetry

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileLogCursorStorePersistsRestrictedMonotonicCursor(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := newFileLogCursorStore(directory, 2)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 10, 2, 1, 2, 3, 4, time.UTC)
	if err := store.Advance(testContainerID, first); err != nil {
		t.Fatal(err)
	}
	if err := store.Advance(testContainerID, first.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(directory, logCursorFileName))
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("cursor mode = %v, %v", info, err)
	}
	reopened, err := newFileLogCursorStore(directory, 2)
	if err != nil {
		t.Fatal(err)
	}
	value, exists := reopened.Get(testContainerID)
	if !exists || !value.Equal(first) {
		t.Fatalf("cursor = %s, exists=%t", value, exists)
	}
}

func TestFileLogCursorStoreRejectsLooseStateDirectory(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := newFileLogCursorStore(directory, 2); err == nil {
		t.Fatal("loose cursor directory was accepted")
	}
}
