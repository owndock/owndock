package agenttelemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	logCursorVersion      = 1
	maximumLogCursorBytes = 1024 * 1024
	logCursorFileName     = "log-cursors-v1.json"
)

var errInvalidLogCursorStore = errors.New("Agent log cursor store is invalid")

type fileLogCursorStore struct {
	mu        sync.Mutex
	directory string
	path      string
	maximum   int
	entries   map[string]time.Time
}

type logCursorDocument struct {
	Version int              `json:"version"`
	Entries []logCursorEntry `json:"entries"`
}

type logCursorEntry struct {
	ContainerID string    `json:"container_id"`
	Timestamp   time.Time `json:"timestamp"`
}

func newFileLogCursorStore(directory string, maximum int) (*fileLogCursorStore, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		maximum < 1 || maximum > 65536 {
		return nil, errInvalidLogCursorStore
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create Agent log cursor directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errInvalidLogCursorStore
	}
	store := &fileLogCursorStore{
		directory: directory,
		path:      filepath.Join(directory, logCursorFileName),
		maximum:   maximum,
		entries:   make(map[string]time.Time),
	}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *fileLogCursorStore) Get(containerID string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, exists := s.entries[containerID]
	return value, exists
}

func (s *fileLogCursorStore) Advance(containerID string, timestamp time.Time) error {
	if !containerIdentity.MatchString(containerID) || timestamp.IsZero() {
		return errInvalidLogCursorStore
	}
	timestamp = timestamp.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, existed := s.entries[containerID]
	if existed && !timestamp.After(previous) {
		return nil
	}
	s.entries[containerID] = timestamp
	var evictedID string
	var evictedTime time.Time
	if len(s.entries) > s.maximum {
		for id, value := range s.entries {
			if evictedID == "" || value.Before(evictedTime) || value.Equal(evictedTime) && id < evictedID {
				evictedID, evictedTime = id, value
			}
		}
		delete(s.entries, evictedID)
	}
	if err := s.persistLocked(); err != nil {
		delete(s.entries, containerID)
		if existed {
			s.entries[containerID] = previous
		}
		if evictedID != "" {
			s.entries[evictedID] = evictedTime
		}
		return err
	}
	return nil
}

func (s *fileLogCursorStore) load() error {
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm()&0o077 != 0 || info.Size() > maximumLogCursorBytes {
		return errInvalidLogCursorStore
	}
	file, err := os.Open(s.path)
	if err != nil {
		return fmt.Errorf("open Agent log cursor store: %w", err)
	}
	defer file.Close()
	value, err := io.ReadAll(io.LimitReader(file, maximumLogCursorBytes+1))
	if err != nil || len(value) > maximumLogCursorBytes {
		return errInvalidLogCursorStore
	}
	var document logCursorDocument
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || document.Version != logCursorVersion ||
		decoder.Decode(&struct{}{}) != io.EOF || len(document.Entries) > s.maximum {
		return errInvalidLogCursorStore
	}
	for _, entry := range document.Entries {
		if !containerIdentity.MatchString(entry.ContainerID) || entry.Timestamp.IsZero() ||
			entry.Timestamp.Location() != time.UTC {
			return errInvalidLogCursorStore
		}
		if _, duplicate := s.entries[entry.ContainerID]; duplicate {
			return errInvalidLogCursorStore
		}
		s.entries[entry.ContainerID] = entry.Timestamp
	}
	return nil
}

func (s *fileLogCursorStore) persistLocked() (result error) {
	ids := make([]string, 0, len(s.entries))
	for id := range s.entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	document := logCursorDocument{Version: logCursorVersion, Entries: make([]logCursorEntry, 0, len(ids))}
	for _, id := range ids {
		document.Entries = append(document.Entries, logCursorEntry{ContainerID: id, Timestamp: s.entries[id]})
	}
	value, err := json.Marshal(document)
	if err != nil || len(value) > maximumLogCursorBytes {
		return errInvalidLogCursorStore
	}
	temporary, err := os.CreateTemp(s.directory, ".log-cursors-*")
	if err != nil {
		return fmt.Errorf("create Agent log cursor file: %w", err)
	}
	temporaryPath := temporary.Name()
	renamed := false
	defer func() {
		_ = temporary.Close()
		if !renamed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(value); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, s.path); err != nil {
		return err
	}
	renamed = true
	directory, err := os.Open(s.directory)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
