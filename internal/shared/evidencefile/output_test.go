package evidencefile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestValidateNewOutput(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "evidence.json")
	if err := ValidateNewOutput(path); err != nil {
		t.Fatalf("validate new output: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("preflight created output: %v", err)
	}

	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateNewOutput(path); err == nil {
		t.Fatal("existing immutable output was accepted")
	}
}

func TestValidateNewOutputRejectsInvalidDestination(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	for name, path := range map[string]string{
		"empty":          "",
		"whitespace":     "  ",
		"missing parent": filepath.Join(directory, "missing", "evidence.json"),
		"unclean":        directory + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "evidence.json",
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateNewOutput(path); err == nil {
				t.Fatal("invalid output was accepted")
			}
		})
	}

	fileParent := filepath.Join(directory, "not-a-directory")
	if err := os.WriteFile(fileParent, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateNewOutput(filepath.Join(fileParent, "evidence.json")); err == nil {
		t.Fatal("file parent was accepted")
	}
}

func TestValidateNewOutputRejectsSymlinkDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires additional privileges on Windows")
	}
	t.Parallel()

	directory := t.TempDir()
	realDirectory := filepath.Join(directory, "real")
	if err := os.Mkdir(realDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	linkedDirectory := filepath.Join(directory, "linked")
	if err := os.Symlink(realDirectory, linkedDirectory); err != nil {
		t.Fatal(err)
	}
	if err := ValidateNewOutput(filepath.Join(linkedDirectory, "evidence.json")); err == nil {
		t.Fatal("symlink output directory was accepted")
	}
}

func TestWriteJSONCreatesDurablePrivateEvidence(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "evidence.json")
	want := map[string]any{"passed": true, "count": float64(3)}
	if err := WriteJSON(path, want); err != nil {
		t.Fatalf("write JSON: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("evidence permissions are wider than 0600: %o", info.Mode().Perm())
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		t.Fatal("evidence does not end with a newline")
	}
	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got["passed"] != want["passed"] || got["count"] != want["count"] {
		t.Fatalf("unexpected evidence: %#v", got)
	}
	if err := WriteJSON(path, map[string]bool{"passed": false}); err == nil {
		t.Fatal("immutable evidence was overwritten")
	}
}

func TestWriteJSONRejectsUnencodableValueWithoutCreatingOutput(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := WriteJSON(path, make(chan struct{})); err == nil {
		t.Fatal("unencodable evidence was accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unencodable evidence left an output: %v", err)
	}
}

func TestWritePrivateCreatesDurablePrivateEvidence(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "request.bin")
	want := []byte("canonical request")
	if err := WritePrivate(path, want); err != nil {
		t.Fatalf("write private evidence: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private evidence mode = %o, want 0600", info.Mode().Perm())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("private evidence = %q, want %q", got, want)
	}
	if err := WritePrivate(path, []byte("replacement")); err == nil {
		t.Fatal("immutable private evidence was overwritten")
	}
}

func TestWritePublicCreatesReadableImmutableArtifact(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "certificate.pem")
	if err := WritePublic(path, []byte("public certificate\n")); err != nil {
		t.Fatalf("write public artifact: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("public artifact mode = %o, want 0644", info.Mode().Perm())
	}
	if err := WritePublic(path, []byte("replacement\n")); err == nil {
		t.Fatal("immutable public artifact was overwritten")
	}
}

func TestWritePublicStreamCreatesImmutableArtifact(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	want := bytes.Repeat([]byte("streamed artifact\n"), 4096)
	if err := WritePublicStream(path, func(writer io.Writer) error {
		_, err := io.Copy(writer, bytes.NewReader(want))
		return err
	}); err != nil {
		t.Fatalf("write public stream: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("streamed artifact mode = %o, want 0644", info.Mode().Perm())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("streamed artifact content differs")
	}
	if err := WritePublicStream(path, func(io.Writer) error { return nil }); err == nil {
		t.Fatal("immutable streamed artifact was overwritten")
	}
}

func TestWritePublicStreamRemovesPartialArtifactAfterProducerFailure(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("forced producer failure")
	path := filepath.Join(t.TempDir(), "archive.tar.gz")
	err := WritePublicStream(path, func(writer io.Writer) error {
		if _, writeErr := writer.Write([]byte("partial")); writeErr != nil {
			return writeErr
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("WritePublicStream error = %v, want %v", err, wantErr)
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("failed stream left partial artifact: %v", statErr)
	}
}

func TestWriteNewRemovesPartialEvidenceAfterSyncFailure(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("forced sync failure")
	path := filepath.Join(t.TempDir(), "evidence.json")
	err := writeNew(path, []byte("partial\n"), 0o600, func(*os.File) error { return wantErr }, func(*os.File) error { return nil }, nil)
	if !errors.Is(err, wantErr) {
		t.Fatalf("writeNew error = %v, want %v", err, wantErr)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("failed write left partial evidence: %v", err)
	}
}

func TestWriteNewRemovesEvidenceAfterDirectorySyncFailure(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("forced directory sync failure")
	path := filepath.Join(t.TempDir(), "evidence.json")
	err := writeNew(path, []byte("partial\n"), 0o600, func(*os.File) error { return nil }, func(*os.File) error { return wantErr }, nil)
	if !errors.Is(err, wantErr) {
		t.Fatalf("writeNew error = %v, want %v", err, wantErr)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("failed directory sync left partial evidence: %v", err)
	}
}

func TestWriteJSONConcurrentWritersDoNotOverwrite(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "evidence.json")
	start := make(chan struct{})
	errorsByWriter := make([]error, 2)
	var writers sync.WaitGroup
	for index := range errorsByWriter {
		writers.Add(1)
		go func(index int) {
			defer writers.Done()
			<-start
			errorsByWriter[index] = WriteJSON(path, map[string]int{"writer": index})
		}(index)
	}
	close(start)
	writers.Wait()
	succeeded := 0
	for _, err := range errorsByWriter {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful writers = %d, want 1; errors = %v", succeeded, errorsByWriter)
	}
}

func TestWriteNewRejectsParentDirectoryReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory replacement semantics differ on Windows")
	}
	t.Parallel()

	base := t.TempDir()
	directory := filepath.Join(base, "evidence")
	moved := filepath.Join(base, "evidence-moved")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "result.json")
	err := writeNew(path, []byte("partial\n"), 0o600, func(file *os.File) error { return file.Sync() }, func(directory *os.File) error { return directory.Sync() }, func() {
		if renameErr := os.Rename(directory, moved); renameErr != nil {
			t.Fatalf("move output directory: %v", renameErr)
		}
		if mkdirErr := os.Mkdir(directory, 0o700); mkdirErr != nil {
			t.Fatalf("replace output directory: %v", mkdirErr)
		}
	})
	if err == nil {
		t.Fatal("parent directory replacement was accepted")
	}
	for _, candidate := range []string{path, filepath.Join(moved, "result.json")} {
		if _, statErr := os.Lstat(candidate); !os.IsNotExist(statErr) {
			t.Fatalf("failed write left evidence at %s: %v", candidate, statErr)
		}
	}
}
