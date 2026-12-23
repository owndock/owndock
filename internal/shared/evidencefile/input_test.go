package evidencefile

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadRegularReturnsStablePrivateInput(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	want := []byte("private-input")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegular(path, "token-file", true, 64)
	if err != nil {
		t.Fatalf("read regular: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("payload = %q, want %q", got, want)
	}
}

func TestDigestRegularReturnsStableDigest(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "release.tar.gz")
	payload := []byte("signed release artifact")
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := DigestRegular(path, "release artifact", false, 1024)
	if err != nil {
		t.Fatalf("digest regular: %v", err)
	}
	want := sha256.Sum256(payload)
	if got != want {
		t.Fatalf("digest = %x, want %x", got, want)
	}
}

func TestDigestRegularRejectsPathReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path replacement semantics differ on Windows")
	}
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "release.tar.gz")
	moved := filepath.Join(directory, "moved.tar.gz")
	if err := os.WriteFile(path, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := digestRegular(path, "release artifact", false, 1024, func() {
		if renameErr := os.Rename(path, moved); renameErr != nil {
			t.Fatalf("rename original: %v", renameErr)
		}
		if writeErr := os.WriteFile(path, []byte("replacement"), 0o644); writeErr != nil {
			t.Fatalf("write replacement: %v", writeErr)
		}
	})
	if err == nil {
		t.Fatal("path replacement was accepted")
	}
}

func TestReadRegularRejectsUnsafeInputs(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	loose := filepath.Join(directory, "loose")
	if err := os.WriteFile(loose, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(loose, "token-file", true, 64); err == nil {
		t.Fatal("loosely permissioned secret was accepted")
	}
	if _, err := ReadRegular(loose, "metadata-file", false, 64); err != nil {
		t.Fatalf("non-secret input rejected: %v", err)
	}
	groupWritable := filepath.Join(directory, "group-writable")
	if err := os.WriteFile(groupWritable, []byte("reviewed evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groupWritable, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(groupWritable, "metadata-file", false, 64); err == nil {
		t.Fatal("group-writable evidence input was accepted")
	}
	executableSecret := filepath.Join(directory, "executable-secret")
	if err := os.WriteFile(executableSecret, []byte("secret"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(executableSecret, "token-file", true, 64); err == nil {
		t.Fatal("executable secret was accepted")
	}
	empty := filepath.Join(directory, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(empty, "input", false, 64); err == nil {
		t.Fatal("empty input was accepted")
	}
	oversized := filepath.Join(directory, "oversized")
	if err := os.WriteFile(oversized, make([]byte, 65), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(oversized, "input", false, 64); err == nil {
		t.Fatal("oversized input was accepted")
	}
	if _, err := ReadRegular("", "input", false, 64); err == nil {
		t.Fatal("empty path was accepted")
	}
}

func TestReadRegularRejectsPermissionChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission semantics are required")
	}
	t.Parallel()

	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("stable input"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readRegular(path, "input", true, 64, func() {
		if chmodErr := os.Chmod(path, 0o400); chmodErr != nil {
			t.Fatalf("change input mode: %v", chmodErr)
		}
	})
	if err == nil {
		t.Fatal("permission change was accepted")
	}
}

func TestReadRegularRejectsSymlinkAndPathReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics require additional privileges on Windows")
	}
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "input")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(link, "input", true, 64); err == nil {
		t.Fatal("symlink input was accepted")
	}

	replaced := filepath.Join(directory, "replaced")
	_, err := readRegular(path, "input", true, 64, func() {
		if renameErr := os.Rename(path, replaced); renameErr != nil {
			t.Fatalf("rename original: %v", renameErr)
		}
		if writeErr := os.WriteFile(path, []byte("replacement"), 0o600); writeErr != nil {
			t.Fatalf("write replacement: %v", writeErr)
		}
	})
	if err == nil {
		t.Fatal("path replacement was accepted")
	}
}
