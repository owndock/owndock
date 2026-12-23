package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateCreatesExactImmutableContainerManifest(t *testing.T) {
	input := t.TempDir()
	output := t.TempDir()
	for index, item := range requiredInputs() {
		reference := item.Repository + "@sha256:" + strings.Repeat(string(rune('a'+index)), 64) + "\n"
		if err := os.WriteFile(filepath.Join(input, item.File), []byte(reference), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := generate(config{InputDirectory: input, OutputDirectory: output}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(output, "CONTAINER_IMAGES.txt")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(payload), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("manifest lines = %d, want 5", len(lines))
	}
	for index, line := range lines {
		if index > 0 && line <= lines[index-1] {
			t.Fatalf("manifest is not strictly sorted: %q", payload)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("manifest mode = %o, want 0644", info.Mode().Perm())
	}
	if err := generate(config{InputDirectory: input, OutputDirectory: output}); err == nil {
		t.Fatal("existing container manifest was overwritten")
	}
}

func TestGenerateRejectsMissingExtraAndMismatchedInputs(t *testing.T) {
	writeInputs := func(t *testing.T, directory string) {
		t.Helper()
		for _, item := range requiredInputs() {
			reference := item.Repository + "@sha256:" + strings.Repeat("a", 64) + "\n"
			if err := os.WriteFile(filepath.Join(directory, item.File), []byte(reference), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("missing", func(t *testing.T) {
		input := t.TempDir()
		writeInputs(t, input)
		if err := os.Remove(filepath.Join(input, requiredInputs()[0].File)); err != nil {
			t.Fatal(err)
		}
		if err := generate(config{InputDirectory: input, OutputDirectory: t.TempDir()}); err == nil {
			t.Fatal("missing digest was accepted")
		}
	})
	t.Run("extra", func(t *testing.T) {
		input := t.TempDir()
		writeInputs(t, input)
		if err := os.WriteFile(filepath.Join(input, "extra.txt"), []byte("extra"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generate(config{InputDirectory: input, OutputDirectory: t.TempDir()}); err == nil {
			t.Fatal("extra digest was accepted")
		}
	})
	t.Run("repository mismatch", func(t *testing.T) {
		input := t.TempDir()
		writeInputs(t, input)
		item := requiredInputs()[0]
		wrong := "ghcr.io/owndock/owndock-build-worker@sha256:" + strings.Repeat("b", 64) + "\n"
		if err := os.WriteFile(filepath.Join(input, item.File), []byte(wrong), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generate(config{InputDirectory: input, OutputDirectory: t.TempDir()}); err == nil {
			t.Fatal("mismatched repository was accepted")
		}
	})
}

func TestGenerateRejectsUnsafeDirectoriesAndSymlinkInput(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "digests")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := generate(config{InputDirectory: link, OutputDirectory: t.TempDir()}); err == nil {
		t.Fatal("symlink input directory was accepted")
	}

	input := t.TempDir()
	for _, item := range requiredInputs() {
		path := filepath.Join(input, item.File)
		if item == requiredInputs()[0] {
			targetFile := filepath.Join(t.TempDir(), "digest")
			if err := os.WriteFile(targetFile, []byte(item.Repository+"@sha256:"+strings.Repeat("a", 64)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(targetFile, path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, []byte(item.Repository+"@sha256:"+strings.Repeat("a", 64)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := generate(config{InputDirectory: input, OutputDirectory: t.TempDir()}); err == nil {
		t.Fatal("symlink digest file was accepted")
	}
}
