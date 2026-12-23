package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateCreatesExactStableCommunityManifest(t *testing.T) {
	directory := t.TempDir()
	version := "1.2.3-rc.1"
	files := requiredFiles(version)
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("artifact:"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := generate(config{Version: version, Directory: directory}); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(directory, "COMMUNITY_SHA256SUMS")
	payload, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(payload), "\n"), "\n")
	if len(lines) != len(files) {
		t.Fatalf("manifest lines = %d, want %d", len(lines), len(files))
	}
	previous := ""
	for _, line := range lines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || previous != "" && parts[1] <= previous {
			t.Fatalf("manifest is not strictly sorted: %q", line)
		}
		previous = parts[1]
		want := sha256.Sum256([]byte("artifact:" + parts[1]))
		if parts[0] != hex.EncodeToString(want[:]) {
			t.Fatalf("digest for %s = %s, want %x", parts[1], parts[0], want)
		}
	}
	info, err := os.Lstat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("manifest mode = %o, want 0644", info.Mode().Perm())
	}
	if err := generate(config{Version: version, Directory: directory}); err == nil {
		t.Fatal("existing signed-manifest candidate was overwritten")
	}
}

func TestGenerateRejectsUnsafeInputs(t *testing.T) {
	for name, cfg := range map[string]config{
		"tag prefix":                  {Version: "v1.2.3", Directory: t.TempDir()},
		"numeric prerelease zero":     {Version: "1.2.3-01", Directory: t.TempDir()},
		"empty prerelease identifier": {Version: "1.2.3-rc..1", Directory: t.TempDir()},
		"unclean path":                {Version: "1.2.3", Directory: t.TempDir() + string(os.PathSeparator) + "."},
	} {
		t.Run(name, func(t *testing.T) {
			if err := generate(cfg); err == nil {
				t.Fatal("unsafe configuration was accepted")
			}
		})
	}

	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "artifacts")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := generate(config{Version: "1.2.3", Directory: link}); err == nil {
		t.Fatal("symlink artifact directory was accepted")
	}
}

func TestGenerateRejectsMissingAndSymlinkArtifacts(t *testing.T) {
	directory := t.TempDir()
	version := "1.2.3"
	files := requiredFiles(version)
	for _, name := range files[1:] {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := generate(config{Version: version, Directory: directory}); err == nil {
		t.Fatal("missing artifact was accepted")
	}
	archive := filepath.Join(directory, files[0])
	target := filepath.Join(directory, "archive-target")
	if err := os.WriteFile(target, []byte("archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, archive); err != nil {
		t.Fatal(err)
	}
	if err := generate(config{Version: version, Directory: directory}); err == nil {
		t.Fatal("symlink artifact was accepted")
	}
}
