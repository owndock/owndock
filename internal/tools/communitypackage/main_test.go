package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestBuildCommunityPackageUsesCommittedFilesAndIsDeterministic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Git fixture uses POSIX file modes")
	}
	repository := newGitFixture(t, map[string]fixtureFile{
		"deploy/config.yaml":  {value: "committed config\n", mode: 0o644},
		"deploy/preflight.sh": {value: "#!/bin/sh\nexit 0\n", mode: 0o755},
		"docs/install.md":     {value: "install\n", mode: 0o644},
	})
	if err := os.WriteFile(filepath.Join(repository, "deploy/config.yaml"), []byte("dirty value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []string{"docs/install.md", "deploy/preflight.sh", "deploy/config.yaml"}
	firstDirectory := filepath.Join(repository, "first")
	secondDirectory := filepath.Join(repository, "second")
	for _, directory := range []string{firstDirectory, secondDirectory} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first, err := buildCommunityPackage(packageConfig{
		Repository: repository, OutputDirectory: firstDirectory, Version: "1.2.3", Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildCommunityPackage(packageConfig{
		Repository: repository, OutputDirectory: secondDirectory, Version: "1.2.3", Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	firstValue, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	secondValue, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(firstValue, secondValue) {
		t.Fatal("identical commit inputs produced different community packages")
	}
	entries := readCommunityArchive(t, first)
	if entries["deploy/config.yaml"] != "committed config\n" || entries["deploy/preflight.sh"] != "#!/bin/sh\nexit 0\n" {
		t.Fatalf("archive did not use committed values: %#v", entries)
	}
	if info, err := os.Stat(first); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("community package mode = %v, %v", info, err)
	}
	if _, err := buildCommunityPackage(packageConfig{
		Repository: repository, OutputDirectory: firstDirectory, Version: "1.2.3", Files: files,
	}); err == nil {
		t.Fatal("existing immutable community package was overwritten")
	}
}

func TestBuildCommunityPackageRejectsUnsafeInputsAndGitSymlinks(t *testing.T) {
	repository := newGitFixture(t, map[string]fixtureFile{"safe.txt": {value: "safe\n", mode: 0o644}})
	output := filepath.Join(repository, "output")
	if err := os.Mkdir(output, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]packageConfig{
		"version":                 {Repository: repository, OutputDirectory: output, Version: "../escape", Files: []string{"safe.txt"}},
		"numeric prerelease zero": {Repository: repository, OutputDirectory: output, Version: "1.0.0-01", Files: []string{"safe.txt"}},
		"path":                    {Repository: repository, OutputDirectory: output, Version: "1.0.0", Files: []string{"../safe.txt"}},
		"duplicate":               {Repository: repository, OutputDirectory: output, Version: "1.0.0", Files: []string{"safe.txt", "safe.txt"}},
		"missing":                 {Repository: repository, OutputDirectory: output, Version: "1.0.0", Files: []string{"missing.txt"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := buildCommunityPackage(config); err == nil {
				t.Fatal("unsafe community package input was accepted")
			}
		})
	}
	if runtime.GOOS == "windows" {
		return
	}
	target := filepath.Join(repository, "target.txt")
	link := filepath.Join(repository, "link.txt")
	if err := os.WriteFile(target, []byte("target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.txt", link); err != nil {
		t.Fatal(err)
	}
	runGit(t, repository, "add", "target.txt", "link.txt")
	runGit(t, repository, "commit", "-m", "symlink")
	if _, err := buildCommunityPackage(packageConfig{
		Repository: repository, OutputDirectory: output, Version: "1.0.1", Files: []string{"link.txt"},
	}); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("Git symlink was accepted: %v", err)
	}
}

type fixtureFile struct {
	value string
	mode  os.FileMode
}

func newGitFixture(t *testing.T, files map[string]fixtureFile) string {
	t.Helper()
	repository := t.TempDir()
	runGit(t, repository, "init", "--quiet")
	runGit(t, repository, "config", "user.name", "OwnDock Test")
	runGit(t, repository, "config", "user.email", "test@owndock.local")
	for name, file := range files {
		fullPath := filepath.Join(repository, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(file.value), file.mode); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repository, "add", ".")
	runGit(t, repository, "commit", "--quiet", "-m", "fixture")
	return repository
}

func runGit(t *testing.T, repository string, arguments ...string) {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", repository}, arguments...)...)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", arguments, err, output)
	}
}

func readCommunityArchive(t *testing.T, name string) map[string]string {
	t.Helper()
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressor, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressor.Close()
	entries := make(map[string]string)
	reader := tar.NewReader(compressor)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			continue
		}
		value, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = string(value)
	}
	return entries
}
