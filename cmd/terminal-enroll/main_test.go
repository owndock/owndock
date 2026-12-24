package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateEnrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "owner")
	if err := provision("owner", dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secret", "scan.png"} {
		f, err := os.Stat(filepath.Join(dir, name))
		if err != nil || f.Mode().Perm()&0077 != 0 || f.Size() < 32 {
			t.Fatal("invalid private output", name)
		}
	}
	if provision("another", dir) == nil {
		t.Fatal("overwrote existing credentials")
	}
}
