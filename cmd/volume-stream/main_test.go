package main

import (
	"archive/tar"
	"bytes"
	"os"
	"testing"
)

func TestTransfer(t *testing.T) {
	src, _ := os.OpenRoot(t.TempDir())
	defer src.Close()
	dst, _ := os.OpenRoot(t.TempDir())
	defer dst.Close()
	if err := src.Mkdir("dir", 0700); err != nil {
		t.Fatal(err)
	}
	if err := src.WriteFile("dir/data", []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	var a, b bytes.Buffer
	if err := export(src, &a); err != nil {
		t.Fatal(err)
	}
	if err := restore(dst, bytes.NewReader(a.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := export(dst, &b); err != nil || !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("archive mismatch", err)
	}
	if restore(dst, &a) == nil {
		t.Fatal("overwrite")
	}
}
func TestRejectEscape(t *testing.T) {
	dst, _ := os.OpenRoot(t.TempDir())
	defer dst.Close()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	w.WriteHeader(&tar.Header{Name: "../escape", Mode: 0600})
	w.Close()
	if restore(dst, &buf) == nil {
		t.Fatal("invalid path accepted")
	}
}
