package secretref

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	const name = "OWNDOCK_GIT_QA_TOKEN"
	t.Setenv(name, "old")
	t.Setenv("OWNDOCK_CREDENTIAL_DIR", dir)
	if _, ok := Lookup(name); ok {
		t.Fatal("unexpected fallback")
	}
	f := filepath.Join(dir, name)
	if err := os.WriteFile(f, []byte("new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if v, ok := Lookup(name); !ok || v != "new" {
		t.Fatal("missing value")
	}
	if err := os.Chmod(f, 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(name); ok {
		t.Fatal("accepted broad permissions")
	}
	if _, ok := Lookup("../" + name); ok {
		t.Fatal("accepted traversal")
	}
}
