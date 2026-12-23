package secretref

import (
	"os"
	"path/filepath"
	"strings"
)

// Lookup keeps secrets out of Compose environment metadata. A configured
// directory is authoritative so a missing file cannot revive an old token.
func Lookup(name string) (string, bool) {
	dir := os.Getenv("OWNDOCK_CREDENTIAL_DIR")
	if dir == "" {
		return os.LookupEnv(name)
	}
	if !filepath.IsAbs(dir) || !strings.HasPrefix(name, "OWNDOCK_") || filepath.Base(name) != name {
		return "", false
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 || info.Mode().Perm()&0077 != 0 {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	value := strings.TrimSuffix(string(data), "\n")
	return value, value != ""
}
