package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	"github.com/owndock/owndock/internal/shared/releaseidentity"
)

const maximumArtifactSize = int64(1024 * 1024 * 1024)

type config struct {
	Version   string
	Directory string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.Version, "version", "", "release SemVer without the v prefix")
	flag.StringVar(&cfg.Directory, "directory", "dist", "clean release artifact directory")
	flag.Parse()
	if flag.NArg() != 0 {
		fatal(errors.New("positional arguments are not supported"))
	}
	if err := generate(cfg); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	_, _ = fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func generate(cfg config) error {
	if !releaseidentity.ValidBareVersion(cfg.Version) ||
		cfg.Directory == "" || strings.TrimSpace(cfg.Directory) != cfg.Directory ||
		filepath.Clean(cfg.Directory) != cfg.Directory {
		return errors.New("community manifest configuration is invalid")
	}
	info, err := os.Lstat(cfg.Directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("community artifact directory must be a real directory")
	}
	output := filepath.Join(cfg.Directory, "COMMUNITY_SHA256SUMS")
	if err := evidencefile.ValidateNewOutput(output); err != nil {
		return err
	}

	files := requiredFiles(cfg.Version)
	sort.Strings(files)
	var manifest strings.Builder
	for _, name := range files {
		digest, err := evidencefile.DigestRegular(
			filepath.Join(cfg.Directory, name),
			"community release artifact "+name,
			false,
			maximumArtifactSize,
		)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(digest[:]), name)
	}
	return evidencefile.WritePublic(output, []byte(manifest.String()))
}

func requiredFiles(version string) []string {
	return []string{
		"owndock-community_" + version + ".tar.gz",
		"CONTAINER_IMAGES.txt",
		"COMMUNITY_COMPATIBILITY_amd64.txt",
		"COMMUNITY_COMPATIBILITY_arm64.txt",
		"generate-container-manifest",
		"generate-community-package",
		"generate-production-attachment-manifest",
		"generate-production-evidence",
		"generate-production-report",
		"generate-release-checksums",
		"verify-production-evidence",
		"verify-community-release",
	}
}
