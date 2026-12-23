package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/owndock/owndock/internal/shared/evidencefile"
)

const maximumDigestFileSize = int64(512)

var immutableReference = regexp.MustCompile(`^ghcr\.io/owndock/[a-z0-9-]+@sha256:[0-9a-f]{64}$`)

type config struct {
	InputDirectory  string
	OutputDirectory string
}

type imageInput struct {
	File       string
	Repository string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.InputDirectory, "input-directory", "container-digests", "clean directory containing the five digest files")
	flag.StringVar(&cfg.OutputDirectory, "output-directory", "dist", "clean release output directory")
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
	if err := validateDirectory(cfg.InputDirectory, "container digest input"); err != nil {
		return err
	}
	if err := validateDirectory(cfg.OutputDirectory, "container manifest output"); err != nil {
		return err
	}
	inputs := requiredInputs()
	entries, err := os.ReadDir(cfg.InputDirectory)
	if err != nil {
		return fmt.Errorf("read container digest directory: %w", err)
	}
	if len(entries) != len(inputs) {
		return errors.New("container digest directory must contain exactly five files")
	}
	expectedFiles := make(map[string]bool, len(inputs))
	for _, input := range inputs {
		expectedFiles[input.File] = true
	}
	for _, entry := range entries {
		if entry.IsDir() || !expectedFiles[entry.Name()] {
			return errors.New("container digest directory contains an unexpected entry")
		}
	}

	output := filepath.Join(cfg.OutputDirectory, "CONTAINER_IMAGES.txt")
	if err := evidencefile.ValidateNewOutput(output); err != nil {
		return err
	}
	references := make([]string, 0, len(inputs))
	for _, input := range inputs {
		payload, err := evidencefile.ReadRegular(
			filepath.Join(cfg.InputDirectory, input.File),
			"container digest "+input.File,
			false,
			maximumDigestFileSize,
		)
		if err != nil {
			return err
		}
		if len(payload) == 0 || payload[len(payload)-1] != '\n' || strings.Count(string(payload), "\n") != 1 {
			return fmt.Errorf("container digest %s must contain exactly one newline-terminated reference", input.File)
		}
		reference := strings.TrimSuffix(string(payload), "\n")
		if !immutableReference.MatchString(reference) || !strings.HasPrefix(reference, input.Repository+"@sha256:") {
			return fmt.Errorf("container digest %s does not match its fixed repository", input.File)
		}
		references = append(references, reference)
	}
	sort.Strings(references)
	return evidencefile.WritePublic(output, []byte(strings.Join(references, "\n")+"\n"))
}

func validateDirectory(path, label string) error {
	if path == "" || strings.TrimSpace(path) != path || filepath.Clean(path) != path {
		return fmt.Errorf("%s directory must be a clean path", label)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s directory must be a real directory", label)
	}
	return nil
}

func requiredInputs() []imageInput {
	return []imageInput{
		{File: "owndock.txt", Repository: "ghcr.io/owndock/owndock"},
		{File: "owndock-build-worker.txt", Repository: "ghcr.io/owndock/owndock-build-worker"},
		{File: "owndock-egress-gateway.txt", Repository: "ghcr.io/owndock/owndock-egress-gateway"},
		{File: "owndock-evidence-worker.txt", Repository: "ghcr.io/owndock/owndock-evidence-worker"},
		{File: "owndock-vulnerability-db-updater.txt", Repository: "ghcr.io/owndock/owndock-vulnerability-db-updater"},
	}
}
