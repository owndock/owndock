package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	"github.com/owndock/owndock/internal/shared/releaseidentity"
)

const maximumCommunityTarSize = 64 * 1024 * 1024

var (
	validGitObjectID      = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	errArchiveTooLarge    = errors.New("community archive exceeds the size limit")
	communityArchiveFiles = []string{
		"deploy/buildkitd.toml",
		"deploy/community-online",
		"deploy/community-ops.js",
		"deploy/community-platform.sh",
		"deploy/community-recovery.sh",
		"deploy/community-upload.sh",
		"deploy/community.agent.Caddyfile",
		"deploy/community.agent.compose.yaml",
		"deploy/community.build.yaml",
		"deploy/community.ca.compose.yaml",
		"deploy/community.credentials.compose.yaml",
		"deploy/community.full.compose.yaml",
		"deploy/community.https.compose.yaml",
		"deploy/community.offsite.compose.yaml",
		"deploy/community.ops.compose.yaml",
		"deploy/communityctl",
		"deploy/empty-ca.crt",
		"deploy/generate-buildkit-certs.sh",
		"deploy/observability/community-prometheus.yaml",
		"deploy/owndock-buildkit.apparmor",
		"deploy/package-community.sh",
		"deploy/registry/Caddyfile.community",
		"docs/local-ops-validation.md",
		"docs/agent-enrollment.md",
		"deploy/community.compose.yaml",
		"deploy/community.config.yaml",
		"deploy/community.observability.config.yaml",
		"deploy/observability.compose.yaml",
		"deploy/observability-s3.compose.yaml",
		"deploy/observability-s3-static-credentials.compose.yaml",
		"deploy/observability-images.lock.yaml",
		"deploy/observability/loki.yaml",
		"deploy/observability/loki-s3.yaml",
		"deploy/observability/prometheus.yaml",
		"deploy/observability/tempo.yaml",
		"deploy/observability/tempo-s3.yaml",
		"deploy/verify-observability-images.sh",
		"deploy/community.registry.config.yaml",
		"deploy/community.registry.override.yaml",
		"deploy/registry.compose.yaml",
		"deploy/registry-tls.compose.yaml",
		"deploy/registry-s3.compose.yaml",
		"deploy/registry-s3-static-credentials.compose.yaml",
		"deploy/registry-images.lock.yaml",
		"deploy/registry/Caddyfile",
		"deploy/registry/Caddyfile.production",
		"deploy/registry/config.yaml",
		"deploy/registry/config-s3.yaml",
		"deploy/prepare-registry-signing-key.sh",
		"deploy/prepare-registry-signing-rotation.sh",
		"deploy/verify-registry-images.sh",
		"deploy/backup-community.sh",
		"deploy/offsite-community.sh",
		"deploy/check-mongodb-kernel.sh",
		"deploy/mongodb/init-replica-set.sh",
		"deploy/preflight-community.sh",
		"deploy/prepare-community-secrets.sh",
		"deploy/restore-community.sh",
		"docs/community-installation.md",
		"docs/ingress-protection.md",
		"docs/internal-registry.md",
		"docs/observability-acceptance.md",
		"docs/observability-object-storage.md",
		"docs/product-observability-stack.md",
		"docs/production-evidence.md",
		"docs/release-readiness.md",
		"docs/support-matrix.md",
		"packaging/agent/owndock-collector.compose.yaml",
		"packaging/agent/owndock-collector.yaml",
	}
)

type packageConfig struct {
	Repository      string
	OutputDirectory string
	Version         string
	Files           []string
}

func main() {
	config := packageConfig{Files: communityArchiveFiles}
	flag.StringVar(&config.Repository, "repository", ".", "clean path to the Git repository")
	flag.StringVar(&config.OutputDirectory, "output-directory", "dist", "existing output directory")
	flag.StringVar(&config.Version, "version", "", "release version without a v prefix")
	flag.Parse()
	if flag.NArg() != 0 {
		_, _ = fmt.Fprintln(os.Stderr, "community package does not accept positional arguments")
		os.Exit(2)
	}
	output, err := buildCommunityPackage(config)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, output)
}

func buildCommunityPackage(config packageConfig) (string, error) {
	if !releaseidentity.ValidBareVersion(config.Version) {
		return "", errors.New("community package version must be SemVer without a v prefix")
	}
	if err := validateDirectory(config.Repository, "repository"); err != nil {
		return "", err
	}
	if err := validateDirectory(config.OutputDirectory, "output directory"); err != nil {
		return "", err
	}
	files, err := validateArchivePaths(config.Files)
	if err != nil {
		return "", err
	}
	tarValue, err := archiveGitRevision(config.Repository, files)
	if err != nil {
		return "", err
	}
	if err := validateTar(tarValue, files); err != nil {
		return "", err
	}
	output := filepath.Join(config.OutputDirectory, "owndock-community_"+config.Version+".tar.gz")
	if err := evidencefile.WritePublicStream(output, func(writer io.Writer) error {
		compressor, err := gzip.NewWriterLevel(writer, gzip.BestCompression)
		if err != nil {
			return err
		}
		compressor.Header.ModTime = time.Unix(0, 0).UTC()
		compressor.Header.OS = 255
		if _, err := io.Copy(compressor, bytes.NewReader(tarValue)); err != nil {
			_ = compressor.Close()
			return err
		}
		return compressor.Close()
	}); err != nil {
		return "", fmt.Errorf("write community package: %w", err)
	}
	return output, nil
}

func validateDirectory(value, label string) error {
	if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value || filepath.Clean(value) != value {
		return fmt.Errorf("community package %s must be a clean path", label)
	}
	info, err := os.Lstat(value)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("community package %s must be an existing non-symlink directory", label)
	}
	return nil
}

func validateArchivePaths(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 128 {
		return nil, errors.New("community package file set is invalid")
	}
	files := append([]string(nil), values...)
	sort.Strings(files)
	for index, name := range files {
		if name == "" || path.Clean(name) != name || path.IsAbs(name) || strings.HasPrefix(name, "../") || strings.ContainsRune(name, '\x00') {
			return nil, errors.New("community package contains an unsafe file path")
		}
		if index > 0 && files[index-1] == name {
			return nil, errors.New("community package contains a duplicate file path")
		}
	}
	return files, nil
}

type boundedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (buffer *boundedBuffer) Write(value []byte) (int, error) {
	if buffer.Len()+len(value) > buffer.limit {
		buffer.overflow = true
		return 0, errArchiveTooLarge
	}
	return buffer.Buffer.Write(value)
}

func archiveGitRevision(repository string, files []string) ([]byte, error) {
	arguments := []string{"-C", repository, "archive", "--format=tar", "HEAD", "--"}
	arguments = append(arguments, files...)
	command := exec.Command("git", arguments...)
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	output := &boundedBuffer{limit: maximumCommunityTarSize}
	stderr := &boundedBuffer{limit: 16 * 1024}
	command.Stdout = output
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if output.overflow {
			return nil, errArchiveTooLarge
		}
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = "git archive failed"
		}
		return nil, fmt.Errorf("create community Git archive: %s", message)
	}
	if output.overflow || output.Len() == 0 {
		return nil, errArchiveTooLarge
	}
	return append([]byte(nil), output.Bytes()...), nil
}

func validateTar(value []byte, files []string) error {
	wanted := make(map[string]bool, len(files))
	directories := make(map[string]bool)
	for _, name := range files {
		wanted[name] = true
		for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
			directories[directory+"/"] = true
		}
	}
	seen := make(map[string]bool, len(files))
	seenDirectories := make(map[string]bool, len(directories))
	seenGlobalHeader := false
	reader := tar.NewReader(bytes.NewReader(value))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read community archive: %w", err)
		}
		name := header.Name
		clean := path.Clean(strings.TrimSuffix(name, "/"))
		if clean == "." || path.IsAbs(name) || clean != strings.TrimSuffix(name, "/") || strings.HasPrefix(clean, "../") {
			return errors.New("community archive contains an unsafe path")
		}
		if header.Uid != 0 || header.Gid != 0 {
			return errors.New("community archive contains a non-root ownership header")
		}
		switch header.Typeflag {
		case tar.TypeXGlobalHeader:
			commit, hasCommit := header.PAXRecords["comment"]
			if seenGlobalHeader || name != "pax_global_header" || len(header.PAXRecords) != 1 ||
				!hasCommit || !validGitObjectID.MatchString(commit) {
				return errors.New("community archive contains unexpected global metadata")
			}
			seenGlobalHeader = true
		case tar.TypeDir:
			if !strings.HasSuffix(name, "/") || !directories[name] || seenDirectories[name] || header.Mode&0o777 != 0o775 {
				return errors.New("community archive contains an unexpected directory")
			}
			seenDirectories[name] = true
		case tar.TypeReg, tar.TypeRegA:
			if !wanted[name] || seen[name] || (header.Mode&0o777 != 0o664 && header.Mode&0o777 != 0o775) {
				return errors.New("community archive contains an unexpected or unsafe file")
			}
			seen[name] = true
		default:
			return fmt.Errorf("community archive contains a non-regular entry %q of type %d", name, header.Typeflag)
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			return fmt.Errorf("read community archive entry: %w", err)
		}
	}
	for _, name := range files {
		if !seen[name] {
			return fmt.Errorf("community archive is missing %s", name)
		}
	}
	if !seenGlobalHeader {
		return errors.New("community archive is missing its Git commit metadata")
	}
	return nil
}
