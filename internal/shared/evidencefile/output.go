package evidencefile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ValidateNewOutput fails before an acceptance run starts when its evidence
// cannot be written to a new, explicitly selected file. The final writer must
// still use O_EXCL because the path can change after this preflight check.
func ValidateNewOutput(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("output is required; acceptance evidence must be written to a new file")
	}
	if filepath.Clean(path) != path {
		return errors.New("output must be a clean path without trailing or parent-directory components")
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("output already exists; acceptance evidence is immutable")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output: %w", err)
	}

	directory := filepath.Dir(filepath.Clean(path))
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect output directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("output directory must be an existing non-symlink directory")
	}
	return nil
}

// WriteJSON writes one immutable JSON evidence document. A failed write or
// durability check removes only the inode created by this call, so a retry is
// never forced to treat a partial document as valid evidence.
func WriteJSON(path string, value any) error {
	if err := ValidateNewOutput(path); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode evidence JSON: %w", err)
	}
	payload = append(payload, '\n')
	return writeNew(path, payload, 0o600, func(file *os.File) error { return file.Sync() }, func(directory *os.File) error { return directory.Sync() }, nil)
}

// WritePrivate writes one immutable, mode-0600 non-JSON evidence file through
// the same directory-bound and durable output path as WriteJSON. It is used by
// conformance fixtures whose protocol artifacts are PEM or canonical request
// bytes rather than JSON documents.
func WritePrivate(path string, payload []byte) error {
	if err := ValidateNewOutput(path); err != nil {
		return err
	}
	return writeNew(path, payload, 0o600, func(file *os.File) error { return file.Sync() }, func(directory *os.File) error { return directory.Sync() }, nil)
}

// WritePublic writes one immutable, mode-0644 public conformance artifact. It
// is deliberately separate from WritePrivate so callers must make the
// confidentiality decision explicit instead of passing an arbitrary mode.
func WritePublic(path string, payload []byte) error {
	if err := ValidateNewOutput(path); err != nil {
		return err
	}
	return writeNew(path, payload, 0o644, func(file *os.File) error { return file.Sync() }, func(directory *os.File) error { return directory.Sync() }, nil)
}

// WritePublicStream creates one immutable, mode-0644 public artifact without
// buffering it in this package. The producer only receives an io.Writer, so it
// cannot close or replace the directory-bound file. Producer failures remove
// the partial inode through the original directory handle.
func WritePublicStream(path string, produce func(io.Writer) error) error {
	if produce == nil {
		return errors.New("public artifact producer is required")
	}
	if err := ValidateNewOutput(path); err != nil {
		return err
	}
	return writeNewWith(path, 0o644, produce, func(file *os.File) error { return file.Sync() }, func(directory *os.File) error { return directory.Sync() }, nil)
}

func writeNew(path string, payload []byte, mode os.FileMode, syncFile, syncDirectory func(*os.File) error, afterRootOpen func()) (returnErr error) {
	return writeNewWith(path, mode, func(writer io.Writer) error {
		written, err := writer.Write(payload)
		if err != nil {
			return err
		}
		if written != len(payload) {
			return io.ErrShortWrite
		}
		return nil
	}, syncFile, syncDirectory, afterRootOpen)
}

type writerOnly struct{ io.Writer }

func writeNewWith(path string, mode os.FileMode, produce func(io.Writer) error, syncFile, syncDirectory func(*os.File) error, afterRootOpen func()) (returnErr error) {
	directoryPath := filepath.Dir(path)
	directoryBefore, err := os.Lstat(directoryPath)
	if err != nil || !directoryBefore.IsDir() || directoryBefore.Mode()&os.ModeSymlink != 0 {
		return errors.New("output directory must remain an existing non-symlink directory")
	}
	root, err := os.OpenRoot(directoryPath)
	if err != nil {
		return fmt.Errorf("open evidence output directory: %w", err)
	}
	completed := false
	var opened os.FileInfo
	name := filepath.Base(path)
	defer func() {
		if !completed && opened != nil {
			removeOwned(root, name, opened)
		}
		_ = root.Close()
	}()
	directoryOpened, err := root.Stat(".")
	if err != nil || !os.SameFile(directoryBefore, directoryOpened) {
		return errors.New("output directory changed before it was opened")
	}
	if afterRootOpen != nil {
		afterRootOpen()
	}

	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create evidence output: %w", err)
	}
	opened, err = file.Stat()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("inspect evidence output: %w", err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect evidence output: %w", err)
	}
	fileOpen := true
	defer func() {
		if fileOpen {
			_ = file.Close()
		}
	}()

	if err := produce(writerOnly{Writer: file}); err != nil {
		return fmt.Errorf("write evidence output: %w", err)
	}
	if err := syncFile(file); err != nil {
		return fmt.Errorf("sync evidence output: %w", err)
	}
	if err := file.Close(); err != nil {
		fileOpen = false
		return fmt.Errorf("close evidence output: %w", err)
	}
	fileOpen = false

	directory, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open evidence output directory: %w", err)
	}
	if err := syncDirectory(directory); err != nil {
		_ = directory.Close()
		return fmt.Errorf("sync evidence output directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close evidence output directory: %w", err)
	}
	directoryCurrent, err := os.Lstat(directoryPath)
	if err != nil || !directoryCurrent.IsDir() || directoryCurrent.Mode()&os.ModeSymlink != 0 || !os.SameFile(directoryBefore, directoryCurrent) {
		return errors.New("output directory changed while evidence was being written")
	}
	outputCurrent, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, outputCurrent) {
		return errors.New("output path changed while evidence was being written")
	}
	completed = true
	return nil
}

func removeOwned(root *os.Root, name string, opened os.FileInfo) {
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, current) {
		return
	}
	if root.Remove(name) != nil {
		return
	}
	directory, err := root.Open(".")
	if err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
}
