package evidencefile

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

// DigestRegular computes a SHA-256 digest from a bounded regular file through
// one fixed descriptor, reads it twice, and rejects path, metadata,
// permission, size, or content changes observed during hashing. Unlike
// ReadRegular it does not retain the file in memory, so it is suitable for
// release archives that are about to enter a signed checksum manifest.
func DigestRegular(path, label string, secret bool, maximum int64) ([sha256.Size]byte, error) {
	return digestRegular(path, label, secret, maximum, nil)
}

func digestRegular(path, label string, secret bool, maximum int64, afterOpen func()) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if path == "" {
		return zero, fmt.Errorf("%s is required", label)
	}
	if label == "" || maximum < 1 {
		return zero, errors.New("input label and positive size bound are required")
	}
	initial, err := os.Lstat(path)
	if err != nil {
		return zero, fmt.Errorf("inspect %s: %w", label, err)
	}
	if err := validateInputInfo(initial, label, secret, maximum); err != nil {
		return zero, err
	}
	file, err := os.Open(path)
	if err != nil {
		return zero, fmt.Errorf("open %s: %w", label, err)
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return zero, fmt.Errorf("inspect opened %s: %w", label, err)
	}
	if err := validateInputInfo(opened, label, secret, maximum); err != nil || !sameInputInfo(initial, opened) {
		_ = file.Close()
		if err != nil {
			return zero, err
		}
		return zero, fmt.Errorf("%s changed before it was opened", label)
	}
	if afterOpen != nil {
		afterOpen()
	}

	digest, size, err := digestBounded(file, maximum)
	if err != nil {
		_ = file.Close()
		return zero, fmt.Errorf("hash %s: %w", label, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return zero, fmt.Errorf("rewind %s: %w", label, err)
	}
	confirmed, confirmedSize, err := digestBounded(file, maximum)
	if err != nil {
		_ = file.Close()
		return zero, fmt.Errorf("re-hash %s: %w", label, err)
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return zero, fmt.Errorf("reinspect %s: %w", label, err)
	}
	if err := file.Close(); err != nil {
		return zero, fmt.Errorf("close %s: %w", label, err)
	}
	current, err := os.Lstat(path)
	if err != nil {
		return zero, fmt.Errorf("reinspect path for %s: %w", label, err)
	}
	if err := validateInputInfo(after, label, secret, maximum); err != nil {
		return zero, err
	}
	if err := validateInputInfo(current, label, secret, maximum); err != nil {
		return zero, err
	}
	if !sameInputInfo(opened, after) || !sameInputInfo(opened, current) ||
		size != opened.Size() || confirmedSize != size || digest != confirmed {
		return zero, fmt.Errorf("%s changed while it was being hashed", label)
	}
	return digest, nil
}

// ReadRegular reads a bounded input through one fixed file descriptor and
// rejects path replacement, permission changes, size changes, or content
// changes observed during the read.
func ReadRegular(path, label string, secret bool, maximum int64) ([]byte, error) {
	return readRegular(path, label, secret, maximum, nil)
}

func readRegular(path, label string, secret bool, maximum int64, afterOpen func()) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%s is required", label)
	}
	if label == "" || maximum < 1 {
		return nil, errors.New("input label and positive size bound are required")
	}
	initial, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", label, err)
	}
	if err := validateInputInfo(initial, label, secret, maximum); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect opened %s: %w", label, err)
	}
	if err := validateInputInfo(opened, label, secret, maximum); err != nil || !sameInputInfo(initial, opened) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s changed before it was opened", label)
	}
	if afterOpen != nil {
		afterOpen()
	}

	payload, err := readBounded(file, maximum)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("rewind %s: %w", label, err)
	}
	confirmed, err := confirmBounded(file, payload, maximum)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("re-read %s: %w", label, err)
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("reinspect %s: %w", label, err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close %s: %w", label, err)
	}
	current, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("reinspect path for %s: %w", label, err)
	}
	if err := validateInputInfo(after, label, secret, maximum); err != nil {
		return nil, err
	}
	if err := validateInputInfo(current, label, secret, maximum); err != nil {
		return nil, err
	}
	if !sameInputInfo(opened, after) || !sameInputInfo(opened, current) || !confirmed {
		return nil, fmt.Errorf("%s changed while it was being read", label)
	}
	return payload, nil
}

func confirmBounded(reader io.Reader, expected []byte, maximum int64) (bool, error) {
	limited := &io.LimitedReader{R: reader, N: maximum + 1}
	buffer := make([]byte, 32<<10)
	offset := 0
	for {
		read, err := limited.Read(buffer)
		if read > 0 {
			if offset+read > len(expected) || !bytes.Equal(buffer[:read], expected[offset:offset+read]) {
				return false, nil
			}
			offset += read
		}
		if errors.Is(err, io.EOF) {
			return offset == len(expected), nil
		}
		if err != nil {
			return false, err
		}
	}
}

func validateInputInfo(info os.FileInfo, label string, secret bool, maximum int64) error {
	permissions := info.Mode().Perm()
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maximum ||
		permissions&0o022 != 0 || secret && (permissions&0o177 != 0 || permissions&0o400 == 0) {
		suffix := " and not group- or world-writable"
		if secret {
			suffix = ", not group- or world-writable, and use mode 0400 or 0600"
		}
		return fmt.Errorf("%s must be a non-empty regular non-symlink file no larger than %d bytes%s", label, maximum, suffix)
	}
	return nil
}

func sameInputInfo(left, right os.FileInfo) bool {
	return os.SameFile(left, right) && left.Size() == right.Size() &&
		left.Mode() == right.Mode() && left.ModTime().Equal(right.ModTime())
}

func readBounded(reader io.Reader, maximum int64) ([]byte, error) {
	limited := &io.LimitedReader{R: reader, N: maximum + 1}
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) > maximum {
		return nil, errors.New("input exceeds size limit")
	}
	return payload, nil
}

func digestBounded(reader io.Reader, maximum int64) ([sha256.Size]byte, int64, error) {
	var digest [sha256.Size]byte
	hasher := sha256.New()
	limited := &io.LimitedReader{R: reader, N: maximum + 1}
	size, err := io.Copy(hasher, limited)
	if err != nil {
		return digest, size, err
	}
	if size > maximum {
		return digest, size, errors.New("input exceeds size limit")
	}
	copy(digest[:], hasher.Sum(nil))
	return digest, size, nil
}
