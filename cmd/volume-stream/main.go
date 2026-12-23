// volume-stream handles an offline, dedicated Docker local volume.
// Only ordinary files and directories are supported. Never extract into a live tree.
package main

import (
	"archive/tar"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

func export(root *os.Root, out io.Writer) error {
	w := tar.NewWriter(out)
	err := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		stat := st.Sys().(*syscall.Stat_t)
		if !st.IsDir() && (!st.Mode().IsRegular() || stat.Nlink != 1) {
			return fmt.Errorf("unsupported file type")
		}
		h := &tar.Header{Name: path, Mode: int64(st.Mode().Perm()), Uid: int(stat.Uid), Gid: int(stat.Gid), Typeflag: tar.TypeReg, ModTime: st.ModTime().UTC(), Size: st.Size(), Format: tar.FormatPAX}
		if st.IsDir() {
			h.Typeflag = tar.TypeDir
			h.Size = 0
		}
		if e = w.WriteHeader(h); e != nil || st.IsDir() {
			return e
		}
		f, e := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		actual, e := f.Stat()
		if e != nil || !os.SameFile(actual, st) {
			return fmt.Errorf("source changed")
		}
		_, e = io.Copy(w, f)
		return e
	})
	if err != nil {
		return err
	}
	return w.Close()
}
func restore(root *os.Root, in io.Reader) error {
	list, e := fs.ReadDir(root.FS(), ".")
	if e != nil || len(list) != 0 {
		return fmt.Errorf("requires empty destination")
	}
	r := tar.NewReader(in)
	var dirs []*tar.Header
	apply := func(h *tar.Header) error {
		if e := root.Chown(h.Name, h.Uid, h.Gid); e != nil {
			return e
		}
		if e := root.Chmod(h.Name, os.FileMode(h.Mode)); e != nil {
			return e
		}
		return root.Chtimes(h.Name, h.ModTime, h.ModTime)
	}
	for {
		h, e := r.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if !fs.ValidPath(h.Name) || h.Name == "." || h.Mode < 0 || h.Mode > 0777 || h.Uid < 0 || h.Gid < 0 {
			return fmt.Errorf("invalid metadata")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if e = root.Mkdir(h.Name, 0700); e != nil {
				return e
			}
			dirs = append(dirs, h)
		case tar.TypeReg:
			f, e := root.OpenFile(h.Name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
			if e != nil {
				return e
			}
			_, e = io.Copy(f, r)
			if e == nil {
				e = f.Sync()
			}
			ce := f.Close()
			if e != nil {
				return e
			}
			if ce != nil {
				return ce
			}
			if e = apply(h); e != nil {
				return e
			}
		default:
			return fmt.Errorf("unsupported archive type")
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if e := apply(dirs[i]); e != nil {
			return e
		}
	}
	return nil
}
func main() {
	if len(os.Args) != 3 || !regexp.MustCompile("^/var/lib/docker/volumes/[a-zA-Z0-9][a-zA-Z0-9_.-]*/_data$").MatchString(os.Args[2]) {
		os.Exit(2)
	}
	root, e := os.OpenRoot(filepath.Clean(os.Args[2]))
	if e != nil {
		os.Exit(1)
	}
	defer root.Close()
	switch os.Args[1] {
	case "export":
		e = export(root, os.Stdout)
	case "restore":
		e = restore(root, os.Stdin)
	case "digest":
		h := sha256.New()
		e = export(root, h)
		if e == nil {
			fmt.Printf("%x\n", h.Sum(nil))
		}
	default:
		os.Exit(2)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
