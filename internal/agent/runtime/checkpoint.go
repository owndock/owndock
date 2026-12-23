package agentruntime

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Kept in the Agent's private state, never on the application volume.
type checkpoint struct {
	ID, Key, Temp     string
	Upload, Done      bool
	Position, Size    int64
	Dev, Inode        uint64
	Modified, Expires time.Time
}

func (p *transferPool) record(id string) string {
	return filepath.Join(p.state, fmt.Sprintf("%x.json", sha256.Sum256([]byte(id))))
}

func (p *transferPool) save(id string, f *fileTransfer, upload bool) error {
	if p.state == "" {
		return nil
	}
	if upload {
		if err := f.file.Sync(); err != nil {
			return err
		}
	}
	info, err := f.file.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	c := checkpoint{ID: id, Key: f.key, Temp: f.temp, Upload: upload, Done: f.pos == f.size, Position: f.pos, Size: f.size, Dev: uint64(st.Dev), Inode: uint64(st.Ino), Modified: info.ModTime(), Expires: time.Now().Add(30 * time.Minute)}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(p.state, ".writing-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	ce := tmp.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	return os.Rename(tmp.Name(), p.record(id))
}

func (p *transferPool) restore(dir, org, host string) error {
	p.state = filepath.Join(dir, fmt.Sprintf("transfers-%x", sha256.Sum256([]byte(org+"\x00"+host))))
	if err := os.MkdirAll(p.state, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(p.state)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active = make(map[string]*fileTransfer)
	p.done = make(map[string]receipt)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := filepath.Join(p.state, entry.Name())
		if strings.HasPrefix(entry.Name(), ".writing-") {
			os.Remove(name)
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		var c checkpoint
		if json.Unmarshal(data, &c) != nil || name != p.record(c.ID) || !p.reopen(c) {
			os.Remove(name)
		}
	}
	return nil
}

func (p *transferPool) reopen(c checkpoint) bool {
	parts := strings.Split(c.Key, "\x00")
	if len(parts) != 5 || c.Position < 0 || c.Position > c.Size || (c.Temp != "") != (c.Upload && !c.Done) {
		return false
	}
	root, err := os.OpenRoot(parts[2])
	if err != nil {
		return false
	}
	if parts[3] != "" {
		sub, err := root.OpenRoot(parts[3])
		root.Close()
		if err != nil {
			return false
		}
		root = sub
	}
	name, mode := parts[4], os.O_RDONLY
	if c.Temp != "" {
		name, mode = c.Temp, os.O_WRONLY
	}
	file, err := root.OpenFile(name, mode|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		root.Close()
		return false
	}
	keep := false
	defer func() {
		if !keep {
			file.Close()
			root.Close()
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	st := info.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != c.Dev || uint64(st.Ino) != c.Inode || !info.ModTime().Equal(c.Modified) {
		return false
	}
	ttl := time.Until(c.Expires)
	if ttl <= 0 {
		if c.Temp != "" {
			root.Remove(c.Temp)
		}
		return false
	}
	if c.Done {
		if info.Size() != c.Size || len(p.done) >= 512 {
			return false
		}
		p.done[c.ID] = receipt{c.Key, c.Upload, info, c.Expires}
		return true
	}
	if len(p.active) >= 8 {
		return false
	}
	if c.Upload {
		if info.Size() != c.Position || st.Nlink != 1 {
			return false
		}
		if _, err = file.Seek(c.Position, 0); err != nil {
			return false
		}
	} else if info.Size() != c.Size {
		return false
	}
	f := &fileTransfer{key: c.Key, file: file, root: root, temp: c.Temp, pos: c.Position, size: c.Size, modified: c.Modified, persisted: true}
	p.active[c.ID] = f
	keep = true
	p.expire(c.ID, f, ttl)
	return true
}

func (p *transferPool) expire(id string, f *fileTransfer, ttl time.Duration) {
	offset := f.pos
	f.timer = time.AfterFunc(ttl, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.active[id] == f && f.pos == offset {
			p.close(id)
		}
	})
}

// Called with the pool lock held.
func (p *transferPool) purgeReceipts(now time.Time) {
	for id, r := range p.done {
		if !now.Before(r.expires) {
			delete(p.done, id)
			if p.state != "" {
				os.Remove(p.record(id))
			}
		}
	}
}
