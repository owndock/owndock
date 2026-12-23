package agentruntime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"os"
	"path"
	"sync"
	"syscall"
	"time"
)

type fileTransfer struct {
	persisted bool
	root      *os.Root
	file      *os.File
	temp      string
	key       string
	pos, size int64
	modified  time.Time
	timer     *time.Timer
}
type receipt struct {
	key     string
	upload  bool
	info    os.FileInfo
	expires time.Time
}
type transferPool struct {
	state  string
	done   map[string]receipt
	mu     sync.Mutex
	active map[string]*fileTransfer
}

func (p *transferPool) shutdown() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, f := range p.active {
		if f.persisted {
			f.timer.Stop()
			f.file.Close()
			f.root.Close()
			delete(p.active, id)
			continue
		}
		p.close(id)
	}
}
func (p *transferPool) close(id string) {
	f := p.active[id]
	if f == nil {
		return
	}
	if f.timer != nil {
		f.timer.Stop()
	}
	if f.persisted {
		if _, ok := p.done[id]; !ok {
			os.Remove(p.record(id))
		}
	}
	f.file.Close()
	if f.temp != "" {
		f.root.Remove(f.temp)
	}
	f.root.Close()
	delete(p.active, id)
}
func (p *transferPool) part(base string, x agentprotocol.ContainerControl, out *agentprotocol.ContainerView) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := x.Task
	v := t.Transfer
	key := x.RuntimeID + "\x00" + t.Mount + "\x00" + base + "\x00" + t.Dir + "\x00" + t.File
	id := v.ID
	f := p.active[id]
	if f != nil && f.key != key {
		return false
	}
	if x.Action == "cancel_part" {
		p.close(id)
		return true
	}
	upload := x.Action == "put_part"
	if f == nil {
		p.purgeReceipts(time.Now())
		r, replay := p.done[id]
		if replay && (r.key != key || r.upload != upload || !v.Resume) {
			return false
		}
		if !replay && (v.Offset != 0 || len(p.active) >= 8) {
			return false
		}
		root, err := os.OpenRoot(base)
		if err != nil {
			return false
		}
		if t.Dir != "" {
			sub, err := root.OpenRoot(t.Dir)
			root.Close()
			if err != nil {
				return false
			}
			root = sub
		}
		f = &fileTransfer{root: root, key: key, size: v.Size}
		st, err := root.Lstat(t.File)
		if err != nil && (!upload || !os.IsNotExist(err)) || err == nil && !st.Mode().IsRegular() {
			root.Close()
			return false
		}
		if replay {
			defer root.Close()
			if err != nil || !os.SameFile(st, r.info) || !st.ModTime().Equal(r.info.ModTime()) || st.Size() != r.info.Size() || st.Size()-v.Offset > 512<<10 || v.Offset > st.Size() || ((upload || v.Offset != 0) && st.Size() != v.Size) {
				return false
			}
			file, err := root.OpenFile(t.File, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return false
			}
			defer file.Close()
			opened, err := file.Stat()
			if err != nil || !os.SameFile(st, opened) {
				return false
			}
			data := make([]byte, min(32768, st.Size()-v.Offset))
			if _, err := file.ReadAt(data, v.Offset); err != nil {
				return false
			}
			out.Size = st.Size()
			if upload {
				raw, err := base64.StdEncoding.DecodeString(t.Data)
				return err == nil && bytes.Equal(data, raw)
			}
			out.Data = base64.StdEncoding.EncodeToString(data)
			return true
		}
		if upload {
			var b [16]byte
			rand.Read(b[:])
			f.temp = ".owndock-part-" + hex.EncodeToString(b[:])
			f.file, err = root.OpenFile(f.temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		} else {
			f.file, err = root.OpenFile(t.File, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err == nil {
				st, err = f.file.Stat()
				if err != nil || !st.Mode().IsRegular() || st.Size() > agentprotocol.MaxTransfer {
					f.file.Close()
					root.Close()
					return false
				}
				f.size = st.Size()
				f.modified = st.ModTime()
			}
		}
		if err != nil {
			root.Close()
			return false
		}
		if p.active == nil {
			p.active = make(map[string]*fileTransfer)
		}
		p.active[id] = f
	}
	// An interrupted HTTP request can leave the Agent up to one HTTP block ahead.
	// Only rewind to an acknowledged boundary for this session, file and direction.
	if v.Resume && v.Offset < f.pos && v.Offset%(512<<10) == 0 && f.pos-v.Offset <= 512<<10 && (f.temp != "") == upload && (v.Size == f.size || !upload && v.Offset == 0) {
		if upload {
			if f.file.Truncate(v.Offset) != nil {
				return false
			}
			if _, err := f.file.Seek(v.Offset, 0); err != nil {
				return false
			}
		}
		f.pos = v.Offset
	}
	if f.pos != v.Offset || (f.temp != "") != upload || (upload || v.Offset != 0) && v.Size != f.size {
		return false
	}
	out.Size = f.size
	complete := false
	defer func() {
		if !complete || f.pos == f.size {
			p.close(id)
			return
		}
		if f.timer != nil {
			f.timer.Stop()
		}
		p.expire(id, f, 30*time.Minute)
	}()
	if upload {
		data, err := base64.StdEncoding.Strict().DecodeString(t.Data)
		if err != nil {
			return false
		}
		n, err := f.file.Write(data)
		if err != nil {
			return false
		}
		f.pos += int64(n)
		if f.pos == f.size {
			st, err := f.root.Lstat(f.temp)
			opened, statErr := f.file.Stat()
			if err != nil || statErr != nil || !os.SameFile(st, opened) || st.Size() != f.size || f.file.Chmod(0644) != nil || f.file.Sync() != nil || f.root.Rename(f.temp, path.Base(t.File)) != nil {
				return false
			}
			f.temp = ""
		}
	} else {
		data := make([]byte, min(32768, f.size-f.pos))
		n, err := f.file.ReadAt(data, f.pos)
		st, statErr := f.file.Stat()
		current, currentErr := f.root.Lstat(t.File)
		if err != nil || statErr != nil || currentErr != nil || !os.SameFile(current, st) || n != len(data) || st.Size() != f.size || !st.ModTime().Equal(f.modified) {
			return false
		}
		f.pos += int64(n)
		out.Data = base64.StdEncoding.EncodeToString(data)
	}
	if v.Resume && p.state != "" {
		if p.save(id, f, upload) != nil {
			return false
		}
		f.persisted = true
	}
	if v.Resume && f.pos == f.size {
		if info, err := f.file.Stat(); err == nil {
			if p.done == nil {
				p.done = make(map[string]receipt)
			}
			if len(p.done) >= 512 {
				var oldest string
				for token, r := range p.done {
					if oldest == "" || r.expires.Before(p.done[oldest].expires) {
						oldest = token
					}
				}
				delete(p.done, oldest)
				if p.state != "" {
					os.Remove(p.record(oldest))
				}
			}
			p.done[id] = receipt{key, upload, info, time.Now().Add(30 * time.Minute)}
		}
	}
	complete = true
	return true
}
