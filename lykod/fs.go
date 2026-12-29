//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// doGet 支持从任意偏移开始（断点续传）与限速；SHA256 只覆盖本次发送的字节。
func (a *agent) doGet(m *wa.Msg) {
	go func() {
		id, p := m.ID, m.Path
		off := m.Offset
		f, err := os.Open(p)
		if err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "path is a directory or inaccessible"})
			return
		}
		size := st.Size()
		if off < 0 || off > size {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "invalid resume offset"})
			return
		}
		if off > 0 {
			if _, err := f.Seek(off, io.SeekStart); err != nil {
				a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
				return
			}
		}
		a.send(&wa.Msg{T: "fbegin", ID: id, Size: size, Path: p, Offset: off, ModTime: st.ModTime().Unix(), OK: true})
		buf := make([]byte, 48*1024)
		rate := m.Rate
		start := time.Now()
		var sent int64
		for {
			n, rerr := f.Read(buf)
			if n > 0 {
				a.send(&wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])})
				sent += int64(n)
				if rate > 0 {
					want := time.Duration(float64(sent) / float64(rate) * float64(time.Second))
					if d := want - time.Since(start); d > 0 {
						time.Sleep(d)
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		sha, _ := fileSHA256(p)
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: size, SHA256: sha})
	}()
}

// handlePut 支持 Resume（从远端已有大小处续写）；fack 里回实际起始偏移。
func (a *agent) handlePut(m *wa.Msg) {
	id, p := m.ID, m.Path
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		return
	}
	var off int64
	flags := os.O_CREATE | os.O_WRONLY
	if m.Resume {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			off = st.Size()
			flags |= os.O_APPEND
		} else {
			flags |= os.O_TRUNC
		}
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(p, flags, 0o644)
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		return
	}
	a.mu.Lock()
	a.uploads[id] = &upload{f: f, p: p}
	a.mu.Unlock()
	a.send(&wa.Msg{T: "fack", ID: id, OK: true, Offset: off, Path: p})
}

func (a *agent) handleChunk(id, d string) {
	b, err := base64.StdEncoding.DecodeString(d)
	if err != nil {
		return
	}
	a.mu.Lock()
	u := a.uploads[id]
	a.mu.Unlock()
	if u != nil {
		if u.pw != nil {
			if _, err := u.pw.Write(b); err != nil {
				a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
				return
			}
			if u.h != nil {
				_, _ = u.h.Write(b)
			}
			u.total += int64(len(b))
			return
		}
		if _, err := u.f.Write(b); err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		}
	}
}

func (a *agent) handleFend(id string) {
	a.mu.Lock()
	u := a.uploads[id]
	delete(a.uploads, id)
	a.mu.Unlock()
	if u == nil {
		return
	}
	if u.pw != nil {
		_ = u.pw.Close()
		if err := <-u.done; err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			return
		}
		sha := ""
		if u.h != nil {
			sha = hex.EncodeToString(u.h.Sum(nil))
		}
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: u.total, SHA256: sha})
		return
	}
	_ = u.f.Close()
	st, err := os.Stat(u.p)
	var sz int64
	if err == nil {
		sz = st.Size()
	}
	sha, _ := fileSHA256(u.p)
	a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: sz, SHA256: sha})
}

func (a *agent) doLs(m *wa.Msg) {
	p := m.Path
	if p == "" {
		p = "."
	}
	fi, err := os.Stat(p)
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
		return
	}
	if !fi.IsDir() {
		a.send(&wa.Msg{
			T: "ls", ID: m.ID, Path: p, OK: true,
			Entries: []wa.Entry{{Name: filepath.Base(p), Dir: false, Size: fi.Size(), MTime: fi.ModTime().Unix()}},
		})
		return
	}
	entries := make([]wa.Entry, 0, 32)
	if m.Recursive {
		root := filepath.Clean(p)
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, werr error) error {
			if werr != nil || path == root {
				return nil
			}
			rel, rerr := filepath.Rel(root, path)
			if rerr != nil {
				return nil
			}
			e := wa.Entry{Name: filepath.ToSlash(rel), Dir: d.IsDir()}
			if info, ierr := d.Info(); ierr == nil && !d.IsDir() {
				e.Size = info.Size()
				e.MTime = info.ModTime().Unix()
			}
			entries = append(entries, e)
			return nil
		})
	} else {
		des, derr := os.ReadDir(p)
		if derr != nil {
			a.send(&wa.Msg{T: "err", ID: m.ID, Msg: derr.Error()})
			return
		}
		for _, d := range des {
			e := wa.Entry{Name: d.Name(), Dir: d.IsDir()}
			if info, ierr := d.Info(); ierr == nil {
				e.MTime = info.ModTime().Unix()
				if !d.IsDir() {
					e.Size = info.Size()
				}
			}
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	a.send(&wa.Msg{T: "ls", ID: m.ID, Path: p, Entries: entries, OK: true})
}

func (a *agent) doStat(m *wa.Msg) {
	fi, err := os.Stat(m.Path)
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
		return
	}
	rep := &wa.Msg{
		T: "stat", ID: m.ID, Path: m.Path, Dir: fi.IsDir(), Size: fi.Size(),
		ModTime: fi.ModTime().Unix(), OK: true,
	}
	if m.Hash && !fi.IsDir() {
		sha, herr := fileSHA256(m.Path)
		if herr != nil {
			a.send(&wa.Msg{T: "err", ID: m.ID, Msg: herr.Error()})
			return
		}
		rep.SHA256 = sha
	}
	a.send(rep)
}
