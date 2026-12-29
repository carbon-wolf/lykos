package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// extractTarStream 把 tar 流解包到 root，保留 mtime；返回文件数与字节数。
func extractTarStream(tr *tar.Reader, root string) (int, int64, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return 0, 0, err
	}
	files := 0
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, total, err
		}
		dst, ok := safeJoinLocal(root, hdr.Name)
		if !ok {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return files, total, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return files, total, err
			}
			f, oerr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if oerr != nil {
				return files, total, oerr
			}
			n, cerr := io.Copy(f, tr)
			_ = f.Close()
			if cerr != nil {
				return files, total, cerr
			}
			if !hdr.ModTime.IsZero() {
				_ = os.Chtimes(dst, hdr.ModTime, hdr.ModTime)
			}
			files++
			total += n
		}
	}
	return files, total, nil
}

func safeJoinLocal(root, name string) (string, bool) {
	name = filepath.FromSlash(name)
	if filepath.IsAbs(name) || strings.Contains(name, ":") {
		return "", false
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return filepath.Join(root, clean), true
}

// writeTarLocal 把本地目录打包进 tar.Writer（目录项一并写入以保留空目录）。
func writeTarLocal(tw *tar.Writer, root string) error {
	root = filepath.Clean(root)
	return filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		name := filepath.ToSlash(rel)
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: info.ModTime()})
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: int64(info.Mode().Perm()), Size: info.Size(), ModTime: info.ModTime()}); err != nil {
			return err
		}
		f, oerr := os.Open(p)
		if oerr != nil {
			return nil
		}
		_, cerr := io.Copy(tw, f)
		_ = f.Close()
		return cerr
	})
}

// tarGet 从远端目录拉取 tar 流（可选 gzip），边收边解包到 localDir，只走 WSS 控制通道。
func (c *ctl) tarGet(agentID, remoteDir, localDir string, opts xferOpts, timeout time.Duration) (*treeOut, int) {
	res := &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, Mode: "tar"}
	if opts.Compress {
		res.Mode = "tar-gzip"
	}
	id := c.nextID("tg")
	ch := c.subscribe(id)
	defer c.unsubscribe(id)
	// 压缩标志走 State="gz" 而非 Gzip 字段（避免经旧版 ctld 转发时因未知 tag 被丢弃）
	tstate := ""
	if opts.Compress {
		tstate = "gz"
	}
	c.send(&wa.Msg{T: "tar", Agent: agentID, ID: id, Path: remoteDir, State: tstate})

	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	var pr *io.PipeReader
	var pw *io.PipeWriter
	extractDone := make(chan error, 1)
	var files int
	var bytes int64
	started := false
	wireHash := sha256.New()

	startExtract := func() {
		pr, pw = io.Pipe()
		started = true
		go func() {
			var r io.Reader = pr
			if opts.Compress {
				zr, zerr := gzip.NewReader(pr)
				if zerr != nil {
					extractDone <- zerr
					_, _ = io.Copy(io.Discard, pr)
					return
				}
				r = zr
			}
			n, b, e := extractTarStream(tar.NewReader(r), localDir)
			files, bytes = n, b
			// 无论成功失败都排空管道剩余字节（含 tar 结束标记后的 gzip trailer），
			// 防止主循环 pw.Write 因无人读取而永久阻塞。
			_, _ = io.Copy(io.Discard, pr)
			extractDone <- e
		}()
	}
	fail := func(msg string, code int) (*treeOut, int) {
		if pw != nil {
			_ = pw.CloseWithError(errors.New(msg))
		}
		res.Error = msg
		return res, code
	}
	for {
		select {
		case m := <-ch:
			if m.ID != id {
				continue
			}
			switch m.T {
			case "fbegin":
				if !started {
					startExtract()
				}
			case "fchunk":
				if !started {
					return fail("tar: chunk before fbegin", exitFailed)
				}
				b, derr := base64.StdEncoding.DecodeString(m.D)
				if derr != nil {
					continue
				}
				_, _ = wireHash.Write(b)
				if _, werr := pw.Write(b); werr != nil {
					return fail("tar extract: "+werr.Error(), exitFailed)
				}
			case "fend":
				if pw != nil {
					_ = pw.Close()
				}
				var eerr error
				if started {
					eerr = <-extractDone
				}
				if eerr != nil {
					return fail("tar extract: "+eerr.Error(), exitFailed)
				}
				got := hex.EncodeToString(wireHash.Sum(nil))
				if m.SHA256 != "" && got != m.SHA256 {
					return fail("tar sha256 mismatch", exitFailed)
				}
				res.OK, res.Files, res.Bytes = true, files, bytes
				return res, exitOK
			case "err":
				if pw != nil {
					_ = pw.CloseWithError(errors.New(m.Msg))
				}
				return fail(m.Msg, exitFailed)
			}
		case <-c.doneCh:
			return fail("connection closed", exitNoAgent)
		case <-dl:
			return fail("timeout", exitTimeout)
		}
	}
}

// tarPut 把本地目录打包成 tar 流（可选 gzip）上传，由 agent 边收边解包到 remoteDir。
func (c *ctl) tarPut(agentID, localDir, remoteDir string, opts xferOpts, timeout time.Duration) (*treeOut, int) {
	res := &treeOut{Agent: agentID, Local: localDir, Remote: remoteDir, Mode: "tar"}
	if opts.Compress {
		res.Mode = "tar-gzip"
	}
	fi, err := os.Stat(localDir)
	if err != nil || !fi.IsDir() {
		res.Error = "not a local directory: " + localDir
		return res, exitFailed
	}
	files, totalBytes := 0, int64(0)
	_ = filepath.WalkDir(localDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil {
			files++
			totalBytes += info.Size()
		}
		return nil
	})
	id := c.nextID("tp")
	tstate := ""
	if opts.Compress {
		tstate = "gz"
	}
	c.send(&wa.Msg{T: "tarput", Agent: agentID, ID: id, Path: remoteDir, State: tstate})
	m, werr := c.waitMsg(agentID, id, []string{"fack", "err"}, 20*time.Second)
	if werr != nil {
		res.Error = werr.Error()
		return res, errCode(werr)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}

	pr, pw := io.Pipe()
	werrCh := make(chan error, 1)
	go func() {
		var w io.Writer = pw
		var gz *gzip.Writer
		if opts.Compress {
			gz = gzip.NewWriter(pw)
			w = gz
		}
		tw := tar.NewWriter(w)
		we := writeTarLocal(tw, localDir)
		if cerr := tw.Close(); we == nil {
			we = cerr
		}
		if gz != nil {
			if cerr := gz.Close(); we == nil {
				we = cerr
			}
		}
		_ = pw.CloseWithError(we)
		werrCh <- we
	}()
	h := sha256.New()
	buf := make([]byte, 48*1024)
	for {
		n, rerr := io.ReadFull(pr, buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			c.send(&wa.Msg{T: "fchunk", Agent: agentID, ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])})
		}
		if rerr != nil {
			break
		}
	}
	<-werrCh
	c.send(&wa.Msg{T: "fend", Agent: agentID, ID: id})
	m, werr = c.waitMsg(agentID, id, []string{"fend", "err"}, timeout)
	if werr != nil {
		res.Error = werr.Error()
		return res, errCode(werr)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	got := hex.EncodeToString(h.Sum(nil))
	if m.SHA256 != "" && got != m.SHA256 {
		res.Error = "tar sha256 mismatch"
		return res, exitFailed
	}
	res.OK, res.Files, res.Bytes = true, files, totalBytes
	return res, exitOK
}
