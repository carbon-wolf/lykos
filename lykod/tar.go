package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// writeTarDir 把 root 目录递归打包进 tar.Writer（目录项也写入以保留空目录）。
func writeTarDir(tw *tar.Writer, root string) (int, int64, error) {
	root = filepath.Clean(root)
	files := 0
	var total int64
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if path == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		name := filepath.ToSlash(rel)
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if d.IsDir() {
			hdr := &tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: info.ModTime()}
			return tw.WriteHeader(hdr)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		hdr := &tar.Header{
			Name: name, Typeflag: tar.TypeReg, Mode: int64(info.Mode().Perm()),
			Size: info.Size(), ModTime: info.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			return nil // 单个文件打不开就跳过，不中断整个归档
		}
		n, cerr := io.Copy(tw, f)
		_ = f.Close()
		if cerr != nil {
			return cerr
		}
		files++
		total += n
		return nil
	})
	return files, total, err
}

// safeJoinTar 把 tar 内路径安全拼到 root 下，拒绝 ../ 越界。
func safeJoinTar(root, name string) (string, bool) {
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

// extractTar 把 tar 流解包到 root，保留文件修改时间。
func extractTar(tr *tar.Reader, root string) (int, int64, error) {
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
		dst, ok := safeJoinTar(root, hdr.Name)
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
		default:
			// 忽略符号链接/设备等特殊条目
		}
	}
	return files, total, nil
}

// doTarGet：把远端目录打包成 tar（可选 gzip）后经 fbegin/fchunk/fend 流式发给控制端。
func (a *agent) doTarGet(m *wa.Msg) {
	go func() {
		id, root := m.ID, m.Path
		fi, err := os.Stat(root)
		if err != nil || !fi.IsDir() {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "e10"})
			return
		}
		a.send(&wa.Msg{T: "fbegin", ID: id, Path: root, OK: true})
		pr, pw := io.Pipe()
		werrCh := make(chan error, 1)
		go func() {
			var w io.Writer = pw
			var gz *gzip.Writer
			if m.Gzip || m.State == "gz" {
				gz = gzip.NewWriter(pw)
				w = gz
			}
			tw := tar.NewWriter(w)
			_, _, werr := writeTarDir(tw, root)
			if cerr := tw.Close(); werr == nil {
				werr = cerr
			}
			if gz != nil {
				if cerr := gz.Close(); werr == nil {
					werr = cerr
				}
			}
			pw.CloseWithError(werr)
			werrCh <- werr
		}()
		h := sha256.New()
		buf := make([]byte, 48*1024)
		var total int64
		for {
			// io.ReadFull 凑满整块再发：避免 gzip 小 flush 经无缓冲 pipe 产生大量碎块撑爆 ctld 队列
			n, rerr := io.ReadFull(pr, buf)
			if n > 0 {
				h.Write(buf[:n])
				total += int64(n)
				a.send(&wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])})
			}
			if rerr != nil {
				break
			}
		}
		<-werrCh
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: total, SHA256: hex.EncodeToString(h.Sum(nil))})
	}()
}

// handleTarPut：接收控制端发来的 tar 流（可选 gzip）并流式解包到远端目录。
func (a *agent) handleTarPut(m *wa.Msg) {
	id, root := m.ID, m.Path
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	gzipOn := m.Gzip || m.State == "gz"
	go func() {
		var r io.Reader = pr
		if gzipOn {
			zr, err := gzip.NewReader(pr)
			if err != nil {
				_, _ = io.Copy(io.Discard, pr)
				done <- err
				return
			}
			r = zr
		}
		_, _, err := extractTar(tar.NewReader(r), root)
		if err != nil {
			_, _ = io.Copy(io.Discard, pr)
		}
		done <- err
	}()
	a.mu.Lock()
	a.uploads[id] = &upload{pw: pw, done: done, h: sha256.New()}
	a.mu.Unlock()
	a.send(&wa.Msg{T: "fack", ID: id, OK: true, Path: root})
}

// doChtimes 设置远端文件修改时间（同步时保持 mtime 一致）。
func (a *agent) doChtimes(m *wa.Msg) {
	t := time.Unix(m.ModTime, 0)
	_ = os.Chtimes(m.Path, t, t)
}
