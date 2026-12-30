package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func baseName(p string) string {
	return path.Base(strings.ReplaceAll(p, "\\", "/"))
}

func resolveLocal(local, remote string) string {
	if local == "" {
		return baseName(remote)
	}
	if fi, err := os.Stat(local); err == nil && fi.IsDir() {
		return filepath.Join(local, baseName(remote))
	}
	return local
}

func joinRemote(root, rel string) string {
	rel = strings.ReplaceAll(rel, "/", "\\")
	if root == "" {
		return rel
	}
	return strings.TrimRight(root, "\\/") + "\\" + strings.TrimLeft(rel, "\\/")
}

// ---------- get / put ----------

type fileOut struct {
	OK          bool   `json:"ok"`
	Agent       string `json:"agent"`
	Remote      string `json:"remote,omitempty"`
	Local       string `json:"local,omitempty"`
	Size        int64  `json:"size,omitempty"`
	ResumedFrom int64  `json:"resumedFrom,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Direct      bool   `json:"direct,omitempty"`
	Mode        string `json:"mode,omitempty"` // direct / udp-relay / wss-relay（分段时带 -segN 后缀）
	P2PNote     string `json:"p2pNote,omitempty"`
	Compressed  bool   `json:"compressed,omitempty"`
	Segments    int    `json:"segments,omitempty"`
	Skipped     bool   `json:"skipped,omitempty"`
	ElapsedMs   int64  `json:"elapsedMs,omitempty"`
	Error       string `json:"error,omitempty"`
}

// getJSON 下载文件；offset>0 时要求本地已有同样长度的半截文件并追加；
// 全程对（已有前缀+新数据）做 sha256 并与远端整文件校验。
// p2pDisabled 由 --relay 设置：强制走 ctld 中继，不打洞。
var p2pDisabled bool

// transferParallel 目录递归/多文件并发传输的 worker 数；0=按文件数量/大小自适应（--parallel 指定）。
var transferParallel int

func autoWorkers(count int, totalBytes int64) int {
	if count <= 1 {
		return 1
	}
	avg := totalBytes / int64(count)
	w := 4
	if avg < 256*1024 {
		w = 8
	}
	if avg < 64*1024 && count >= 100 {
		w = 12
	}
	if w > count {
		w = count
	}
	if w > 16 {
		w = 16
	}
	return w
}

func (c *ctl) getJSON(agentID, remote, local string, offset int64, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
	localPath := resolveLocal(local, remote)
	res := &fileOut{Agent: agentID, Remote: remote, Local: localPath}
	start := time.Now()

	// 需要远端大小时先 stat（跳过判断 / 磁盘检查 / 进度 / 分段校验）
	needStat := opts.Segments > 1 || (opts.SkipExisting && !opts.Overwrite) || opts.Progress
	var rst *statOut
	rstCode := exitFailed
	if needStat {
		rst, rstCode = c.statPath(agentID, remote, opts.Segments > 1, 30*time.Second)
	}

	if opts.SkipExisting && !opts.Overwrite && offset == 0 {
		if fi, err := os.Stat(localPath); err == nil && !fi.IsDir() {
			if rstCode == exitOK && !rst.Dir && fi.Size() == rst.Size {
				if !opts.Checksum {
					res.OK, res.Size, res.Skipped = true, rst.Size, true
					res.ElapsedMs = time.Since(start).Milliseconds()
					return res, exitOK
				}
				if st, code := c.statPath(agentID, remote, true, 30*time.Second); code == exitOK && st.SHA256 != "" {
					if lsha, herr := sha256File(localPath); herr == nil && lsha == st.SHA256 {
						res.OK, res.Size, res.SHA256, res.Skipped = true, st.Size, st.SHA256, true
						res.ElapsedMs = time.Since(start).Milliseconds()
						return res, exitOK
					}
				}
			}
		}
	}

	if rstCode == exitOK && !rst.Dir {
		if need := rst.Size - offset; need > 0 {
			if err := ensureSpace(localPath, need); err != nil {
				res.Error = err.Error()
				return res, exitFailed
			}
		}
	}

	// 优先 P2P（直连打洞 → VPS UDP 中继），失败自动回落 WSS
	if !p2pDisabled && rate == 0 {
		progTotal := int64(0)
		if rstCode == exitOK && !rst.Dir && rst.Size > offset {
			progTotal = rst.Size - offset
		}
		if opts.Segments > 1 && offset == 0 && rstCode == exitOK && !rst.Dir && rst.Size > 0 {
			prog := newProgress("get "+baseName(remote), rst.Size, opts.Progress)
			sr, serr := c.p2pGetSegments(agentID, remote, localPath, rst.Size, rst.SHA256, opts.Segments, timeout, prog)
			prog.finish()
			if serr == nil {
				res.OK, res.Size, res.SHA256, res.Mode, res.Segments = true, sr.Size, sr.SHA256, sr.Mode, opts.Segments
				res.Direct = strings.HasPrefix(sr.Mode, "direct")
				res.P2PNote = sr.Note
				res.ElapsedMs = time.Since(start).Milliseconds()
				return res, exitOK
			}
			res.P2PNote = "segments: " + serr.Error()
		} else {
			gz := opts.Compress && offset == 0
			prog := newProgress("get "+baseName(remote), progTotal, opts.Progress)
			pr, perr := c.p2pGetFile(agentID, remote, localPath, offset, gz, timeout, prog)
			prog.finish()
			if perr == nil {
				res.OK, res.Size, res.SHA256, res.Mode, res.ResumedFrom = true, pr.Size, pr.SHA256, pr.Mode, offset
				res.Direct = pr.Mode == "direct"
				res.P2PNote = pr.Note
				res.Compressed = gz
				if res.SHA256 == "" {
					res.SHA256, _ = sha256File(localPath)
				}
				res.ElapsedMs = time.Since(start).Milliseconds()
				return res, exitOK
			}
			if res.P2PNote == "" {
				res.P2PNote = perr.Error()
			}
		}
	} else if !p2pDisabled && rate != 0 {
		res.P2PNote = "rate-limited transfer uses wss-relay"
	}

	// ---------- WSS 中继回落 ----------
	res.Mode = "wss-relay"
	id := c.nextID("g")
	ch := c.subscribe(id)
	defer c.unsubscribe(id)
	c.send(&wa.Msg{T: "get", Agent: agentID, ID: id, Path: remote, Offset: offset, Rate: rate})
	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	var f *os.File
	partPath := localPath
	usePart := offset == 0
	if usePart {
		partPath = localPath + ".part"
	}
	var size int64
	var totalSize int64
	var prog *progressPrinter
	h := sha256.New()
	closeF := func() {
		if f != nil {
			_ = f.Close()
			f = nil
		}
	}
	fail := func(msg string, code int) (*fileOut, int) {
		closeF()
		if usePart {
			_ = os.Remove(partPath)
		}
		if prog != nil {
			prog.finish()
		}
		res.Error = msg
		res.ElapsedMs = time.Since(start).Milliseconds()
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
				if m.Offset != offset {
					return fail(fmt.Sprintf("offset mismatch: asked %d, got %d", offset, m.Offset), exitFailed)
				}
				totalSize = m.Size
				prog = newProgress("get "+baseName(remote), totalSize-offset, opts.Progress)
				if offset > 0 {
					pf, oerr := os.Open(localPath)
					if oerr != nil {
						return fail("open local partial: "+oerr.Error(), exitFailed)
					}
					n, _ := io.Copy(h, pf)
					_ = pf.Close()
					if n != offset {
						return fail(fmt.Sprintf("local partial is %d bytes, expected %d", n, offset), exitFailed)
					}
					f, oerr = os.OpenFile(localPath, os.O_WRONLY, 0644)
					if oerr != nil {
						return fail("open local partial: "+oerr.Error(), exitFailed)
					}
					if _, serr := f.Seek(offset, io.SeekStart); serr != nil {
						return fail(serr.Error(), exitFailed)
					}
					size = offset
				} else {
					if err := ensureSpace(localPath, m.Size); err != nil {
						return fail(err.Error(), exitFailed)
					}
					var cerr error
					f, cerr = os.Create(partPath)
					if cerr != nil {
						return fail("create local file: "+cerr.Error(), exitFailed)
					}
					size = 0
				}
			case "fchunk":
				if f != nil {
					if b, derr := base64.StdEncoding.DecodeString(m.D); derr == nil {
						n, _ := f.Write(b)
						h.Write(b)
						size += int64(n)
						if prog != nil {
							prog.update(size - offset)
						}
					}
				}
			case "fend":
				closeF()
				sum := hex.EncodeToString(h.Sum(nil))
				if m.SHA256 != "" && sum != m.SHA256 {
					return fail("sha256 mismatch: remote="+m.SHA256+" local="+sum, exitFailed)
				}
				if usePart {
					if rerr := os.Rename(partPath, localPath); rerr != nil {
						_ = os.Remove(partPath)
						return fail("rename local file: "+rerr.Error(), exitFailed)
					}
				}
				if prog != nil {
					prog.finish()
				}
				res.OK = true
				res.Size = size
				res.SHA256 = sum
				res.ResumedFrom = offset
				res.ElapsedMs = time.Since(start).Milliseconds()
				return res, exitOK
			case "err":
				return fail(m.Msg, exitFailed)
			}
		case <-c.doneCh:
			return fail("connection closed", exitNoAgent)
		case <-dl:
			return fail("timeout after "+timeout.String(), exitTimeout)
		}
	}
}

// p2pGetSegments 把远端文件分成 n 段并发下载（每段独立 UDP 通道），全部写进 localPath+".part"，
// 最后校验整文件 sha256 再原子改名。
func (c *ctl) p2pGetSegments(agentID, remote, localPath string, size int64, wantSHA string, n int, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	if n < 2 {
		n = 2
	}
	if n > 16 {
		n = 16
	}
	part := localPath + ".part"
	f, err := os.Create(part)
	if err != nil {
		return p2pRes{}, err
	}
	_ = f.Close()
	if err := ensureSpace(localPath, size); err != nil {
		_ = os.Remove(part)
		return p2pRes{}, err
	}
	type seg struct {
		idx    int
		off    int64
		length int64
	}
	segSize := (size + int64(n) - 1) / int64(n)
	var segs []seg
	for i := 0; i < n; i++ {
		off := int64(i) * segSize
		if off >= size {
			break
		}
		l := segSize
		if off+l > size {
			l = size - off
		}
		segs = append(segs, seg{idx: i, off: off, length: l})
	}
	work := make(chan seg, len(segs))
	for _, s := range segs {
		work <- s
	}
	close(work)
	var mu sync.Mutex
	var firstErr error
	var modes []string
	var doneBytes int64
	var wg sync.WaitGroup
	workers := n
	if workers > len(segs) {
		workers = len(segs)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sg := range work {
				mu.Lock()
				failed := firstErr != nil
				mu.Unlock()
				if failed {
					continue
				}
				sr, rerr := c.p2pGetRange(agentID, remote, part, sg.off, sg.length, false, timeout, nil)
				mu.Lock()
				if rerr != nil {
					if firstErr == nil {
						firstErr = rerr
					}
				} else {
					modes = append(modes, sr.Mode)
				}
				mu.Unlock()
				if rerr == nil && prog != nil {
					prog.update(atomic.AddInt64(&doneBytes, sg.length))
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		_ = os.Remove(part)
		return p2pRes{}, firstErr
	}
	sha, herr := sha256File(part)
	if herr != nil {
		_ = os.Remove(part)
		return p2pRes{}, herr
	}
	if wantSHA != "" && sha != wantSHA {
		_ = os.Remove(part)
		return p2pRes{}, fmt.Errorf("sha256 mismatch: remote=%s local=%s", wantSHA, sha)
	}
	if rerr := os.Rename(part, localPath); rerr != nil {
		_ = os.Remove(part)
		return p2pRes{}, rerr
	}
	anyDirect := false
	for _, m := range modes {
		if m == "direct" {
			anyDirect = true
		}
	}
	base := "udp-relay"
	if anyDirect {
		base = "direct"
	}
	return p2pRes{SHA256: sha, Size: size, Mode: fmt.Sprintf("%s-seg%d", base, len(segs))}, nil
}

// putJSON 上传文件；opts.Resume=true 时从远端已有大小处续写；上传完用 sha256 校验远端整文件。
func (c *ctl) putJSON(agentID, local, remote string, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
	fi, err := os.Stat(local)
	if err != nil || fi.IsDir() {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "read local: not a regular file"}, exitFailed
	}
	fileSize := fi.Size()
	sum, herr := sha256File(local)
	if herr != nil {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "read local: " + herr.Error()}, exitFailed
	}
	res := &fileOut{Agent: agentID, Remote: remote, Local: local, Size: fileSize, SHA256: sum}
	start := time.Now()

	// --skip-existing：远端同大小（可选校验 sha256）则跳过
	if opts.SkipExisting && !opts.Overwrite {
		if st, code := c.statPath(agentID, remote, opts.Checksum, 30*time.Second); code == exitOK && !st.Dir && st.Size == fileSize {
			if !opts.Checksum || st.SHA256 == sum {
				res.OK, res.Skipped = true, true
				res.ElapsedMs = time.Since(start).Milliseconds()
				return res, exitOK
			}
		}
	}

	// 优先 P2P（直连/UDP 中继）
	if !p2pDisabled && rate == 0 {
		offset := int64(0)
		if opts.Resume {
			if st, code := c.statPath(agentID, remote, false, 30*time.Second); code == exitOK && !st.Dir {
				if st.Size > fileSize {
					res.Error = fmt.Sprintf("remote is %d bytes, larger than local %d; not resuming", st.Size, fileSize)
					return res, exitFailed
				}
				if st.Size == fileSize {
					if hst, hcode := c.statPath(agentID, remote, true, 30*time.Second); hcode == exitOK && hst.SHA256 == sum {
						res.OK, res.Skipped = true, true
						res.ElapsedMs = time.Since(start).Milliseconds()
						return res, exitOK
					}
					res.Error = "remote file has same size but different content; use --overwrite"
					return res, exitFailed
				}
				offset = st.Size
			}
		}
		gz := opts.Compress && offset == 0
		prog := newProgress("put "+baseName(local), fileSize-offset, opts.Progress)
		pr, perr := c.p2pPutFile(agentID, remote, local, offset, gz, timeout, prog)
		prog.finish()
		if perr == nil {
			res.OK, res.Mode, res.P2PNote, res.ResumedFrom, res.Compressed = true, pr.Mode, pr.Note, offset, gz
			res.Direct = pr.Mode == "direct"
			res.ElapsedMs = time.Since(start).Milliseconds()
			return res, exitOK
		}
		res.P2PNote = perr.Error()
	}
	res.Mode = "wss-relay"

	// ---------- WSS 中继回落（流式读本地文件，不整文件进内存）----------
	prog := newProgress("put "+baseName(local), fileSize, opts.Progress)
	id := c.nextID("p")
	c.send(&wa.Msg{T: "put", Agent: agentID, ID: id, Path: remote, Size: fileSize, Resume: opts.Resume})
	m, err := c.waitMsg(agentID, id, []string{"fack", "err"}, timeout)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	off := int64(0)
	if opts.Resume {
		off = m.Offset
	}
	if off < 0 {
		off = 0
	}
	if off > fileSize {
		res.Error = fmt.Sprintf("remote is %d bytes, larger than local %d; not resuming", off, fileSize)
		return res, exitFailed
	}
	res.ResumedFrom = off
	lf, oerr := os.Open(local)
	if oerr != nil {
		res.Error = "open local: " + oerr.Error()
		return res, exitFailed
	}
	defer lf.Close()
	if off > 0 {
		if _, serr := lf.Seek(off, io.SeekStart); serr != nil {
			res.Error = serr.Error()
			return res, exitFailed
		}
	}
	const chunk = 36 * 1024
	buf := make([]byte, chunk)
	sent := int64(0)
	sendStart := time.Now()
	for {
		n, rerr := lf.Read(buf)
		if n > 0 {
			c.send(&wa.Msg{T: "fchunk", Agent: agentID, ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])})
			sent += int64(n)
			prog.update(sent)
			if rate > 0 {
				want := time.Duration(float64(sent) / float64(rate) * float64(time.Second))
				if d := want - time.Since(sendStart); d > 0 {
					time.Sleep(d)
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	c.send(&wa.Msg{T: "fend", Agent: agentID, ID: id})
	m, err = c.waitMsg(agentID, id, []string{"fend", "err"}, timeout)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	if m.SHA256 != "" && m.SHA256 != sum {
		res.Error = "sha256 mismatch after upload: local=" + sum + " remote=" + m.SHA256
		return res, exitFailed
	}
	prog.finish()
	res.OK = true
	res.Size = fileSize
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res, exitOK
}

// ---------- ls / stat ----------

type lsOut struct {
	OK      bool     `json:"ok"`
	Agent   string   `json:"agent"`
	Path    string   `json:"path"`
	Count   int      `json:"count"`
	Entries []jEntry `json:"entries"`
	Error   string   `json:"error,omitempty"`
}

func (c *ctl) listDir(agentID, p string, recursive bool, timeout time.Duration) (*lsOut, int) {
	res := &lsOut{Agent: agentID, Path: p}
	id := c.nextID("l")
	c.send(&wa.Msg{T: "ls", Agent: agentID, ID: id, Path: p, Recursive: recursive})
	m, err := c.waitMsg(agentID, id, []string{"ls", "err"}, timeout)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	res.OK = true
	res.Path = m.Path
	res.Entries = toJEntries(m.Entries)
	res.Count = len(res.Entries)
	return res, exitOK
}

type statOut struct {
	OK     bool   `json:"ok"`
	Agent  string `json:"agent"`
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (c *ctl) statPath(agentID, p string, hash bool, timeout time.Duration) (*statOut, int) {
	res := &statOut{Agent: agentID, Path: p}
	id := c.nextID("s")
	c.send(&wa.Msg{T: "stat", Agent: agentID, ID: id, Path: p, Hash: hash})
	m, err := c.waitMsg(agentID, id, []string{"stat", "err"}, timeout)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	res.OK = true
	res.Dir, res.Size, res.MTime, res.SHA256 = m.Dir, m.Size, m.ModTime, m.SHA256
	return res, exitOK
}

// ---------- 目录递归传输 ----------

type treeOut struct {
	OK      bool     `json:"ok"`
	Agent   string   `json:"agent"`
	Local   string   `json:"local,omitempty"`
	Remote  string   `json:"remote,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Files   int      `json:"files"`
	Skipped int      `json:"skipped,omitempty"`
	Deleted int      `json:"deleted,omitempty"`
	Bytes   int64    `json:"bytes"`
	Errors  []string `json:"errors,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func (c *ctl) putTree(agentID, localDir, remoteDir string, rate int, timeout time.Duration, opts xferOpts) (*treeOut, int) {
	if opts.Tar {
		return c.tarPut(agentID, localDir, remoteDir, opts, timeout)
	}
	res := &treeOut{Agent: agentID, Local: localDir, Remote: remoteDir}
	fi, err := os.Stat(localDir)
	if err != nil || !fi.IsDir() {
		res.Error = "not a local directory: " + localDir
		return res, exitFailed
	}
	type putJob struct {
		local, remote, rel string
		size               int64
		mtime              int64
	}
	var jobs []putJob
	var totalBytes int64
	_ = filepath.WalkDir(localDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(localDir, p)
		if rerr != nil {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		jobs = append(jobs, putJob{local: p, remote: joinRemote(remoteDir, rel), rel: rel, size: info.Size(), mtime: info.ModTime().Unix()})
		totalBytes += info.Size()
		return nil
	})

	// 远端清单（--sync / --skip-existing 时）
	if opts.Sync || (opts.SkipExisting && !opts.Overwrite) {
		remoteMap := map[string]jEntry{}
		if lr, code := c.listDir(agentID, remoteDir, true, timeout); code == exitOK {
			for _, e := range lr.Entries {
				if !e.Dir {
					remoteMap[strings.ReplaceAll(e.Name, "\\", "/")] = e
				}
			}
		}
		kept := jobs[:0]
		for _, j := range jobs {
			key := strings.ReplaceAll(j.rel, "\\", "/")
			if re, ok := remoteMap[key]; ok && re.Size == j.size {
				if opts.Checksum {
					if st, sc := c.statPath(agentID, j.remote, true, timeout); sc == exitOK && st.SHA256 != "" {
						if lsha, herr := sha256File(j.local); herr == nil && lsha == st.SHA256 {
							res.Skipped++
							continue
						}
					}
				} else if (opts.Sync && re.MTime == j.mtime) || (!opts.Sync && opts.SkipExisting) {
					res.Skipped++
					continue
				}
			}
			kept = append(kept, j)
		}
		jobs = kept
	}

	nw := opts.Parallel
	if nw <= 0 {
		nw = autoWorkers(len(jobs), totalBytes)
	}
	if nw > len(jobs) {
		nw = len(jobs)
	}
	if nw < 1 {
		nw = 1
	}
	work := make(chan putJob, len(jobs))
	for _, j := range jobs {
		work <- j
	}
	close(work)
	workerOpts := opts
	workerOpts.SkipExisting = false
	workerOpts.Sync = false
	workerOpts.Tar = false
	workerOpts.Delete = false
	workerOpts.Progress = false
	workerOpts.Segments = 0
	workerOpts.Parallel = 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < nw; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				r, _ := c.putJSON(agentID, j.local, j.remote, rate, timeout, workerOpts)
				mu.Lock()
				if r.OK {
					if !r.Skipped {
						res.Files++
						res.Bytes += r.Size
					}
				} else {
					res.Errors = append(res.Errors, j.rel+": "+r.Error)
				}
				mu.Unlock()
				if r.OK {
					// 保持远端 mtime 与本地一致，便于下次 --sync 命中
					// chtimes 无回包（fire-and-forget），不带 ID，避免 hub 为每次同步新建一条短 TTL 路由
					c.send(&wa.Msg{T: "chtimes", Agent: agentID, Path: j.remote, ModTime: j.mtime})
				}
			}
		}()
	}
	wg.Wait()
	if len(res.Errors) > 0 {
		return res, exitFailed
	}
	res.OK = true
	return res, exitOK
}

func (c *ctl) getTree(agentID, remoteDir, localDir string, rate int, timeout time.Duration, opts xferOpts) (*treeOut, int) {
	if opts.Tar {
		return c.tarGet(agentID, remoteDir, localDir, opts, timeout)
	}
	res := &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir}
	lr, code := c.listDir(agentID, remoteDir, true, timeout)
	if code != exitOK {
		res.Error = lr.Error
		return res, code
	}
	type getJob struct {
		remote, local, name string
		off                 int64
		mtime               int64
	}
	var jobs []getJob
	var totalBytes int64
	remoteSet := map[string]bool{}
	for _, e := range lr.Entries {
		if e.Dir {
			continue
		}
		key := strings.ReplaceAll(e.Name, "\\", "/")
		remoteSet[key] = true
		lp := filepath.Join(localDir, filepath.FromSlash(e.Name))
		if err := os.MkdirAll(filepath.Dir(lp), 0755); err != nil {
			res.Errors = append(res.Errors, e.Name+": "+err.Error())
			continue
		}
		lfi, lerr := os.Stat(lp)
		localExists := lerr == nil && !lfi.IsDir()
		skip := false
		if (opts.Sync || (opts.SkipExisting && !opts.Overwrite)) && localExists && lfi.Size() == e.Size {
			if opts.Checksum {
				if st, sc := c.statPath(agentID, joinRemote(remoteDir, e.Name), true, timeout); sc == exitOK && st.SHA256 != "" {
					if lsha, herr := sha256File(lp); herr == nil && lsha == st.SHA256 {
						skip = true
					}
				}
			} else if !opts.Sync || lfi.ModTime().Unix() == e.MTime {
				skip = true
			}
		}
		if skip {
			res.Skipped++
			continue
		}
		var off int64
		if opts.Resume && localExists && lfi.Size() < e.Size {
			off = lfi.Size()
		}
		jobs = append(jobs, getJob{remote: joinRemote(remoteDir, e.Name), local: lp, name: e.Name, off: off, mtime: e.MTime})
		totalBytes += e.Size - off
	}
	if opts.Delete && opts.Sync {
		_ = filepath.WalkDir(localDir, func(p string, d os.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			rel, rerr := filepath.Rel(localDir, p)
			if rerr != nil {
				return nil
			}
			key := strings.ReplaceAll(rel, "\\", "/")
			if !remoteSet[key] {
				if err := os.Remove(p); err == nil {
					res.Deleted++
				}
			}
			return nil
		})
	}
	nw := opts.Parallel
	if nw <= 0 {
		nw = autoWorkers(len(jobs), totalBytes)
	}
	if nw > len(jobs) {
		nw = len(jobs)
	}
	if nw < 1 {
		nw = 1
	}
	work := make(chan getJob, len(jobs))
	for _, j := range jobs {
		work <- j
	}
	close(work)
	workerOpts := opts
	workerOpts.SkipExisting = false
	workerOpts.Sync = false
	workerOpts.Tar = false
	workerOpts.Delete = false
	workerOpts.Progress = false
	workerOpts.Segments = 0
	workerOpts.Parallel = 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < nw; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				r, _ := c.getJSON(agentID, j.remote, j.local, j.off, rate, timeout, workerOpts)
				mu.Lock()
				if r.OK {
					res.Files++
					res.Bytes += r.Size
				} else {
					res.Errors = append(res.Errors, j.name+": "+r.Error)
				}
				mu.Unlock()
				if r.OK && j.mtime > 0 {
					mt := time.Unix(j.mtime, 0)
					_ = os.Chtimes(j.local, mt, mt)
				}
			}
		}()
	}
	wg.Wait()
	if len(res.Errors) > 0 {
		return res, exitFailed
	}
	res.OK = true
	return res, exitOK
}

// ---------- 自更新 ----------

type updateOut struct {
	OK     bool   `json:"ok"`
	Agent  string `json:"agent"`
	Staged string `json:"staged,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Ver    string `json:"ver,omitempty"`
	Since  int64  `json:"since,omitempty"`
	Error  string `json:"error,omitempty"`
}

// doUpdate 把本地 exe 传到目标机临时文件，再让 agent 覆盖自身并重启（保留原参数），
// 最后等同一 ID 的 agent 重新上线。
func (c *ctl) doUpdate(agentID, localExe string, timeout time.Duration) (*updateOut, int) {
	res := &updateOut{Agent: agentID}
	data, err := os.ReadFile(localExe)
	if err != nil {
		res.Error = "read local: " + err.Error()
		return res, exitFailed
	}
	if len(data) < 1024 {
		res.Error = "local file too small to be an exe"
		return res, exitFailed
	}
	sum := sha256Hex(data)
	var oldSince int64
	oldHost, oldUser := "", ""
	if a := c.agentByID(agentID); a != nil {
		oldSince, oldHost, oldUser = a.Since, a.Host, a.User
	}
	sid := c.nextID("u")
	c.send(&wa.Msg{T: "update_stage", Agent: agentID, ID: sid})
	m, err := c.waitMsg(agentID, sid, []string{"fack", "err"}, 15*time.Second)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	tmp := m.Path
	res.Staged = tmp
	const chunk = 36 * 1024
	for i := 0; i < len(data); i += chunk {
		j := i + chunk
		if j > len(data) {
			j = len(data)
		}
		c.send(&wa.Msg{T: "fchunk", Agent: agentID, ID: sid, D: base64.StdEncoding.EncodeToString(data[i:j])})
	}
	c.send(&wa.Msg{T: "fend", Agent: agentID, ID: sid})
	m, err = c.waitMsg(agentID, sid, []string{"fend", "err"}, timeout)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	if m.SHA256 != "" && m.SHA256 != sum {
		res.Error = "staged file corrupted (sha256 mismatch)"
		return res, exitFailed
	}
	aid := c.nextID("y")
	c.send(&wa.Msg{T: "update_apply", Agent: agentID, ID: aid, Path: tmp})
	m, err = c.waitMsg(agentID, aid, []string{"msg", "err"}, 10*time.Second)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		c.awaitAgents(2 * time.Second)
		for _, a := range c.agentSnapshot() {
			if a.Since <= oldSince {
				continue
			}
			if a.ID == agentID || a.ID == strings.TrimRight(agentID, "0123456789") || (oldHost != "" && a.Host == oldHost && a.User == oldUser) {
				res.OK = true
				res.Agent = a.ID
				res.Size = int64(len(data))
				res.Ver = a.Ver
				res.Since = a.Since
				return res, exitOK
			}
		}
	}
	res.Error = "agent did not come back within 40s after update"
	return res, exitTimeout
}
