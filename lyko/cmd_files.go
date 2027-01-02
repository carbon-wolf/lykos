package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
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
	// Remote roots are not local paths: the controller may run on Windows while
	// the node is Linux. Pick the separator from the supplied root instead of
	// the controller OS. POSIX absolute/relative roots use '/', while Windows
	// drive-letter/UNC/backslash roots keep the existing '\' behavior.
	rel = strings.TrimLeft(strings.ReplaceAll(rel, "\\", "/"), "/")
	sep := "/"
	if !strings.HasPrefix(root, "/") &&
		((len(root) >= 2 && root[1] == ':') || strings.Contains(root, "\\")) {
		sep = "\\"
	}
	if sep == "\\" {
		rel = strings.ReplaceAll(rel, "/", "\\")
		root = strings.ReplaceAll(root, "/", "\\")
		return strings.TrimRight(root, "\\") + "\\" + rel
	}
	absolute := strings.HasPrefix(root, "/")
	root = strings.TrimRight(root, "/")
	if root == "" {
		if absolute {
			return "/" + rel
		}
		return rel
	}
	return root + "/" + rel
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
	// Result 仅用于 put 的提交判定：committed（远端已确认等于本地）/not-committed
	// （明确未提交）/unknown（可能已提交但无法确认，禁止重放覆盖）/conflict（目标被
	// 他人改成其它内容，拒绝覆盖）。旧消费者可忽略该兼容扩展字段。
	Result putResult `json:"result,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// remoteSnapshot 是写入前记录的远端目标基线（长度+摘要）以及失败后的复查结果。
type remoteSnapshot struct {
	Known  bool // 状态可信：存在且摘要已知，或确定不存在
	Exists bool
	Dir    bool
	Size   int64
	SHA256 string
}

// getJSON 下载文件；offset>0 时要求本地已有同样长度的半截文件并追加；
// 全程对（已有前缀+新数据）做 sha256 并与远端整文件校验。
// 路径策略（--relay/--urelay）来自每次调用的 opts.Path，不存在进程级开关。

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
	return c.getJSONWithExpectation(agentID, remote, local, offset, rate, timeout, opts, nil)
}

// getJSONWithExpectation 下载文件；exp 非空时（计划同步）必须在替换本地目标前
// 同时满足计划给出的长度与摘要。任何失败都不会替换旧文件。
func (c *ctl) getJSONWithExpectation(agentID, remote, local string, offset int64, rate int, timeout time.Duration, opts xferOpts, exp *fileExpectation) (*fileOut, int) {
	return c.getJSONWithExpectationWithin(agentID, remote, local, offset, rate, timeout, opts, exp, c.budgetFrom(timeout, true))
}

// getJSONWithExpectationWithin is the shared-budget form used by recursive
// transfers. Every file attempt in one tree observes the same absolute
// deadline; a zero/invalid budget is fail-closed as expired.
func (c *ctl) getJSONWithExpectationWithin(agentID, remote, local string, offset int64, rate int, timeout time.Duration, opts xferOpts, exp *fileExpectation, budget waitBudget) (*fileOut, int) {
	return c.getJSONWithinOps(agentID, remote, local, offset, rate, timeout, opts, exp, budget, wssFileCommitOps())
}

// Keep WSS staging operations scoped to this download. Measuring a slow
// consumer must not replace file operations for other requests.
func (c *ctl) getJSONWithinOps(agentID, remote, local string, offset int64, rate int, timeout time.Duration, opts xferOpts, exp *fileExpectation, budget waitBudget, wssOps wa.FileCommitOps) (*fileOut, int) {
	localPath := resolveLocal(local, remote)
	res := &fileOut{Agent: agentID, Remote: remote, Local: localPath}
	start := time.Now()
	if !budget.valid() || budget.expired() {
		res.Error = errTimeout.Error()
		return res, exitTimeout
	}
	if offset < 0 {
		res.Error = "invalid negative resume offset"
		return res, exitFailed
	}
	if exp != nil && (exp.Size < 0 || strings.TrimSpace(exp.SHA256) == "") {
		res.Error = "approved download expectation is missing size or sha256"
		return res, exitFailed
	}
	if fi, serr := os.Stat(localPath); serr == nil && fi.IsDir() {
		res.Error = "local target is a directory: " + localPath
		return res, exitFailed
	}

	// 需要远端大小时先 stat（跳过判断 / 磁盘检查 / 进度 / 分段校验）
	needStat := opts.Segments > 1 || (opts.SkipExisting && !opts.Overwrite) || opts.Progress
	var rst *statOut
	rstCode := exitFailed
	if needStat {
		rst, rstCode = c.statWithin(agentID, remote, opts.Segments > 1, budget.capped(30*time.Second))
		if budget.expired() {
			res.Error = errTimeout.Error()
			return res, exitTimeout
		}
	}

	if opts.SkipExisting && !opts.Overwrite && offset == 0 {
		if fi, err := os.Stat(localPath); err == nil && !fi.IsDir() {
			if rstCode == exitOK && !rst.Dir && fi.Size() == rst.Size {
				if !opts.Checksum {
					res.OK, res.Size, res.Skipped = true, rst.Size, true
					res.ElapsedMs = time.Since(start).Milliseconds()
					return res, exitOK
				}
				wantSHA := ""
				if exp != nil {
					wantSHA = exp.SHA256
				}
				if wantSHA == "" {
					if st, code := c.statWithin(agentID, remote, true, budget.capped(30*time.Second)); code == exitOK {
						wantSHA = st.SHA256
					}
				}
				if wantSHA != "" {
					if lsha, herr := sha256File(localPath); herr == nil && strings.EqualFold(lsha, wantSHA) {
						res.OK, res.Size, res.SHA256, res.Skipped = true, rst.Size, strings.ToLower(wantSHA), true
						res.ElapsedMs = time.Since(start).Milliseconds()
						return res, exitOK
					}
				}
			}
		}
	}

	if rstCode == exitOK && !rst.Dir {
		if rst.Size < offset {
			res.Error = fmt.Sprintf("local resume offset %d exceeds remote size %d", offset, rst.Size)
			return res, exitFailed
		}
		if exp != nil && (rst.Size != exp.Size || (rst.SHA256 != "" && !strings.EqualFold(rst.SHA256, exp.SHA256))) {
			res.Error = "remote file changed since the approved plan was built"
			return res, exitFailed
		}
		if need := rst.Size - offset; need > 0 {
			if err := ensureSpace(localPath, need); err != nil {
				res.Error = err.Error()
				return res, exitFailed
			}
		}
	} else if exp != nil && offset == 0 {
		if err := ensureSpace(localPath, exp.Size); err != nil {
			res.Error = err.Error()
			return res, exitFailed
		}
	}

	// One start-of-download baseline is shared by the P2P attempt and any WSS
	// fallback so a failed transport attempt cannot silently re-baseline away a
	// concurrent local edit. Ordinary single-file receives are protected too,
	// not only sync plans with CheckBase.
	baseline, baseErr := downloadStartBaseline(localPath, exp)
	if baseErr != nil {
		res.Error = baseErr.Error()
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, exitFailed
	}

	// Only an explicitly transient transport failure permits a WSS retry.
	if budget.expired() {
		res.Error = errTimeout.Error()
		return res, exitTimeout
	}
	if opts.Path.p2pAllowed() && rate == 0 {
		progTotal := int64(0)
		if rstCode == exitOK && !rst.Dir && rst.Size > offset {
			progTotal = rst.Size - offset
		}
		if opts.Segments > 1 && offset == 0 && rstCode == exitOK && !rst.Dir && rst.Size > 0 {
			wantSHA := rst.SHA256
			wantSize := rst.Size
			if exp != nil {
				wantSHA = exp.SHA256
				wantSize = exp.Size
			}
			if wantSHA == "" || rst.Size != wantSize {
				res.P2PNote = "segments skipped: missing verified size/sha256"
			} else {
				prog := newProgress("get "+baseName(remote), rst.Size, opts.Progress)
				sr, serr := c.p2pGetSegmentsPolicyWithOpsWithin(agentID, remote, localPath, wantSize, wantSHA, opts.Segments, budget, prog, exp, opts.Path, baseline, p2pFileCommitOps())
				prog.finish()
				if serr == nil {
					res.OK, res.Size, res.SHA256, res.Mode, res.Segments = true, sr.Size, sr.SHA256, sr.Mode, opts.Segments
					res.Direct = strings.HasPrefix(sr.Mode, "direct")
					res.P2PNote = sr.Note
					res.ElapsedMs = time.Since(start).Milliseconds()
					return res, exitOK
				}
				res.P2PNote = "segments: " + serr.Error()
				if budget.expired() {
					res.Error = errTimeout.Error()
					return res, exitTimeout
				}
				if !downloadCanFallback(serr) {
					res.Error = serr.Error()
					res.ElapsedMs = time.Since(start).Milliseconds()
					return res, exitFailed
				}
			}
		} else {
			gz := opts.Compress && offset == 0
			prog := newProgress("get "+baseName(remote), progTotal, opts.Progress)
			pr, perr := c.p2pGetFilePolicyWithOpsWithin(agentID, remote, localPath, offset, gz, budget, prog, exp, opts.Path, baseline, p2pFileCommitOps())
			prog.finish()
			if perr == nil {
				if exp != nil && (pr.Size != exp.Size || !strings.EqualFold(pr.SHA256, exp.SHA256)) {
					res.Error = "p2p result did not match approved expectation"
					return res, exitFailed
				} else {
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
			} else {
				res.P2PNote = perr.Error()
				if budget.expired() {
					res.Error = errTimeout.Error()
					return res, exitTimeout
				}
				if !downloadCanFallback(perr) {
					res.Error = perr.Error()
					res.ElapsedMs = time.Since(start).Milliseconds()
					return res, exitFailed
				}
			}
		}
	}
	switch {
	case !opts.Path.p2pAllowed():
		res.P2PNote = "path policy: --relay uses wss-relay only (no UDP/STUN/reuse)"
	case rate != 0 && opts.Path.URelayOnly:
		res.P2PNote = "rate-limited transfer uses wss-relay; --urelay skipped"
	case rate != 0:
		res.P2PNote = "rate-limited transfer uses wss-relay"
	}

	// ---------- WSS 中继回落 ----------
	res.Mode = "wss-relay"
	id := c.nextRequestID("g")
	sub, oerr := c.openRequest(id, agentID, "fbegin", "fchunk", "fend", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, exitFailed
	}
	defer sub.release()
	sendGet := func() error {
		req := &wa.Msg{T: "get", Agent: agentID, ID: id, Path: remote, Offset: offset, Rate: rate}
		if !budget.unlimited() {
			req.State = wa.GetBudgetPrefix + budget.remaining().String()
		}
		_, serr := c.writeTracked(budget, req)
		return serr
	}
	dlRes, derr, dcode := runWSSDownloadTrackedAt(id, sub, localPath, remote, offset, timeout, opts.Progress, exp, sendGet, budget, baseline, wssOps)
	if derr != nil {
		res.Error = derr.Error()
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, dcode
	}
	res.OK = true
	res.Size = dlRes.Size
	res.SHA256 = dlRes.SHA256
	res.ResumedFrom = offset
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res, exitOK
}

// wssDownloadResult 是一次经 WSS 校验落盘的成功结果。
type wssDownloadResult struct {
	Size        int64
	SHA256      string
	ResumedFrom int64
}

// 以下变量为磁盘/文件系统调用的故障注入点（测试替换，生产为真实 os 调用）。
var (
	wssCreateTemp     = func(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }
	wssWriteFile      = func(f *os.File, b []byte) (int, error) { return f.Write(b) }
	wssSyncFile       = func(f *os.File) error { return f.Sync() }
	wssCloseFile      = func(f *os.File) error { return f.Close() }
	wssVerifyTempFile = verifyFileOnDisk
	wssRenameFile     = os.Rename
	wssRemoveFile     = os.Remove
)

const maxWSSDownloadChunk = 1 << 20

// runWSSDownload 是 WSS 下载的接收状态机：所有数据写入同目录唯一隔离临时文件，
// 严格校验 fbegin/chunk/fend 协议字段、声明长度、实际写入长度与整文件摘要，并在
// 替换目标前关闭句柄、重读临时文件核对长度+摘要。任何失败都清理临时文件且不触碰旧文件。
func runWSSDownload(id string, ch <-chan wa.Msg, doneCh <-chan struct{}, localPath, remote string, offset int64, timeout time.Duration, showProgress bool, exp *fileExpectation, sendGet func() error) (*wssDownloadResult, error, int) {
	return runWSSDownloadImpl(id, ch, doneCh, nil, localPath, remote, offset, timeout, showProgress, exp, sendGet, waitBudget{})
}

// runWSSDownloadTracked is the migrated subscription path: the request was
// registered before the get frame was sent, with bounded queue validation and
// a wait budget shared with the send.
func runWSSDownloadTracked(id string, sub *request, localPath, remote string, offset int64, timeout time.Duration, showProgress bool, exp *fileExpectation, sendGet func() error, budget waitBudget) (*wssDownloadResult, error, int) {
	return runWSSDownloadImpl(id, nil, nil, sub, localPath, remote, offset, timeout, showProgress, exp, sendGet, budget)
}

func runWSSDownloadImpl(id string, ch <-chan wa.Msg, doneCh <-chan struct{}, sub *request, localPath, remote string, offset int64, timeout time.Duration, showProgress bool, exp *fileExpectation, sendGet func() error, budget waitBudget) (*wssDownloadResult, error, int) {
	return runWSSDownloadImplAt(id, ch, doneCh, sub, localPath, remote, offset, timeout, showProgress, exp, sendGet, budget, wa.FileSnapshot{}, wssFileCommitOps())
}

// runWSSDownloadTrackedAt is the migrated subscription path with the caller's
// single start-of-download baseline and an instance FileCommitOps.
func runWSSDownloadTrackedAt(id string, sub *request, localPath, remote string, offset int64, timeout time.Duration, showProgress bool, exp *fileExpectation, sendGet func() error, budget waitBudget, baseline wa.FileSnapshot, ops wa.FileCommitOps) (*wssDownloadResult, error, int) {
	return runWSSDownloadImplAt(id, nil, nil, sub, localPath, remote, offset, timeout, showProgress, exp, sendGet, budget, baseline, ops)
}

// runWSSDownloadImplAt is the single WSS receive/commit state machine. Data is
// written to one exclusive FileCommit stage in the target directory; protocol
// fields, declared size and the whole-file sha256 are validated, then Commit
// performs ordered sync+close, actual on-disk size+sha256 verification, the
// serialized initial/final target snapshot comparison and rename-over-target.
// Any failure aborts only this owned stage and leaves the old target intact.
func runWSSDownloadImplAt(id string, ch <-chan wa.Msg, doneCh <-chan struct{}, sub *request, localPath, remote string, offset int64, timeout time.Duration, showProgress bool, exp *fileExpectation, sendGet func() error, budget waitBudget, baseline wa.FileSnapshot, ops wa.FileCommitOps) (*wssDownloadResult, error, int) {
	if sub == nil && !budget.valid() {
		budget = newUnlimitedBudget()
		if timeout > 0 {
			budget = newDeadlineBudget(nil, timeout)
		}
	}
	fc := wa.NewFileCommitter(ops)
	if !baseline.Known && exp != nil && exp.CheckBase {
		baseline = commitBaselineFromExpectation(exp)
	}
	stage, perr := fc.NewStageWithBaseline(localPath, baseline)
	if perr != nil {
		return nil, fmt.Errorf("prepare local temp: %v", perr), exitFailed
	}
	h := sha256.New()
	prefixSHA := ""
	if offset > 0 {
		lf, oerr := os.Open(localPath)
		if oerr != nil {
			_ = stage.Abort()
			return nil, fmt.Errorf("open local partial: %v", oerr), exitFailed
		}
		lfi, serr := lf.Stat()
		if serr != nil || lfi.IsDir() {
			_ = lf.Close()
			_ = stage.Abort()
			return nil, fmt.Errorf("local partial is not a regular file: %s", localPath), exitFailed
		}
		if lfi.Size() < offset {
			_ = lf.Close()
			_ = stage.Abort()
			return nil, fmt.Errorf("local partial is %d bytes, expected %d", lfi.Size(), offset), exitFailed
		}
		ph := sha256.New()
		nCopied, cperr := io.CopyN(io.MultiWriter(commitStageWriter{stage}, ph, h), lf, offset)
		_ = lf.Close()
		if cperr == nil && nCopied != offset {
			cperr = io.ErrUnexpectedEOF
		}
		if cperr != nil {
			_ = stage.Abort()
			return nil, fmt.Errorf("copy local prefix: %v", cperr), exitFailed
		}
		prefixSHA = hex.EncodeToString(ph.Sum(nil))
	}
	var prog *progressPrinter
	declaredSize := int64(-1)
	declaredSHA := ""
	var received int64
	gotBegin := false
	gotEnd := false
	reportedCleanup := false
	fail := func(msg string, code int) (*wssDownloadResult, error, int) {
		if aerr := stage.Abort(); aerr != nil && !reportedCleanup {
			msg += "; cleanup failed: " + aerr.Error()
		}
		if prog != nil {
			prog.finish()
		}
		return nil, errors.New(msg), code
	}
	if sendGet != nil {
		if serr := sendGet(); serr != nil {
			if errors.Is(serr, errBudgetExpired) {
				return fail(fmt.Sprintf("timeout after %s before the get request could be sent; request not sent; no download started", timeout.String()), exitTimeout)
			}
			return fail("send get: "+serr.Error(), exitFailed)
		}
	}
	var dl <-chan time.Time
	if sub == nil && timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	for {
		var m wa.Msg
		if sub != nil {
			mm, merr := sub.next(budget)
			if budget.expired() {
				return fail("timeout after "+timeout.String(), exitTimeout)
			}
			if merr != nil {
				switch {
				case errors.Is(merr, errTimeout) || budget.expired():
					return fail("timeout after "+timeout.String(), exitTimeout)
				case errors.Is(merr, errConnClosed):
					return fail("connection closed", exitNoAgent)
				default:
					return fail("response stream failed: "+merr.Error(), exitFailed)
				}
			}
			m = *mm
		} else {
			select {
			case msg, ok := <-ch:
				if !ok {
					return fail("connection closed", exitNoAgent)
				}
				m = msg
			case <-doneCh:
				return fail("connection closed", exitNoAgent)
			case <-dl:
				return fail("timeout after "+timeout.String(), exitTimeout)
			}
		}
		if m.ID != id {
			continue
		}
		switch m.T {
		case "fbegin":
			if gotBegin || received > 0 || gotEnd {
				return fail("protocol error: duplicate fbegin", exitFailed)
			}
			// 两个阶段都必须明确成功：fbegin.OK=false 即使后续内容/摘要正确也不得落盘。
			if !m.OK {
				return fail("remote reported fbegin OK=false", exitFailed)
			}
			if m.Offset != offset {
				return fail(fmt.Sprintf("offset mismatch: asked %d, got %d", offset, m.Offset), exitFailed)
			}
			if m.Size < offset {
				return fail(fmt.Sprintf("declared size %d is smaller than resume offset %d", m.Size, offset), exitFailed)
			}
			if exp != nil && m.Size != exp.Size {
				return fail(fmt.Sprintf("declared size mismatch: got %d, want %d", m.Size, exp.Size), exitFailed)
			}
			declaredSum := strings.ToLower(strings.TrimSpace(m.SHA256))
			if declaredSum != "" && exp != nil && exp.SHA256 != "" && !strings.EqualFold(exp.SHA256, declaredSum) {
				return fail("remote declared sha256 differs from approved expectation", exitFailed)
			}
			if declaredSum == "" && exp != nil {
				declaredSum = strings.ToLower(exp.SHA256)
			}
			if offset > 0 && strings.TrimSpace(m.E) != "" {
				if !strings.EqualFold(strings.TrimSpace(m.E), prefixSHA) {
					return fail(fmt.Sprintf("resume prefix sha256 mismatch: local=%s remote=%s", prefixSHA, m.E), exitFailed)
				}
			}
			declaredSize = m.Size
			declaredSHA = declaredSum
			gotBegin = true
			prog = newProgress("get "+baseName(remote), declaredSize-offset, showProgress)
		case "fchunk":
			if !gotBegin || gotEnd {
				return fail("protocol error: chunk before fbegin or after fend", exitFailed)
			}
			if len(m.D) > base64.StdEncoding.EncodedLen(maxWSSDownloadChunk) {
				return fail("protocol error: chunk too large", exitFailed)
			}
			b, derr := base64.StdEncoding.DecodeString(m.D)
			if derr != nil {
				return fail("invalid chunk encoding: "+derr.Error(), exitFailed)
			}
			if len(b) == 0 {
				return fail("protocol error: empty chunk", exitFailed)
			}
			if m.Size > 0 && m.Size != int64(len(b)) {
				return fail(fmt.Sprintf("chunk size mismatch: field=%d decoded=%d", m.Size, len(b)), exitFailed)
			}
			wantOff := offset + received
			if m.Offset != 0 && m.Offset != wantOff {
				return fail(fmt.Sprintf("chunk offset mismatch: got %d, want %d", m.Offset, wantOff), exitFailed)
			}
			if received+int64(len(b)) > declaredSize-offset {
				return fail(fmt.Sprintf("chunk exceeds declared size %d (received %d + %d)", declaredSize, received, len(b)), exitFailed)
			}
			n, werr := stage.Write(b)
			if werr != nil {
				return fail("write local temp: "+werr.Error(), exitFailed)
			}
			if n != len(b) {
				return fail(fmt.Sprintf("short write to local temp: wrote %d of %d bytes", n, len(b)), exitFailed)
			}
			_, _ = h.Write(b)
			received += int64(len(b))
			if prog != nil {
				prog.update(received)
			}
		case "fend":
			if gotEnd {
				return fail("protocol error: duplicate fend", exitFailed)
			}
			if !gotBegin {
				return fail("protocol error: fend before fbegin", exitFailed)
			}
			// 任一否定状态都必须清理暂存、保留旧文件并明确失败，即使大小/摘要正确。
			if !m.OK {
				return fail("remote reported fend OK=false", exitFailed)
			}
			gotEnd = true
			if m.Size != declaredSize {
				return fail(fmt.Sprintf("declared length mismatch: fbegin=%d fend=%d", declaredSize, m.Size), exitFailed)
			}
			if declaredSize-offset != received {
				return fail(fmt.Sprintf("truncated download: received %d of %d bytes", received, declaredSize-offset), exitFailed)
			}
			computed := hex.EncodeToString(h.Sum(nil))
			endSum := strings.ToLower(strings.TrimSpace(m.SHA256))
			if endSum == "" {
				return fail("remote did not provide sha256; refusing to replace local file", exitFailed)
			}
			if endSum != computed {
				return fail("sha256 mismatch: remote="+endSum+" local="+computed, exitFailed)
			}
			if declaredSHA != "" && !strings.EqualFold(declaredSHA, endSum) {
				return fail("remote sha256 changed during transfer: begin="+declaredSHA+" end="+endSum, exitFailed)
			}
			if exp != nil {
				if declaredSize != exp.Size {
					return fail(fmt.Sprintf("size mismatch with approved expectation: got %d, want %d", declaredSize, exp.Size), exitFailed)
				}
				if exp.SHA256 != "" && !strings.EqualFold(exp.SHA256, computed) {
					return fail("sha256 mismatch with approved expectation: got "+computed+" want "+strings.ToLower(exp.SHA256), exitFailed)
				}
			}
			// 唯一提交入口：有序 sync+close、实际落盘大小+SHA 复核、按目标串行
			// 复核起始基线后 rename；不先删除目标。
			cres := stage.Commit(wa.CommitExpectation{BeforeReplace: budget.checkDownload, WantSize: declaredSize, WantSHA: computed})
			if cres.Outcome != wa.CommitCommitted {
				cerr := commitResultError(cres)
				reportedCleanup = true
				_ = stage.Abort() // already terminal; returns stored cleanup diagnostic
				if prog != nil {
					prog.finish()
				}
				if errors.Is(cres.Err, errTimeout) {
					return nil, cerr, exitTimeout
				}
				if cres.Outcome == wa.CommitConflict {
					return nil, fmt.Errorf("refusing to replace local file: %w", cerr), exitFailed
				}
				return nil, fmt.Errorf("commit local file: %w", cerr), exitFailed
			}
			if prog != nil {
				prog.finish()
			}
			return &wssDownloadResult{Size: cres.Size, SHA256: cres.SHA256, ResumedFrom: offset}, nil, exitOK
		case "err":
			return fail(m.Msg, exitFailed)
		}
	}
}

// p2pPolicyGetRangeHook is the policy-aware test seam for segmented/whole-file
// P2P downloads. The legacy p2pGetRangeHook remains for zero-policy callers
// and existing tests; every non-zero --relay/--urelay path goes through this
// seam so a test double cannot accidentally bypass the per-operation policy.
var p2pPolicyGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
	return c.p2pGetRangePolicy(agentID, remote, partPath, offset, length, gzip, timeout, prog, path)
}

func p2pGetRangeWithPolicy(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
	return p2pGetRangeWithPolicyOps(c, agentID, remote, partPath, offset, length, gzip, timeout, prog, path, p2pFileCommitOps())
}

// p2pGetRangeWithPolicyOps dispatches to a replaced legacy test hook, otherwise
// to the production range receiver using the caller's instance FileCommitOps.
func p2pGetRangeWithPolicyOps(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy, ops wa.FileCommitOps) (p2pRes, error) {
	return p2pGetRangeWithPolicyOpsWithin(c, agentID, remote, partPath, offset, length, gzip, c.budgetFrom(timeout, true), prog, path, ops)
}

func p2pGetRangeWithPolicyOpsWithin(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, budget waitBudget, prog *progressPrinter, path pathPolicy, ops wa.FileCommitOps) (p2pRes, error) {
	if budget.expired() {
		return p2pRes{}, errTimeout
	}
	timeout := budget.remaining()

	if path.isZero() {
		if !p2pGetRangeHookIsDefault(p2pGetRangeHook, defaultP2PGetRangeHook) {
			return p2pGetRangeHook(c, agentID, remote, partPath, offset, length, gzip, timeout, prog)
		}
		return c.p2pGetRangePolicyWithOpsWithin(agentID, remote, partPath, offset, length, gzip, budget, prog, path, ops)
	}
	if !p2pPolicyGetRangeHookIsDefault(p2pPolicyGetRangeHook, defaultP2PPolicyGetRangeHook) {
		return p2pPolicyGetRangeHook(c, agentID, remote, partPath, offset, length, gzip, timeout, prog, path)
	}
	return c.p2pGetRangePolicyWithOpsWithin(agentID, remote, partPath, offset, length, gzip, budget, prog, path, ops)
}

// p2pGetSegments 把远端文件分成 n 段并发下载；零策略包装保留给旧调用者。
func (c *ctl) p2pGetSegments(agentID, remote, localPath string, size int64, wantSHA string, n int, timeout time.Duration, prog *progressPrinter, exp *fileExpectation) (p2pRes, error) {
	return c.p2pGetSegmentsPolicy(agentID, remote, localPath, size, wantSHA, n, timeout, prog, exp, pathPolicy{})
}

// p2pGetSegmentsPolicy 把每次操作的路径策略传到每个分段与 P2P 通道；唯一汇总者
// 在一个独占 FileCommit 暂存上接收全部段，所有 worker 退出后由 Commit 重读核对
// 整文件长度与摘要、按目标串行复核基线再 rename；任何失败只清理本次暂存并保留旧文件。
func (c *ctl) p2pGetSegmentsPolicy(agentID, remote, localPath string, size int64, wantSHA string, n int, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy) (p2pRes, error) {
	return c.p2pGetSegmentsPolicyWithOps(agentID, remote, localPath, size, wantSHA, n, timeout, prog, exp, path, wa.FileSnapshot{}, p2pFileCommitOps())
}

// p2pGetSegmentsPolicyWithBaseline lets the overall get operation pass its
// single start-of-download baseline into the segmented receive.
func (c *ctl) p2pGetSegmentsPolicyWithBaseline(agentID, remote, localPath string, size int64, wantSHA string, n int, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot) (p2pRes, error) {
	return c.p2pGetSegmentsPolicyWithOps(agentID, remote, localPath, size, wantSHA, n, timeout, prog, exp, path, baseline, p2pFileCommitOps())
}

func (c *ctl) p2pGetSegmentsPolicyWithOps(agentID, remote, localPath string, size int64, wantSHA string, n int, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot, ops wa.FileCommitOps) (p2pRes, error) {
	return c.p2pGetSegmentsPolicyWithOpsWithin(agentID, remote, localPath, size, wantSHA, n, c.budgetFrom(timeout, true), prog, exp, path, baseline, ops)
}

func (c *ctl) p2pGetSegmentsPolicyWithOpsWithin(agentID, remote, localPath string, size int64, wantSHA string, n int, budget waitBudget, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot, ops wa.FileCommitOps) (p2pRes, error) {
	if err := path.validate(); err != nil {
		return p2pRes{}, err
	}
	if path.RelayOnly {
		return p2pRes{}, newP2PError("get", p2pStateNotStarted, "", "relay-forbids-p2p", errors.New("--relay forbids UDP/STUN P2P paths"))
	}
	if size < 0 {
		return p2pRes{}, errors.New("invalid remote size for segmented download")
	}
	if strings.TrimSpace(wantSHA) == "" {
		return p2pRes{}, errors.New("segmented download requires expected sha256; refusing without end-to-end digest")
	}
	fc := wa.NewFileCommitter(ops)
	if !baseline.Known && exp != nil && exp.CheckBase {
		baseline = commitBaselineFromExpectation(exp)
	}
	stage, terr := fc.NewStageWithBaseline(localPath, baseline)
	if terr != nil {
		return p2pRes{}, fmt.Errorf("prepare local temp: %w", terr)
	}
	if cerr := stage.Close(); cerr != nil {
		_ = stage.Abort()
		return p2pRes{}, fmt.Errorf("close temp: %w", cerr)
	}
	part := stage.Path()
	removeTemp := func() { _ = stage.Abort() }
	if n < 2 {
		n = 2
	}
	if n > 16 {
		n = 16
	}
	if err := ensureSpace(localPath, size); err != nil {
		removeTemp()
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
	var pendingErrs []error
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
				sr, rerr := p2pGetRangeWithPolicyOpsWithin(c, agentID, remote, part, sg.off, sg.length, false, budget, nil, path, ops)
				mu.Lock()
				if rerr != nil {
					if firstErr == nil || !downloadCanFallback(rerr) {
						firstErr = rerr
					}
					if streamPending(rerr) != nil {
						pendingErrs = append(pendingErrs, rerr)
					}
				} else if sr.Size != sg.length {
					if firstErr == nil || downloadCanFallback(firstErr) {
						firstErr = fmt.Errorf("segment %d size mismatch: got %d, want %d", sg.idx, sr.Size, sg.length)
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
		// A pending stream teardown may still be writing this unique part file:
		// defer its removal until every worker's file handle is closed + cleaned.
		afterStreamTeardowns(pendingErrs, removeTemp)
		return p2pRes{}, firstErr
	}
	// 唯一提交入口：汇总者核对整文件长度+SHA、按目标串行复核基线后 replace。
	cres := stage.Commit(wa.CommitExpectation{BeforeReplace: budget.checkDownload, WantSize: size, WantSHA: wantSHA})
	if cres.Outcome != wa.CommitCommitted {
		cerr := commitResultError(cres)
		if cres.Outcome == wa.CommitConflict {
			return p2pRes{}, fmt.Errorf("refusing to replace local file: %w", cerr)
		}
		return p2pRes{}, fmt.Errorf("commit local file: %w", cerr)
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
	return p2pRes{SHA256: cres.SHA256, Size: cres.Size, Mode: fmt.Sprintf("%s-seg%d", base, len(segs))}, nil
}

// ---------- put 提交判定（F3） ----------

// 以下变量是测试注入点；生产值调用真实实现。
var (
	putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		return c.p2pPutFile(agentID, remote, local, offset, gzip, timeout, prog)
	}
	putP2PPolicyFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
		return c.p2pPutFilePolicy(agentID, remote, local, offset, gzip, timeout, prog, path)
	}
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		return c.snapshotRemote(agentID, remote, timeout)
	}
	putWSSHook = func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
		return c.putWSS(agentID, local, remote, fileSize, sum, rate, timeout, opts, res, plan)
	}
)

// 记录生产默认 hook 的函数值：编排器据此识别“测试替换过的 hook”。默认实现
// 直接走带共享预算/context 的生产入口；被测试替换时仍调用旧签名 hook。
var (
	defaultPutP2PFileHook       = putP2PFileHook
	defaultPutP2PPolicyFileHook = putP2PPolicyFileHook
)

func putP2PHookIsDefault(fn, def func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error)) bool {
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(def).Pointer()
}

func putP2PPolicyHookIsDefault(fn, def func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error)) bool {
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(def).Pointer()
}

func snapshotFromStat(st *statOut, code int) remoteSnapshot {
	if code == exitOK && st != nil {
		if st.Dir {
			return remoteSnapshot{Known: true, Exists: true, Dir: true}
		}
		if strings.TrimSpace(st.SHA256) == "" {
			return remoteSnapshot{}
		}
		return remoteSnapshot{Known: true, Exists: true, Size: st.Size, SHA256: strings.ToLower(st.SHA256)}
	}
	if st != nil && st.NotFound {
		return remoteSnapshot{Known: true, Exists: false}
	}
	return remoteSnapshot{}
}

func (c *ctl) snapshotRemote(agentID, remote string, timeout time.Duration) remoteSnapshot {
	if timeout <= 0 {
		// No remaining observation budget: fail closed as unknown instead of
		// starting a fresh stat request that would outlive the caller's deadline.
		return remoteSnapshot{}
	}
	st, code := c.statPath(agentID, remote, true, timeout)
	return snapshotFromStat(st, code)
}

func formatRemoteSnapshot(s remoteSnapshot) string {
	if !s.Known {
		return "unknown"
	}
	if !s.Exists {
		return "absent"
	}
	if s.Dir {
		return "directory"
	}
	return fmt.Sprintf("size=%d sha256=%s", s.Size, s.SHA256)
}

func appendP2PNote(base, extra string) string {
	if base == "" {
		return extra
	}
	if extra == "" {
		return base
	}
	return base + "; " + extra
}

// putSourceMatches 复核本地源文件是否仍与已绑定的长度+摘要一致。
func putSourceMatches(local string, fileSize int64, sum string) bool {
	fi, err := os.Stat(local)
	if err != nil || fi.IsDir() || fi.Size() != fileSize {
		return false
	}
	got, err := sha256File(local)
	return err == nil && strings.EqualFold(got, sum)
}

// putObserveTimeout 是一次只读目标观察/兼容核对的上限（再受剩余预算约束）。
const putObserveTimeout = 15 * time.Second

// observePutTargetWithin bounds a read-only observation to the remaining budget
// of the failed attempt. When the attempt budget is exhausted the allowance is
// zero and the default snapshotRemote refuses to start any new stat request.
func (c *ctl) observePutTargetWithin(baseline remoteSnapshot, agentID, remote string, fileSize int64, sum string, budget waitBudget) putObservation {
	allowance := putObserveTimeout
	if !budget.valid() {
		return targetUnknown
	}
	if budget.kind == budgetDeadline {
		rem := budget.remaining()
		if rem <= 0 {
			// 预算耗尽：不调用 hook、不启动任何新的 stat 请求。
			return targetUnknown
		}
		if rem < allowance {
			allowance = rem
		}
	}
	post := putSnapshotRemoteHook(c, agentID, remote, allowance)
	return classifyPutObservation(baseline, post, fileSize, sum)
}

// applyPutFailure 把唯一决策（非 committed）写入 fileOut。detail 为适配器提供的
// 事实说明，不包含重试建议。
func applyPutFailure(res *fileOut, start time.Time, dec putDecision, detail string, codeHint int) (*fileOut, int) {
	res.OK = false
	detail = strings.TrimSpace(detail)
	if detail == "" {
		detail = dec.reason
	}
	switch dec.conclusion {
	case putResultConflict:
		res.Result = putResultConflict
		res.Error = "remote target conflict (" + dec.reason + "); refusing to overwrite: " + detail
	case putResultUnknown:
		res.Result = putResultUnknown
		res.Error = "put result unknown (" + dec.reason + "): " + detail + "; refusing to overwrite or replay; verify the remote target manually"
	default:
		res.Result = putResultNotCommitted
		res.Error = "put not committed (" + dec.reason + "): " + detail
	}
	res.ElapsedMs = time.Since(start).Milliseconds()
	if codeHint == 0 {
		codeHint = exitFailed
	}
	return res, codeHint
}

func buildPutRequest(agentID, id, remote string, fileSize int64, sum string, resume bool) *wa.Msg {
	return &wa.Msg{T: "put", Agent: agentID, ID: id, Path: remote, Size: fileSize, Resume: resume, SHA256: sum}
}

func buildPutFend(agentID, id string, fileSize int64, sum string) *wa.Msg {
	return &wa.Msg{T: "fend", Agent: agentID, ID: id, Size: fileSize, SHA256: sum}
}

// wssPutResumePrefix 在发送任何分块之前核对 WSS 续传前缀：必须有远端前缀摘要
// （fack.SHA256），并与本地 [0,off) 摘要一致；旧节点缺摘要时拒绝续传。
func wssPutResumePrefix(localPath string, off int64, remotePrefixSHA string) error {
	if off == 0 {
		return nil
	}
	if strings.TrimSpace(remotePrefixSHA) == "" {
		return fmt.Errorf("resume refused: remote node did not provide prefix sha256 (legacy node); no data was sent")
	}
	lsha, err := sha256FileRange(localPath, 0, off)
	if err != nil {
		return fmt.Errorf("resume prefix check failed: %v", err)
	}
	if !strings.EqualFold(lsha, remotePrefixSHA) {
		return fmt.Errorf("resume prefix sha256 mismatch: local=%s remote=%s; refusing to send data", lsha, remotePrefixSHA)
	}
	return nil
}

// planWSSPut 校验 fack 的远端保留偏移与前缀摘要，返回实际续传偏移。
func planWSSPut(localPath string, fileSize int64, resume bool, fack *wa.Msg) (int64, error) {
	if fack == nil {
		return 0, errors.New("missing fack")
	}
	if !fack.OK {
		return 0, errors.New("remote reported fack OK=false")
	}
	off := fack.Offset
	if off != 0 && !resume {
		return 0, fmt.Errorf("remote reported resume offset %d for a non-resume upload", off)
	}
	if off < 0 || off > fileSize {
		return 0, fmt.Errorf("remote resume offset %d out of range for %d-byte file", off, fileSize)
	}
	if off > 0 {
		if err := wssPutResumePrefix(localPath, off, fack.SHA256); err != nil {
			return 0, err
		}
	}
	return off, nil
}

func validatePutFend(m *wa.Msg, fileSize int64, sum string) error {
	if m == nil || m.T != "fend" {
		return errors.New("missing fend response")
	}
	if !m.OK {
		return errors.New("remote reported fend OK=false")
	}
	if m.Size != fileSize {
		return fmt.Errorf("upload size mismatch: expected %d, remote reported %d", fileSize, m.Size)
	}
	if m.SHA256 != "" && !strings.EqualFold(m.SHA256, sum) {
		return fmt.Errorf("upload sha256 mismatch: local=%s remote=%s", sum, m.SHA256)
	}
	return nil
}

// ---------- ls / stat ----------

type lsOut struct {
	OK       bool     `json:"ok"`
	Agent    string   `json:"agent"`
	Path     string   `json:"path"`
	Count    int      `json:"count"`
	Entries  []jEntry `json:"entries"`
	Complete bool     `json:"complete,omitempty"` // 节点证明递归清单完整（无遍历/元数据错误）
	Error    string   `json:"error,omitempty"`
	// manifestState 保存节点原始 State 字段（"complete"/"incomplete"/空=旧端）。
	manifestState string
}

func (c *ctl) listDir(agentID, p string, recursive bool, timeout time.Duration) (*lsOut, int) {
	return c.listDirWithin(agentID, p, recursive, c.budgetFrom(timeout, true))
}

func (c *ctl) listDirWithin(agentID, p string, recursive bool, budget waitBudget) (*lsOut, int) {
	res := &lsOut{Agent: agentID, Path: p}
	if !budget.valid() || budget.expired() {
		res.Error = errTimeout.Error()
		return res, exitTimeout
	}
	id := c.nextRequestID("l")
	sub, oerr := c.openRequest(id, agentID, "ls", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "ls", Agent: agentID, ID: id, Path: p, Recursive: recursive}); serr != nil {
		res.Error = "send ls: " + serr.Error()
		return res, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	if !m.OK {
		res.Error = "remote listing did not report OK"
		return res, exitFailed
	}
	res.OK = true
	res.Path = m.Path
	res.Entries = toJEntries(m.Entries)
	res.Count = len(res.Entries)
	res.manifestState = m.State
	res.Complete = m.State == "complete"
	return res, exitOK
}

type statOut struct {
	OK       bool   `json:"ok"`
	Agent    string `json:"agent"`
	Path     string `json:"path"`
	Dir      bool   `json:"dir"`
	Size     int64  `json:"size"`
	MTime    int64  `json:"mtime"`
	SHA256   string `json:"sha256,omitempty"`
	NotFound bool   `json:"notFound,omitempty"` // 节点明确报告目标不存在（Code=404 / State=not-found）
	Error    string `json:"error,omitempty"`
}

func (c *ctl) statPath(agentID, p string, hash bool, timeout time.Duration) (*statOut, int) {
	return c.statWithin(agentID, p, hash, c.budgetFrom(timeout, true))
}
func (c *ctl) statWithin(agentID, p string, hash bool, budget waitBudget) (*statOut, int) {
	res := &statOut{Agent: agentID, Path: p}
	id := c.nextRequestID("s")

	sub, oerr := c.openRequest(id, agentID, "stat", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "stat", Agent: agentID, ID: id, Path: p, Hash: hash}); serr != nil {
		res.Error = "send stat: " + serr.Error()
		return res, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		res.NotFound = m.Code == 404 || m.State == "not-found"
		return res, exitFailed
	}
	res.OK = true
	res.Dir, res.Size, res.MTime, res.SHA256 = m.Dir, m.Size, m.ModTime, m.SHA256
	return res, exitOK
}

// ---------- 目录递归传输 ----------

type treeOut struct {
	OK              bool   `json:"ok"`
	Agent           string `json:"agent"`
	Local           string `json:"local,omitempty"` // 实际使用的绝对本地根目录（解析符号链接后）
	Remote          string `json:"remote,omitempty"`
	Mode            string `json:"mode,omitempty"`
	PathNote        string `json:"pathNote,omitempty"`
	Files           int    `json:"files"`
	Skipped         int    `json:"skipped,omitempty"`
	Deleted         int    `json:"deleted,omitempty"` // 已成功删除的计划项数
	PlanSHA256      string `json:"planSha256,omitempty"`
	DeletePlanned   int    `json:"deletePlanned"`
	DeleteFailed    int    `json:"deleteFailed"`
	DeleteNotDone   int    `json:"deleteNotDone"`             // 计划内但未执行/未成功（已变更、已不存在、取消等）
	DeleteStoppedAt string `json:"deleteStoppedAt,omitempty"` // 删除循环因失败/取消/绑定失效停止时所在的计划项
	// TreePlanned/TreeFailed/TreeNotDone 是目录树传输（putTree/getTree/tar）的
	// 树级文件计数：Planned=进入传输计划的文件数（不含已跳过），
	// Failed=已尝试但失败，NotDone=因取消/连接关闭/整树总预算耗尽未尝试。
	TreePlanned int      `json:"treePlanned,omitempty"`
	TreeFailed  int      `json:"treeFailed,omitempty"`
	TreeNotDone int      `json:"treeNotDone,omitempty"`
	Cancelled   bool     `json:"cancelled,omitempty"`
	TimedOut    bool     `json:"timedOut,omitempty"`
	Bytes       int64    `json:"bytes"`
	Errors      []string `json:"errors,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// putTreeWalkDir 是递归上传的本地遍历入口；生产为 filepath.WalkDir，测试可注入
// 遍历/元数据错误以验证错误不会被吞掉（少传绝不能当全量成功）。
var putTreeWalkDir = filepath.WalkDir

func (c *ctl) putTree(agentID, localDir, remoteDir string, rate int, timeout time.Duration, opts xferOpts, extra ...putOption) (*treeOut, int) {
	budget := c.budgetFrom(timeout, true)
	res := &treeOut{Agent: agentID, Local: localDir, Remote: remoteDir}
	// An optional explicit approval (REPL recursive put) is frozen at the tree
	// root. Validate it before any remote dispatch and derive a per-file approval
	// for every putJSON so target switching/reconnect also blocks each file's
	// initial write and WSS fallback.
	treeApproval := putOptionApproval(extra...)
	checkTreeApproval := func() error {
		if treeApproval == nil {
			return nil
		}
		return treeApproval.validateFor("put", remoteDir, localDir, opts)
	}
	failApproval := func(aerr error) (*treeOut, int) {
		msg := "put approval invalid: " + aerr.Error() + "; nothing was sent"
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, exitDenied
	}
	if aerr := checkTreeApproval(); aerr != nil {
		return failApproval(aerr)
	}
	if !budget.valid() || budget.expired() {
		msg := "put tree timeout before dispatch: wait budget exhausted; nothing was sent"
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		res.TimedOut = true
		return res, exitTimeout
	}
	if opts.Tar {
		// tarPut has no per-chunk approval hook yet; the tree-level approval is
		// still checked before tarPut is allowed to dispatch anything.
		tarTimeout := treeLegacyTimeout(budget, timeout)
		if budget.kind == budgetDeadline && tarTimeout <= 0 {
			msg := "put tree timeout before tar dispatch: wait budget exhausted; nothing was sent"
			res.Error = msg
			res.Errors = append(res.Errors, msg)
			res.TimedOut = true
			return res, exitTimeout
		}
		tres, code := c.tarPutWithin(agentID, localDir, remoteDir, opts, timeout, budget)
		if tres != nil && opts.Path.URelayOnly {
			tres.PathNote = "tar uses the wss-relay stream protocol; --urelay does not apply"
		}
		return tres, code
	}
	fi, err := os.Lstat(localDir)
	if err != nil {
		msg := "not a local directory: " + localDir + " (" + err.Error() + ")"
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, exitFailed
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		msg := "local directory is a symlink/reparse point; refusing recursive put: " + localDir
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, exitFailed
	}
	if !fi.IsDir() {
		msg := "not a local directory: " + localDir
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, exitFailed
	}
	type putJob struct {
		local, remote, rel string
		size               int64
		mtime              int64
	}
	var jobs []putJob
	var totalBytes int64
	walkErr := putTreeWalkDir(localDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return fmt.Errorf("walk local %q: %w", p, werr)
		}
		if p == localDir {
			return nil
		}
		rel, rerr := filepath.Rel(localDir, p)
		if rerr != nil {
			return fmt.Errorf("local relative path %q: %w", p, rerr)
		}
		info, ierr := d.Info()
		if ierr != nil {
			return fmt.Errorf("local stat %q: %w", p, ierr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local path %q is a symlink/reparse point; refusing recursive put", rel)
		}
		if d.IsDir() || info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("local path %q is not a regular file; refusing recursive put", rel)
		}
		jobs = append(jobs, putJob{local: p, remote: joinRemote(remoteDir, rel), rel: rel, size: info.Size(), mtime: info.ModTime().Unix()})
		totalBytes += info.Size()
		return nil
	})
	if walkErr != nil {
		// A partial walk must never be uploaded as if it were the whole tree.
		msg := "scan local directory: " + walkErr.Error()
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, exitFailed
	}

	// 远端清单（--sync / --skip-existing 时）
	if opts.Sync || (opts.SkipExisting && !opts.Overwrite) {
		remoteMap := map[string]jEntry{}
		if aerr := checkTreeApproval(); aerr != nil {
			return failApproval(aerr)
		}
		lr, code := c.listDirWithin(agentID, remoteDir, true, budget)
		if aerr := checkTreeApproval(); aerr != nil {
			return failApproval(aerr)
		}
		if code != exitOK || lr == nil {
			msg := "list remote directory: remote listing failed"
			if lr != nil && strings.TrimSpace(lr.Error) != "" {
				msg = "list remote directory: " + lr.Error
			}
			res.Error = msg
			res.Errors = append(res.Errors, msg)
			if code == exitOK {
				code = exitFailed
			}
			if code == exitTimeout || budget.expired() {
				res.TimedOut = true
				code = exitTimeout
			}
			return res, code
		}
		for _, e := range lr.Entries {
			if !e.Dir {
				remoteMap[strings.ReplaceAll(e.Name, "\\", "/")] = e
			}
		}
		kept := jobs[:0]
		for _, j := range jobs {
			key := strings.ReplaceAll(j.rel, "\\", "/")
			if re, ok := remoteMap[key]; ok && re.Size == j.size {
				if opts.Checksum {
					if aerr := checkTreeApproval(); aerr != nil {
						return failApproval(aerr)
					}
					if st, sc := c.statWithin(agentID, j.remote, true, budget.capped(30*time.Second)); sc == exitOK && st.SHA256 != "" {
						if aerr := checkTreeApproval(); aerr != nil {
							return failApproval(aerr)
						}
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

	res.TreePlanned = len(jobs)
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
				if blocked, timedOut := treeDispatchBlocked(c, budget); blocked {
					mu.Lock()
					res.TreeNotDone++
					if timedOut {
						res.TimedOut = true
						res.Errors = append(res.Errors, j.rel+": wait budget exhausted before upload; request not sent")
					} else {
						res.Cancelled = true
						res.Errors = append(res.Errors, j.rel+": cancelled/connection closed before upload")
					}
					mu.Unlock()
					continue
				}
				var fileExtra []putOption
				if treeApproval != nil {
					if aerr := checkTreeApproval(); aerr != nil {
						mu.Lock()
						res.TreeNotDone++
						res.Errors = append(res.Errors, j.rel+": put approval invalid: "+aerr.Error())
						mu.Unlock()
						continue
					}
					child, derr := treeApproval.derivePutApproval(j.local, j.remote, workerOpts)
					if derr != nil {
						mu.Lock()
						res.TreeNotDone++
						res.Errors = append(res.Errors, j.rel+": put approval invalid: "+derr.Error())
						mu.Unlock()
						continue
					}
					fileExtra = []putOption{withPutApproval(child)}
				}
				r, fileCode := c.putJSON(agentID, j.local, j.remote, rate, timeout, workerOpts, append(fileExtra, withPutBudget(budget))...)
				mu.Lock()
				if r != nil && r.OK {
					if !r.Skipped {
						res.Files++
						res.Bytes += r.Size
					}
				} else {
					res.TreeFailed++
					if syncCancelled(c) {
						res.Cancelled = true
					}
					if budget.expired() {
						res.TimedOut = true
					}
					if fileCode == exitTimeout {
						res.TimedOut = true
					}
					msg := "put failed"
					if r != nil && r.Error != "" {
						msg = r.Error
					}
					res.Errors = append(res.Errors, j.rel+": "+msg)
				}
				mu.Unlock()
				if r != nil && r.OK {
					// 保持远端 mtime 与本地一致，便于下次 --sync 命中
					// chtimes 无回包（fire-and-forget），不带 ID，避免 hub 为每次同步新建一条短 TTL 路由
					if treeApproval != nil {
						if aerr := checkTreeApproval(); aerr != nil {
							mu.Lock()
							res.Errors = append(res.Errors, j.rel+": put approval invalid before chtimes: "+aerr.Error())
							mu.Unlock()
							continue
						}
					}
					if blocked, timedOut := treeDispatchBlocked(c, budget); blocked {
						mu.Lock()
						if timedOut {
							res.TimedOut = true
							res.Errors = append(res.Errors, j.rel+": file uploaded but chtimes not sent: wait budget exhausted")
						} else {
							res.Cancelled = true
							res.Errors = append(res.Errors, j.rel+": file uploaded but chtimes not sent: connection closed")
						}
						mu.Unlock()
						continue
					}
					msg := &wa.Msg{T: "chtimes", Agent: agentID, Path: j.remote, ModTime: j.mtime}
					if delivery, err := c.writeGuarded(context.Background(), budget.capped(defaultWriteTimeout), msg, checkTreeApproval); err != nil {
						status := "chtimes not sent"
						if delivery == writeUncertain {
							status = "chtimes delivery uncertain"
						}
						mu.Lock()
						if budget.expired() || errors.Is(err, errBudgetExpired) {
							res.TimedOut = true
						}
						res.Errors = append(res.Errors, j.rel+": "+status+": "+err.Error())
						mu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()
	if len(res.Errors) > 0 || res.TreeFailed > 0 || res.TreeNotDone > 0 || res.Cancelled || res.TimedOut {
		res.OK = false
		res.Error = fmt.Sprintf("tree put incomplete: planned=%d completed=%d failed=%d notDone=%d; no automatic retry", res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone)
		code := exitFailed
		if res.TimedOut {
			code = exitTimeout
		}
		return res, code
	}
	if opts.Path.URelayOnly && rate != 0 {
		res.PathNote = "rate-limited transfer uses wss-relay; --urelay skipped"
	}
	res.OK = true
	return res, exitOK
}

// getTreeListDir 是普通目录下载清单读取的测试注入点；生产实现调用 c.listDir。
var getTreeListDir func(c *ctl, agentID, remoteDir string, timeout time.Duration) (*lsOut, int)

func (c *ctl) getTree(agentID, remoteDir, localDir string, rate int, timeout time.Duration, opts xferOpts) (*treeOut, int) {
	budget := c.budgetFrom(timeout, true)
	if opts.Tar {
		if opts.Delete || opts.DeletePlan != nil {
			return &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, Error: "sync --delete is not supported with --tar; no files were deleted"}, exitFailed
		}
		tarTimeout := treeLegacyTimeout(budget, timeout)
		if budget.kind == budgetDeadline && tarTimeout <= 0 {
			return &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, TimedOut: true, Error: "get tree timeout before tar dispatch: wait budget exhausted; nothing was sent"}, exitTimeout
		}
		res, code := c.tarGetWithin(agentID, remoteDir, localDir, opts, timeout, budget)
		if res != nil && opts.Path.URelayOnly {
			res.PathNote = "tar uses the wss-relay stream protocol; --urelay does not apply"
		}
		return res, code
	}
	if opts.Delete || opts.DeletePlan != nil {
		if !opts.Sync {
			return &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, Error: "sync --delete requires --sync; no files were deleted"}, exitFailed
		}
		if opts.DeletePlan == nil {
			return &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, Error: "sync --delete refused: a validated change plan must be approved and bound through the safety gate (xferOpts.DeletePlan is empty); no files were deleted"}, exitDenied
		}
		return c.getTreeSyncDeleteWithin(agentID, remoteDir, localDir, rate, timeout, opts, budget)
	}
	res := &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir}
	if !budget.valid() || budget.expired() {
		res.Error = "get tree timeout before dispatch: wait budget exhausted; nothing was sent"
		res.Errors = append(res.Errors, res.Error)
		res.TimedOut = true
		return res, exitTimeout
	}
	localRoot, rerr := filepath.Abs(localDir)
	if rerr != nil {
		res.Error = "resolve local root: " + rerr.Error()
		res.Errors = append(res.Errors, res.Error)
		return res, exitFailed
	}
	localRoot = filepath.Clean(localRoot)
	res.Local = localRoot
	if fi, lerr := os.Lstat(localRoot); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			res.Error = "local root is a symlink/reparse point; refusing: " + localRoot
			res.Errors = append(res.Errors, res.Error)
			return res, exitFailed
		}
		if !fi.IsDir() {
			res.Error = "local root is not a directory: " + localRoot
			res.Errors = append(res.Errors, res.Error)
			return res, exitFailed
		}
	} else if !os.IsNotExist(lerr) {
		res.Error = "local root is not accessible: " + lerr.Error()
		res.Errors = append(res.Errors, res.Error)
		return res, exitFailed
	}
	lr, code := treeListDirWithin(c, agentID, remoteDir, timeout, budget)
	if code != exitOK || lr == nil {
		if lr != nil && strings.TrimSpace(lr.Error) != "" {
			res.Error = lr.Error
		} else {
			res.Error = "remote listing failed"
		}
		res.Errors = append(res.Errors, res.Error)
		if code == exitOK {
			code = exitFailed
		}
		if code == exitTimeout || budget.expired() {
			res.TimedOut = true
			code = exitTimeout
		}
		return res, code
	}
	if budget.expired() {
		res.Error = "get tree timeout after remote listing: wait budget exhausted; no files were downloaded"
		res.Errors = append(res.Errors, res.Error)
		res.TimedOut = true
		return res, exitTimeout
	}
	entries, verr := manifestEntriesFromListing(lr, false)
	if verr != nil {
		res.Error = "invalid remote listing: " + verr.Error()
		res.Errors = append(res.Errors, res.Error)
		return res, exitFailed
	}
	type getJob struct {
		remote, local, name string
		off                 int64
		mtime               int64
	}
	var jobs []getJob
	var totalBytes int64
	for _, e := range entries {
		if e.Dir {
			continue
		}
		lp := filepath.Join(localRoot, filepath.FromSlash(e.Path))
		if !pathInsideRoot(localRoot, lp) {
			res.Error = "remote entry escapes local root: " + e.Path
			res.Errors = append(res.Errors, res.Error)
			return res, exitFailed
		}
		if budget.expired() {
			res.Error = "get tree timeout while planning local targets: wait budget exhausted; no files were downloaded"
			res.Errors = append(res.Errors, res.Error)
			res.TimedOut = true
			return res, exitTimeout
		}
		if lerr := ensureLocalSafeNoSymlinks(localRoot, lp); lerr != nil {
			res.TreePlanned++
			res.TreeFailed++
			res.Errors = append(res.Errors, e.Path+": "+lerr.Error())
			continue
		}
		if err := os.MkdirAll(filepath.Dir(lp), 0755); err != nil {
			res.TreePlanned++
			res.TreeFailed++
			res.Errors = append(res.Errors, e.Path+": "+err.Error())
			continue
		}
		lfi, lerr := os.Stat(lp)
		if lerr == nil && lfi.IsDir() {
			res.TreePlanned++
			res.TreeFailed++
			res.Errors = append(res.Errors, e.Path+": local path is a directory")
			continue
		}
		localExists := lerr == nil && !lfi.IsDir()
		skip := false
		if (opts.Sync || (opts.SkipExisting && !opts.Overwrite)) && localExists && lfi.Size() == e.Size {
			if opts.Checksum {
				if st, sc := c.statWithin(agentID, joinRemote(remoteDir, e.Path), true, budget.capped(30*time.Second)); sc == exitOK && st.SHA256 != "" {
					if budget.expired() {
						res.Error = "get tree timeout after checksum lookup: wait budget exhausted; no files were downloaded"
						res.Errors = append(res.Errors, res.Error)
						res.TimedOut = true
						return res, exitTimeout
					}
					if lsha, herr := sha256File(lp); herr == nil && strings.EqualFold(lsha, st.SHA256) {
						skip = true
					}
				}
				if budget.expired() {
					res.Error = "get tree timeout while checking existing files: wait budget exhausted; no files were downloaded"
					res.Errors = append(res.Errors, res.Error)
					res.TimedOut = true
					return res, exitTimeout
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
		jobs = append(jobs, getJob{remote: joinRemote(remoteDir, e.Path), local: lp, name: e.Path, off: off, mtime: e.MTime})
		res.TreePlanned++
		if e.Size-off > 0 {
			totalBytes += e.Size - off
		}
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
	workerOpts.DeletePlan = nil
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < nw; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				if blocked, timedOut := treeDispatchBlocked(c, budget); blocked {
					mu.Lock()
					res.TreeNotDone++
					if timedOut {
						res.TimedOut = true
						res.Errors = append(res.Errors, j.name+": wait budget exhausted before download; request not sent")
					} else {
						res.Cancelled = true
						res.Errors = append(res.Errors, j.name+": cancelled/connection closed before download")
					}
					mu.Unlock()
					continue
				}
				r, fileCode := c.getJSONWithExpectationWithin(agentID, j.remote, j.local, j.off, rate, timeout, workerOpts, nil, budget)
				mu.Lock()
				if r != nil && r.OK {
					res.Files++
					res.Bytes += r.Size
				} else {
					res.TreeFailed++
					if syncCancelled(c) {
						res.Cancelled = true
					}
					if budget.expired() {
						res.TimedOut = true
					}
					if fileCode == exitTimeout {
						res.TimedOut = true
					}
					msg := "get failed"
					if r != nil && r.Error != "" {
						msg = r.Error
					}
					res.Errors = append(res.Errors, j.name+": "+msg)
				}
				mu.Unlock()
				if r != nil && r.OK && j.mtime > 0 {
					mt := time.Unix(j.mtime, 0)
					_ = os.Chtimes(j.local, mt, mt)
				}
			}
		}()
	}
	wg.Wait()
	if len(res.Errors) > 0 || res.TreeFailed > 0 || res.TreeNotDone > 0 || res.Cancelled || res.TimedOut {
		res.OK = false
		res.Error = fmt.Sprintf("tree get incomplete: planned=%d completed=%d failed=%d notDone=%d; no automatic retry", res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone)
		code := exitFailed
		if res.TimedOut {
			code = exitTimeout
		}
		return res, code
	}
	if opts.Path.URelayOnly && rate != 0 {
		res.PathNote = "rate-limited transfer uses wss-relay; --urelay skipped"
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
	fileSize := int64(len(data))
	var oldSince int64
	oldHost, oldUser := "", ""
	if a := c.agentByID(agentID); a != nil {
		oldSince, oldHost, oldUser = a.Since, a.Host, a.User
	}
	// One explicit budget covers stage/fack, chunks/fend and apply/msg. The
	// stage-fack (15s) and apply-msg (10s) waits are phase caps within it, so
	// the exhausted remainder is never handed to a "0 == unlimited" waiter.
	budget := c.budgetFrom(timeout, true)
	sid := c.nextRequestID("u")
	stageSub, oerr := c.openRequest(sid, agentID, "fack", "fend", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer stageSub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "update_stage", Agent: agentID, ID: sid, Size: fileSize, SHA256: sum}); serr != nil {
		res.Error = "send update_stage: " + serr.Error()
		return res, errCode(serr)
	}
	m, err := stageSub.wait(budget.capped(15*time.Second), "fack", "err")
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	if !m.OK {
		res.Error = "remote update_stage fack reported OK=false"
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
		if _, serr := c.writeTracked(budget, &wa.Msg{T: "fchunk", Agent: agentID, ID: sid, D: base64.StdEncoding.EncodeToString(data[i:j])}); serr != nil {
			res.Error = "send update chunk: " + serr.Error() + "; staging result unknown"
			return res, errCode(serr)
		}
	}
	if _, serr := c.writeTracked(budget, buildPutFend(agentID, sid, fileSize, sum)); serr != nil {
		res.Error = "send update fend: " + serr.Error() + "; staging result unknown"
		return res, errCode(serr)
	}
	m, err = stageSub.wait(budget, "fend", "err")
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	if strings.TrimSpace(m.SHA256) == "" {
		res.Error = "remote update fend did not report staged sha256"
		return res, exitFailed
	}
	if verr := validatePutFend(m, fileSize, sum); verr != nil {
		res.Error = "staged file verification failed: " + verr.Error()
		return res, exitFailed
	}
	aid := c.nextRequestID("y")
	applySub, aoerr := c.openRequest(aid, agentID, "msg", "err")
	if aoerr != nil {
		res.Error = "request could not be registered: " + aoerr.Error()
		return res, exitFailed
	}
	defer applySub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "update_apply", Agent: agentID, ID: aid, Path: tmp}); serr != nil {
		res.Error = "send update_apply: " + serr.Error()
		return res, errCode(serr)
	}
	m, err = applySub.next(budget.capped(10 * time.Second))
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
