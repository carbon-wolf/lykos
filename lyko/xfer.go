package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	wa "github.com/carbon-wolf/lykos/common"
)

// xferOpts 是单次文件传输的选项（并发安全：只读共享）。
type xferOpts struct {
	Resume       bool
	Compress     bool   // gzip 压缩（P2P 单文件 / tar）
	Segments     int    // 单文件下载分段并发数（get，P2P）
	SkipExisting bool   // 本地/远端已有同大小文件则跳过
	Overwrite    bool   // 强制覆盖（优先于 SkipExisting）
	Tar          bool   // 目录传输使用 tar 流式打包/解包
	Sync         bool   // 目录差量同步（跳过未变化文件）
	Checksum     bool   // 同步/跳过时用 sha256 比对（而非 size+mtime）
	Delete       bool   // get -r --sync 时删除本地多余文件
	Progress     bool   // 是否打印进度
	Parallel     int    // worker 数；0=自适应
	AuditSource  string // 审计来源（空=cli；REPL 调用方设 "repl"）
	// Path 是本次操作的数据路径策略（--relay 仅 WSS / --urelay 仅 UDP 中继），
	// 随目录 worker/分段/池复用传递；零值表示默认路径。不是进程级全局变量。
	Path pathPolicy
	// DeletePlan 是已通过安全门禁的目录同步变更计划。只有 Sync+Delete 同时为
	// true 且计划通过校验（摘要、根目录、条目）时才会执行删除；未绑定时拒绝。
	DeletePlan *syncPlan
}

// fileExpectation 是调用方（计划同步）给出的远端文件长度与摘要契约。
// 下载/校验必须在替换本地目标前同时满足；不匹配时保留旧文件。
type fileExpectation struct {
	Size   int64
	SHA256 string
	// CheckBase 为 true 时（计划同步下载），在替换本地目标的 rename 之前再次
	// 复核本地基态是否仍与计划生成时一致；不一致则失败并保留当前本地文件。
	CheckBase  bool
	BaseExists bool
	BaseSize   int64
	BaseMTime  int64
	BaseSHA256 string
}

func fileIsTTY(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sha256FileRange 计算文件 [off, off+n) 区间的 sha256，用于续传前缀一致性证据。
func sha256FileRange(path string, off, n int64) (string, error) {
	if off < 0 || n < 0 {
		return "", fmt.Errorf("invalid hash range off=%d n=%d", off, n)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file: %s", path)
	}
	if st.Size() < off+n {
		return "", fmt.Errorf("file %s is %d bytes, need %d", path, st.Size(), off+n)
	}
	if off > 0 {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return "", err
		}
	}
	h := sha256.New()
	nCopied, err := io.CopyN(h, f, n)
	if err != nil {
		return "", err
	}
	if nCopied != n {
		return "", io.ErrUnexpectedEOF
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyFileOnDisk 重读磁盘文件核对长度与摘要（wantSize < 0 表示不限制长度，
// wantSHA 为空表示不核对摘要）。成功时返回实际长度与小写摘要。
func verifyFileOnDisk(path string, wantSize int64, wantSHA string) (int64, string, error) {
	return wa.VerifyFileOnDisk(path, wantSize, wantSHA)
}

// wssFileCommitOps returns one FileCommitOps instance whose file operations are
// wired to the pre-existing wss* variables. Those variables are kept only as a
// compatibility adapter for in-tree tests/fixtures outside B7's write scope;
// production behavior is the real OS calls, and new tests inject a per-instance
// ops copy instead of mutating package globals.
func wssFileCommitOps() wa.FileCommitOps {
	ops := wa.DefaultFileCommitOps()
	ops.CreateTemp = wssCreateTemp
	ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
		if f, ok := h.(*os.File); ok {
			return wssWriteFile(f, p)
		}
		return h.Write(p)
	}
	ops.Sync = func(h wa.CommitHandle) error {
		if f, ok := h.(*os.File); ok {
			return wssSyncFile(f)
		}
		return h.Sync()
	}
	ops.Close = func(h wa.CommitHandle) error {
		if f, ok := h.(*os.File); ok {
			return wssCloseFile(f)
		}
		return h.Close()
	}
	ops.Verify = wssVerifyTempFile
	ops.Rename = wssRenameFile
	ops.Remove = wssRemoveFile
	return ops
}

// p2pFileCommitOps returns a fresh real-OS ops instance for P2P receives. The
// P2P receive paths previously bypassed every fault seam by calling os.*
// directly; they now accept an instance ops for injection in tests.
func p2pFileCommitOps() wa.FileCommitOps {
	return wa.DefaultFileCommitOps()
}

// tarFileCommitOps returns a fresh ops instance for tar commits; Rename and
// RemoveAll stay wired to the legacy tar* test variables so existing tar
// fixtures outside B7 keep working. New tests can override any field per
// instance.
func tarFileCommitOps() wa.FileCommitOps {
	ops := wa.DefaultFileCommitOps()
	ops.Rename = func(oldpath, newpath string) error { return tarRenameFile(oldpath, newpath) }
	ops.RemoveAll = func(path string) error { return tarRemoveAll(path) }
	return ops
}

// commitBaselineFromExpectation converts a sync-plan approved baseline into the
// shared snapshot shape. CheckBase keeps the previous stricter behavior: the
// plan's recorded size/mtime/sha256 are all compared before replacement.
func commitBaselineFromExpectation(exp *fileExpectation) wa.FileSnapshot {
	if exp == nil || !exp.CheckBase {
		return wa.FileSnapshot{}
	}
	if !exp.BaseExists {
		return wa.FileSnapshot{Known: true, Exists: false}
	}
	return wa.FileSnapshot{
		Known: true, Exists: true, IsRegular: true,
		Size: exp.BaseSize, ModTimeNS: exp.BaseMTime,
		HasSHA: true, SHA256: strings.ToLower(strings.TrimSpace(exp.BaseSHA256)),
	}
}

// downloadStartBaseline captures the single baseline for one overall download
// (across the P2P attempt and any WSS fallback). Ordinary single-file receives
// therefore protect the target's start-of-receive facts too, not only sync
// plans with CheckBase.
func downloadStartBaseline(localPath string, exp *fileExpectation) (wa.FileSnapshot, error) {
	if exp != nil && exp.CheckBase {
		return commitBaselineFromExpectation(exp), nil
	}
	fc := wa.NewFileCommitter(p2pFileCommitOps())
	snap := fc.Snapshot(localPath, true)
	if !snap.Known {
		return wa.FileSnapshot{}, fmt.Errorf("snapshot local target: %s", snap.Err)
	}
	if snap.Exists && (snap.IsSymlink || !snap.IsRegular) {
		return wa.FileSnapshot{}, fmt.Errorf("local target is not a regular file: %s", localPath)
	}
	if snap.Exists && !snap.HasSHA {
		return wa.FileSnapshot{}, fmt.Errorf("hash local target baseline: %s", snap.Err)
	}
	return snap, nil
}

// commitResultError formats a non-committed result, keeping the primary error
// chain (errors.Is(..., wa.ErrCommitConflict) stays valid) and appending any
// cleanup diagnostic.
func commitResultError(res wa.CommitResult) error {
	switch {
	case res.Err != nil && res.CleanupErr != nil:
		return fmt.Errorf("%w; cleanup failed: %v", res.Err, res.CleanupErr)
	case res.Err != nil:
		return res.Err
	case res.CleanupErr != nil:
		return res.CleanupErr
	default:
		return errors.New("file commit failed without detail")
	}
}

// commitStageWriter adapts a FileCommit stage to io.Writer while treating short
// writes as failures (WriteAll semantics).
type commitStageWriter struct{ s *wa.CommitStage }

func (w commitStageWriter) Write(p []byte) (int, error) {
	if err := w.s.WriteAll(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// copyPrefixToStage copies the first n bytes of src into the owned stage (used
// by resume receives). The caller closes/syncs the stage before handing the
// path to another writer.
func copyPrefixToStage(src string, stage *wa.CommitStage, n int64) error {
	if n == 0 {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	copied, cerr := io.CopyN(commitStageWriter{stage}, in, n)
	if cerr == nil && copied != n {
		cerr = io.ErrUnexpectedEOF
	}
	kerr := in.Close()
	if cerr != nil {
		return cerr
	}
	return kerr
}

// gunzipStageTo decompresses an owned gzip staging file into dstPath, which
// must already be an exclusively-owned regular file (O_CREATE is deliberately
// absent). The gzip reader is drained to EOF and closed, then the output is
// synced and closed in order; any error fails the receive before commit.
func gunzipStageTo(fc *wa.FileCommitter, gzPath, dstPath string) (int64, error) {
	in, err := fc.Ops.Open(gzPath)
	if err != nil {
		return 0, err
	}
	zr, err := gzip.NewReader(in)
	if err != nil {
		_ = in.Close()
		return 0, err
	}
	out, err := fc.Ops.OpenFile(dstPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		_ = zr.Close()
		_ = in.Close()
		return 0, err
	}
	buf := make([]byte, 64*1024)
	var written int64
	var copyErr error
	for {
		n, rerr := zr.Read(buf)
		if n > 0 {
			if werr := writeAllCommitOps(fc, out, buf[:n]); werr != nil {
				copyErr = fmt.Errorf("write decompressed temp: %w", werr)
				break
			}
			written += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			copyErr = fmt.Errorf("read gzip stream: %w", rerr)
			break
		}
	}
	if cerr := zr.Close(); copyErr == nil && cerr != nil {
		copyErr = fmt.Errorf("close gzip reader: %w", cerr)
	}
	if cerr := in.Close(); copyErr == nil && cerr != nil {
		copyErr = fmt.Errorf("close gzip staging: %w", cerr)
	}
	if copyErr == nil {
		if serr := fc.Ops.Sync(out); serr != nil {
			copyErr = fmt.Errorf("sync decompressed temp: %w", serr)
		}
	}
	if cerr := fc.Ops.Close(out); copyErr == nil && cerr != nil {
		copyErr = fmt.Errorf("close decompressed temp: %w", cerr)
	}
	if copyErr != nil {
		return written, copyErr
	}
	return written, nil
}

func writeAllCommitOps(fc *wa.FileCommitter, f *os.File, p []byte) error {
	for len(p) > 0 {
		n, err := fc.Ops.Write(f, p)
		if err != nil {
			return err
		}
		if n != len(p) {
			return fmt.Errorf("short write: wrote %d of %d bytes", n, len(p))
		}
		p = p[n:]
	}
	return nil
}

// sanitizeTempBase 生成可用于 os.CreateTemp pattern 的安全文件名片段。
func sanitizeTempBase(name string) string {
	if name == "" {
		return "download"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '*' || r == '?' || r == ':' || r == '/' || r == '\\' || r < 0x20:
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// gzipFileToHandle 把 src 压缩写入调用方已独占打开的 out 句柄。它不创建、不
// 截断也不删除任何路径：临时文件的归属与清理由创建它的调用方负责。
func gzipFileToHandle(src string, out *os.File) (cerr error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() {
		if e := in.Close(); cerr == nil {
			cerr = e
		}
	}()
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}

// gzipToTempWriter 是压缩写入的测试注入点；生产实现为 gzipFileToHandle。
var gzipToTempWriter = gzipFileToHandle

// gzipToExclusiveTemp 在 src 所在目录用 os.CreateTemp（O_EXCL，不跟随既有文件）
// 创建本次操作独占的压缩临时文件，并把压缩数据直接写入已创建的句柄。只有本次
// 成功创建的临时文件会在失败时被删除；源文件与任何同名相邻文件均不触碰。
// 成功后返回临时文件路径与大小，调用方负责在发送完成后删除它。
func gzipToExclusiveTemp(src string) (tmpPath string, tmpSize int64, err error) {
	dir := filepath.Dir(src)
	pattern := "." + sanitizeTempBase(filepath.Base(src)) + ".tx-*.gz"
	out, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", 0, fmt.Errorf("create compress temp: %w", err)
	}
	tmp := out.Name()
	done := false
	defer func() {
		if !done {
			_ = out.Close()
			_ = os.Remove(tmp)
		}
	}()
	if werr := gzipToTempWriter(src, out); werr != nil {
		return "", 0, werr
	}
	if cerr := out.Close(); cerr != nil {
		return "", 0, cerr
	}
	ti, serr := os.Stat(tmp)
	if serr != nil {
		return "", 0, serr
	}
	done = true
	return tmp, ti.Size(), nil
}

// ensureSpace 在写文件前检查目标磁盘剩余空间，不足则报错（留 16MB 余量）。
func ensureSpace(path string, need int64) error {
	if need <= 0 {
		return nil
	}
	free, err := diskFree(path)
	if err != nil {
		return nil // 查不到就不阻塞传输
	}
	const margin = 16 << 20
	if uint64(need)+margin > free {
		return fmt.Errorf("not enough disk space: need %s, free %s", humanBytes(need), humanBytes(int64(free)))
	}
	return nil
}

// ---------- 进度 / ETA ----------

type progressPrinter struct {
	label   string
	total   int64
	start   time.Time
	lastAt  time.Time
	lastN   int64
	enabled bool
	tty     bool
	done    bool
}

func newProgress(label string, total int64, enabled bool) *progressPrinter {
	if !enabled {
		return &progressPrinter{}
	}
	return &progressPrinter{label: label, total: total, start: time.Now(), enabled: true, tty: fileIsTTY(os.Stderr)}
}

func (p *progressPrinter) setTotal(total int64) {
	if p == nil || !p.enabled {
		return
	}
	if total > p.total {
		p.total = total
	}
}

func (p *progressPrinter) update(n int64) {
	if p == nil || !p.enabled || p.done {
		return
	}
	now := time.Now()
	iv := 200 * time.Millisecond
	if !p.tty {
		iv = time.Second
	}
	if now.Sub(p.lastAt) < iv && (p.total <= 0 || n < p.total) {
		return
	}
	p.lastAt = now
	p.render(n, false)
}

func (p *progressPrinter) finish() {
	if p == nil || !p.enabled || p.done {
		return
	}
	p.done = true
	p.render(p.lastN, true)
}

func (p *progressPrinter) render(n int64, final bool) {
	if n < p.lastN && !final {
		n = p.lastN
	}
	if n > p.lastN {
		p.lastN = n
	}
	el := time.Since(p.start).Seconds()
	if el < 0.001 {
		el = 0.001
	}
	rate := float64(n) / el
	line := fmt.Sprintf("[%s] %s", p.label, humanBytes(n))
	if p.total > 0 {
		line += fmt.Sprintf(" / %s (%.0f%%)", humanBytes(p.total), 100*float64(n)/float64(p.total))
	}
	line += fmt.Sprintf(" %s/s", humanBytes(int64(rate)))
	if p.total > 0 && rate > 0 && n < p.total {
		line += " ETA " + humanDur(time.Duration(float64(p.total-n)/rate)*time.Second)
	}
	if p.tty {
		fmt.Fprintf(os.Stderr, "\r%-78s", line)
		if final {
			fmt.Fprintln(os.Stderr)
		}
	} else {
		fmt.Fprintln(os.Stderr, line)
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit && exp < 4; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

func humanDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Seconds())
	if s >= 3600 {
		return fmt.Sprintf("%dh%02dm", s/3600, (s%3600)/60)
	}
	if s >= 60 {
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	}
	return fmt.Sprintf("%ds", s)
}
