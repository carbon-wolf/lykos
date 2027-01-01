package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// 测试注入点（生产值为真实实现）。
var (
	tarWalkDirFn        = filepath.WalkDir
	tarWriteLocalFn     = writeTarLocal
	tarCreateWireTemp   = func(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }
	tarSyncWireTemp     = func(f *os.File) error { return f.Sync() }
	tarCloseWireTemp    = func(f *os.File) error { return f.Close() }
	tarCreateStage      = func(parent, pattern string) (string, error) { return os.MkdirTemp(parent, pattern) }
	tarExtractIntoStage = tarExtractIntoStageDefault
	tarCommitStage      = func(stage, root string) (int, int64, error) {
		return tarCommitStageWithOpsResult(stage, root, tarFileCommitOps())
	}
	tarRemoveAll  = os.RemoveAll
	tarRenameFile = os.Rename
	// errTarBudgetBeforeCommit stops a multi-file tar commit before the next
	// target is touched. It is distinct from a per-file commit failure so
	// partial counts can report "not attempted" instead of "failed".
	errTarBudgetBeforeCommit = errors.New("wait budget exhausted before next tar file commit")
	tarCommitStageBudget     = func(stage, root string, budget waitBudget) (int, int64, error) {
		var stop func() bool
		if budget.valid() {
			stop = func() bool { return tarBudgetStop(budget) }
		}
		return tarCommitStageWithStop(stage, root, tarFileCommitOps(), stop)
	}
)

// safeJoinLocal 把 tar 内路径规范化后安全拼到 root 下：拒绝绝对路径、盘符/冒号、
// 空段、"."/".."、控制字符与任何逃逸。
func safeJoinLocal(root, name string) (string, bool) {
	canon, err := canonicalRelPath(name)
	if err != nil {
		return "", false
	}
	dst := filepath.Join(root, filepath.FromSlash(canon))
	if !pathInsideRoot(root, dst) {
		return "", false
	}
	return dst, true
}

// extractTarStream 把已校验的 tar 流解包到隔离暂存目录 root，检查每一步写入/
// 同步/关闭/长度/mtime 返回；遇到不安全路径、截断条目或重复文件立即失败。
// 链接/设备等特殊条目不会落盘（跳过），避免在暂存/目标中创建链接或设备。
func extractTarStream(tr *tar.Reader, root string) (int, int64, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return 0, 0, err
	}
	if fi, err := os.Lstat(root); err != nil {
		return 0, 0, err
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return 0, 0, fmt.Errorf("tar staging root %q is not a real directory", root)
	}
	files := 0
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, total, fmt.Errorf("tar header: %w", err)
		}
		dst, ok := safeJoinLocal(root, hdr.Name)
		if !ok {
			return files, total, fmt.Errorf("tar entry has unsafe path %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return files, total, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return files, total, fmt.Errorf("tar entry %q has negative size", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return files, total, err
			}
			f, oerr := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if oerr != nil {
				return files, total, oerr
			}
			n, cerr := io.Copy(f, tr)
			serr := f.Sync()
			clerr := f.Close()
			if cerr != nil {
				_ = os.Remove(dst)
				return files, total, fmt.Errorf("tar extract %s: %w", hdr.Name, cerr)
			}
			if serr != nil {
				_ = os.Remove(dst)
				return files, total, fmt.Errorf("tar sync %s: %w", hdr.Name, serr)
			}
			if clerr != nil {
				_ = os.Remove(dst)
				return files, total, fmt.Errorf("tar close %s: %w", hdr.Name, clerr)
			}
			if n != hdr.Size {
				_ = os.Remove(dst)
				return files, total, fmt.Errorf("tar entry %s truncated: got %d of %d bytes", hdr.Name, n, hdr.Size)
			}
			if !hdr.ModTime.IsZero() {
				if terr := os.Chtimes(dst, hdr.ModTime, hdr.ModTime); terr != nil {
					_ = os.Remove(dst)
					return files, total, fmt.Errorf("tar mtime %s: %w", hdr.Name, terr)
				}
			}
			files++
			total += n
		default:
			// 忽略符号链接/硬链接/设备/FIFO 等特殊条目，不在本地创建它们。
		}
	}
	return files, total, nil
}

// writeTarLocal 把本地目录打包进 tar.Writer（目录项一并写入以保留空目录）。
// 任何遍历/元数据/打开/读取/关闭错误都向上返回；文件长度中途变化也报错。
func writeTarLocal(tw *tar.Writer, root string) (int, int64, error) {
	root = filepath.Clean(root)
	files := 0
	var total int64
	err := tarWalkDirFn(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		name := filepath.ToSlash(rel)
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if d.IsDir() {
			if werr := tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: info.ModTime()}); werr != nil {
				return werr
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if werr := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: int64(info.Mode().Perm()), Size: info.Size(), ModTime: info.ModTime()}); werr != nil {
			return werr
		}
		f, oerr := os.Open(p)
		if oerr != nil {
			return oerr
		}
		n, cerr := io.Copy(tw, f)
		clerr := f.Close()
		if cerr != nil {
			return cerr
		}
		if clerr != nil {
			return clerr
		}
		if n != info.Size() {
			return fmt.Errorf("tar: %s changed size while reading (%d of %d)", name, n, info.Size())
		}
		files++
		total += n
		return nil
	})
	return files, total, err
}

// resolveTarLocalRoot 解析 tar 下载/上传使用的本地根目录：拒绝目标本身为符号链接
// 或非目录；允许目标尚不存在，但会解析最近已存在祖先的符号链接后拼回剩余路径。
func resolveTarLocalRoot(localDir string) (string, error) {
	if strings.TrimSpace(localDir) == "" {
		localDir = "."
	}
	abs, err := filepath.Abs(localDir)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if fi, lerr := os.Lstat(abs); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("local target %q is a symlink/reparse point; refusing", abs)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("local target %q is not a directory", abs)
		}
		real, rerr := filepath.EvalSymlinks(abs)
		if rerr != nil {
			return "", fmt.Errorf("resolve local target %q: %v", abs, rerr)
		}
		return filepath.Clean(real), nil
	} else if !os.IsNotExist(lerr) {
		return "", lerr
	}
	cur := abs
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("local target %q has no existing ancestor", abs)
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		fi, lerr := os.Lstat(cur)
		if lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				real, rerr := filepath.EvalSymlinks(cur)
				if rerr != nil {
					return "", fmt.Errorf("resolve local target ancestor %q: %v", cur, rerr)
				}
				cur = real
				if fi2, serr := os.Stat(cur); serr != nil || !fi2.IsDir() {
					return "", fmt.Errorf("local target ancestor %q is not a directory", cur)
				}
			} else if !fi.IsDir() {
				return "", fmt.Errorf("local target ancestor %q is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(lerr) {
			return "", lerr
		}
	}
	parts := append([]string{cur}, suffix...)
	return filepath.Join(parts...), nil
}

// tarExtractIntoStageDefault 从已校验的 wire 临时文件解包到隔离暂存目录：
// gzip 流必须读到 EOF 并成功关闭（校验 CRC32/ISIZE trailer），tar 条目全部校验
// 写入，任何错误都不会触碰最终目录。
func tarExtractIntoStageDefault(wirePath, stage string, compress bool) (int, int64, error) {
	f, err := os.Open(wirePath)
	if err != nil {
		return 0, 0, err
	}
	var r io.Reader = f
	var zr *gzip.Reader
	if compress {
		zr, err = gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return 0, 0, fmt.Errorf("gzip: %w", err)
		}
		r = zr
	}
	files, total, werr := extractTarStream(tar.NewReader(r), stage)
	if werr != nil {
		if zr != nil {
			_ = zr.Close()
		}
		_ = f.Close()
		return files, total, werr
	}
	if zr != nil {
		// tar EOF 早于 gzip trailer：排空并关闭以验证 CRC/size 与多成员完整性。
		if _, derr := io.Copy(io.Discard, zr); derr != nil {
			_ = zr.Close()
			_ = f.Close()
			return files, total, fmt.Errorf("gzip: %w", derr)
		}
		if cerr := zr.Close(); cerr != nil {
			_ = f.Close()
			return files, total, fmt.Errorf("gzip: %w", cerr)
		}
	}
	if cerr := f.Close(); cerr != nil {
		return files, total, fmt.Errorf("close tar temp: %w", cerr)
	}
	return files, total, nil
}

// tarCommitStageDefault 把完整校验过的隔离暂存目录提交到 root：先预检所有目标
// 路径（不得经过链接、目标不得是目录/链接），再创建目录，最后逐文件经共享
// FileCommit 契约提交（同目录独占暂存、复制、长度+全量 SHA 校验、按目标串行
// 复核起始基线与父链、不先删除目标的 rename）。预检失败或目录创建失败时未改
// 任何文件；提交中途失败时已提交文件保持新内容、其余保持旧内容并返回错误
// （不覆盖式回滚，调用方不得报成功）。
func tarCommitStageDefault(stage, root string) error {
	_, _, err := tarCommitStageWithOpsResult(stage, root, tarFileCommitOps())
	return err
}

func tarCommitStageWithOps(stage, root string, ops wa.FileCommitOps) error {
	_, _, err := tarCommitStageWithOpsResult(stage, root, ops)
	return err
}

// tarCommitStageWithOpsResult is the partial-result form of the tar commit:
// committed/committedBytes count the regular files already replaced when a
// later file fails (partial commits are kept and never rolled back), so callers
// can report exact partial completion without claiming success.
func tarCommitStageWithOpsResult(stage, root string, ops wa.FileCommitOps) (int, int64, error) {
	return tarCommitStageWithStop(stage, root, ops, nil)
}

// tarCommitStageWithStop is the shared commit loop. When stop becomes true
// before the next directory/file mutation, it returns committed counts plus
// errTarBudgetBeforeCommit without touching that entry. Existing callers pass
// a nil stop and keep the original behavior.
func tarCommitStageWithStop(stage, root string, ops wa.FileCommitOps, stop func() bool) (int, int64, error) {
	ops = wa.NewFileCommitter(ops).Ops
	committed, committedBytes := 0, int64(0)
	fail := func(err error) (int, int64, error) { return committed, committedBytes, err }
	if fi, err := os.Lstat(root); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fail(fmt.Errorf("local target %q is a symlink/reparse point; refusing", root))
		}
		if !fi.IsDir() {
			return fail(fmt.Errorf("local target %q is not a directory", root))
		}
	} else if !os.IsNotExist(err) {
		return fail(err)
	}
	type item struct {
		src      string
		dst      string
		rel      string
		dir      bool
		size     int64
		mode     os.FileMode
		mtime    time.Time
		baseline wa.FileSnapshot
	}
	var items []item
	werr := filepath.WalkDir(stage, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(stage, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		canon, cerr := canonicalRelPath(rel)
		if cerr != nil {
			return cerr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("tar staging contains symlink/reparse point %q", rel)
		}
		dst := filepath.Join(root, filepath.FromSlash(canon))
		if !pathInsideRoot(root, dst) {
			return fmt.Errorf("tar staging entry %q escapes root", rel)
		}
		if d.IsDir() {
			items = append(items, item{src: p, dst: dst, rel: rel, dir: true})
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("tar staging entry %q is not a regular file or directory", rel)
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		items = append(items, item{
			src: p, dst: dst, rel: rel, size: info.Size(),
			mode: info.Mode().Perm(), mtime: info.ModTime(),
		})
		return nil
	})
	if werr != nil {
		return fail(werr)
	}
	// Preflight every destination before mutating anything and record each
	// target file's start-of-commit baseline (with full sha256 when it exists).
	fcSnap := wa.NewFileCommitter(ops)
	for i := range items {
		it := &items[i]
		if it.dir {
			// Even empty directory entries must not traverse existing symlinks or
			// junctions inside the target tree (otherwise MkdirAll creates dirs outside).
			if err := ensureLocalDirSafeNoSymlinks(root, it.dst); err != nil {
				return fail(err)
			}
			continue
		}
		if err := ensureLocalSafeNoSymlinks(root, it.dst); err != nil {
			return fail(err)
		}
		snap := fcSnap.Snapshot(it.dst, true)
		if !snap.Known {
			return fail(fmt.Errorf("snapshot tar target %q: %s", it.dst, snap.Err))
		}
		if snap.Exists && snap.IsRegular && !snap.HasSHA {
			return fail(fmt.Errorf("hash tar target baseline %q: %s", it.dst, snap.Err))
		}
		it.baseline = snap
	}
	// Create directories first (fails before any file commit if a dir path conflicts).
	for _, it := range items {
		if it.dir {
			if stop != nil && stop() {
				return fail(errTarBudgetBeforeCommit)
			}
			if err := ops.MkdirAll(it.dst, 0o755); err != nil {
				return fail(err)
			}
		}
	}
	// Re-check the root/parent chain inside each per-target commit region.
	origCheck := ops.CheckTarget
	ops.CheckTarget = func(target string) error {
		if err := ensureLocalSafeNoSymlinks(root, target); err != nil {
			return err
		}
		if origCheck != nil {
			return origCheck(target)
		}
		return nil
	}
	for _, it := range items {
		if it.dir {
			continue
		}
		if stop != nil && stop() {
			return fail(errTarBudgetBeforeCommit)
		}
		if err := ops.MkdirAll(filepath.Dir(it.dst), 0o755); err != nil {
			return fail(err)
		}
		if err := commitTarStagedFile(it.src, it.dst, it.rel, it.size, it.mode, it.mtime, it.baseline, ops); err != nil {
			return fail(err)
		}
		committed++
		committedBytes += it.size
	}
	return committed, committedBytes, nil
}

// commitTarStagedFile copies one verified staged tar file into a fresh
// exclusive target-directory staging file and lets FileCommit verify its
// length+SHA, re-check the target baseline and replace the destination. The
// archive file mode and mtime are applied to the staging file before commit.
func commitTarStagedFile(src, dst, rel string, size int64, mode os.FileMode, mtime time.Time, baseline wa.FileSnapshot, ops wa.FileCommitOps) error {
	fc := wa.NewFileCommitter(ops)
	srcF, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("tar open staged %s: %w", rel, err)
	}
	srcInfo, serr := srcF.Stat()
	if serr != nil || !srcInfo.Mode().IsRegular() || srcInfo.Size() != size {
		_ = srcF.Close()
		return fmt.Errorf("tar staged file %s changed after preflight", rel)
	}
	stage, perr := fc.NewStageWithBaseline(dst, baseline)
	if perr != nil {
		_ = srcF.Close()
		return fmt.Errorf("tar prepare %s: %w", rel, perr)
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	var written int64
	var copyErr error
	for {
		n, rerr := srcF.Read(buf)
		if n > 0 {
			if werr := stage.WriteAll(buf[:n]); werr != nil {
				copyErr = werr
				break
			}
			_, _ = h.Write(buf[:n])
			written += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			copyErr = rerr
			break
		}
	}
	if cerr := srcF.Close(); copyErr == nil && cerr != nil {
		copyErr = cerr
	}
	if copyErr == nil && written != size {
		copyErr = fmt.Errorf("tar staged file %s changed size: read %d of %d", rel, written, size)
	}
	if copyErr != nil {
		_ = stage.Abort()
		return fmt.Errorf("tar copy %s: %w", rel, copyErr)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	res := stage.Commit(wa.CommitExpectation{WantSize: size, WantSHA: sum, Mode: mode, ModTime: mtime})
	if res.Outcome != wa.CommitCommitted {
		cerr := commitResultError(res)
		if res.Outcome == wa.CommitConflict {
			return fmt.Errorf("tar commit %s: refusing to replace local file: %w", rel, cerr)
		}
		return fmt.Errorf("tar commit %s: %w", rel, cerr)
	}
	return nil
}

// tar 线数据块解码上限（与文件下载一致的防御性上限）。
const maxTarWireChunk = 1 << 20

// runTarGet 是 tar 下载的接收/校验/提交状态机：先只把线字节写入临时文件并严格
// 校验 fbegin/fchunk/fend（长度+SHA256+fend OK），通过后才在目标同父目录的唯一
// 暂存目录解包并提交；失败/超时/断线清理暂存与临时文件，旧目录保持原样。
func runTarGet(id string, ch <-chan wa.Msg, doneCh <-chan struct{}, localRoot, remoteDir string, compress bool, timeout time.Duration) (*treeOut, error, int) {
	return runTarGetImpl(id, ch, doneCh, nil, localRoot, remoteDir, compress, timeout, waitBudget{})
}

// runTarGetTracked is the migrated subscription path: one request registered
// before the tar frame is sent, bounded queue/frames and shared wait budget.
func runTarGetTracked(id string, sub *request, localRoot, remoteDir string, compress bool, timeout time.Duration, budget waitBudget) (*treeOut, error, int) {
	return runTarGetImpl(id, nil, nil, sub, localRoot, remoteDir, compress, timeout, budget)
}

func runTarGetImpl(id string, ch <-chan wa.Msg, doneCh <-chan struct{}, sub *request, localRoot, remoteDir string, compress bool, timeout time.Duration, budget waitBudget) (*treeOut, error, int) {
	mode := "tar"
	if compress {
		mode = "tar-gzip"
	}
	wf, terr := tarCreateWireTemp("", "lyko-tar-get-*.tmp")
	if terr != nil {
		return nil, fmt.Errorf("create tar temp: %v", terr), exitFailed
	}
	wirePath := wf.Name()
	closed := false
	removeWire := func() {
		if !closed {
			_ = tarCloseWireTemp(wf)
			closed = true
		}
		_ = os.Remove(wirePath)
	}
	defer removeWire()
	h := sha256.New()
	var wireLen int64
	started, gotEnd := false, false
	var dl <-chan time.Time
	if sub == nil && timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	fail := func(msg string, code int) (*treeOut, error, int) {
		return nil, errors.New(msg), code
	}
	for {
		var m wa.Msg
		if sub != nil {
			mm, merr := sub.next(budget)
			if merr != nil {
				switch {
				case errors.Is(merr, errTimeout) || budget.expired():
					return fail("timeout after "+timeout.String(), exitTimeout)
				case errors.Is(merr, errConnClosed):
					return fail("connection closed", exitNoAgent)
				default:
					return fail("tar response stream failed: "+merr.Error(), exitFailed)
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
			if started || gotEnd {
				return fail("protocol error: duplicate fbegin", exitFailed)
			}
			if !m.OK {
				return fail("tar fbegin reported OK=false", exitFailed)
			}
			started = true
		case "fchunk":
			if !started || gotEnd {
				return fail("protocol error: tar chunk before fbegin or after fend", exitFailed)
			}
			if len(m.D) > base64.StdEncoding.EncodedLen(maxTarWireChunk) {
				return fail("protocol error: tar chunk too large", exitFailed)
			}
			b, derr := base64.StdEncoding.DecodeString(m.D)
			if derr != nil {
				return fail("invalid tar chunk encoding: "+derr.Error(), exitFailed)
			}
			if len(b) == 0 {
				return fail("protocol error: empty tar chunk", exitFailed)
			}
			if m.Size > 0 && m.Size != int64(len(b)) {
				return fail(fmt.Sprintf("tar chunk size mismatch: field=%d decoded=%d", m.Size, len(b)), exitFailed)
			}
			n, werr := wf.Write(b)
			if werr != nil {
				return fail("write tar temp: "+werr.Error(), exitFailed)
			}
			if n != len(b) {
				return fail(fmt.Sprintf("short write to tar temp: wrote %d of %d bytes", n, len(b)), exitFailed)
			}
			_, _ = h.Write(b)
			wireLen += int64(len(b))
		case "fend":
			if gotEnd {
				return fail("protocol error: duplicate fend", exitFailed)
			}
			if !started {
				return fail("protocol error: fend before fbegin", exitFailed)
			}
			gotEnd = true
			if !m.OK {
				return fail("tar fend reported OK=false", exitFailed)
			}
			if m.Size != wireLen {
				return fail(fmt.Sprintf("tar length mismatch: fend=%d received=%d", m.Size, wireLen), exitFailed)
			}
			endSum := strings.ToLower(strings.TrimSpace(m.SHA256))
			if endSum == "" {
				return fail("tar fend did not provide sha256; refusing to extract", exitFailed)
			}
			computed := hex.EncodeToString(h.Sum(nil))
			if endSum != computed {
				return fail("tar sha256 mismatch: remote="+endSum+" local="+computed, exitFailed)
			}
			if serr := tarSyncWireTemp(wf); serr != nil {
				return fail("sync tar temp: "+serr.Error(), exitFailed)
			}
			if cerr := tarCloseWireTemp(wf); cerr != nil {
				return fail("close tar temp: "+cerr.Error(), exitFailed)
			}
			closed = true
			if sub != nil && tarBudgetStop(budget) {
				partial := &treeOut{
					Local: localRoot, Remote: remoteDir, Mode: mode, OK: false,
					TimedOut: true,
					Error:    "tar extract timeout: wait budget exhausted; no files were committed",
				}
				return partial, errors.New(partial.Error), exitTimeout
			}
			parent := filepath.Dir(localRoot)
			if merr := os.MkdirAll(parent, 0o755); merr != nil {
				return fail("create local target parent: "+merr.Error(), exitFailed)
			}
			stage, serr := tarCreateStage(parent, "."+sanitizeTempBase(filepath.Base(localRoot))+".tar-stage-*")
			if serr != nil {
				return fail("create tar staging dir: "+serr.Error(), exitFailed)
			}
			defer func() { _ = tarRemoveAll(stage) }()
			files, _, eerr := tarExtractIntoStage(wirePath, stage, compress)
			if eerr != nil {
				return fail("tar extract: "+eerr.Error(), exitFailed)
			}
			committed, committedBytes, cerr := tarCommitStageBudget(stage, localRoot, budget)
			if cerr != nil {
				// The archive was fully validated and staged, but per-file commit
				// stopped at the first failure. Report exact partial completion
				// (never OK=true); later files were not attempted.
				msg := "tar commit: " + cerr.Error()
				beforeNext := errors.Is(cerr, errTarBudgetBeforeCommit)
				notDone := files - committed - 1
				if beforeNext {
					notDone = files - committed
				}
				if notDone < 0 {
					notDone = 0
				}
				failed := 1
				if beforeNext {
					failed = 0
				}
				timedOut := beforeNext || (budget.valid() && tarBudgetStop(budget))
				partial := &treeOut{
					Local: localRoot, Remote: remoteDir, Mode: mode, OK: false,
					Files: committed, Bytes: committedBytes,
					TreePlanned: files, TreeFailed: failed, TreeNotDone: notDone,
					TimedOut: timedOut, Error: msg, Errors: []string{msg},
				}
				code := exitFailed
				if timedOut {
					code = exitTimeout
				}
				return partial, errors.New(msg), code
			}
			return &treeOut{
				Local: localRoot, Remote: remoteDir, Mode: mode, OK: true,
				Files: committed, Bytes: committedBytes, TreePlanned: files,
			}, nil, exitOK
		case "err":
			return fail(m.Msg, exitFailed)
		}
	}
}

// tarGet 从远端目录拉取 tar 流（可选 gzip），经 WSS 控制通道仅走 fbegin/fchunk/fend；
// 校验通过后才解包到同父目录隔离暂存目录并按逐文件原子替换提交到 localDir。
func (c *ctl) tarGet(agentID, remoteDir, localDir string, opts xferOpts, timeout time.Duration) (*treeOut, int) {
	return c.tarGetWithin(agentID, remoteDir, localDir, opts, timeout, c.budgetFrom(timeout, true))
}

func (c *ctl) tarGetWithin(agentID, remoteDir, localDir string, opts xferOpts, timeout time.Duration, budget waitBudget) (*treeOut, int) {
	res := &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir, Mode: "tar"}
	if opts.Compress {
		res.Mode = "tar-gzip"
	}
	if !budget.valid() || budget.expired() {
		res.Error = "tar get timeout before dispatch: wait budget exhausted; nothing was sent"
		res.Errors = append(res.Errors, res.Error)
		res.TimedOut = true
		return res, exitTimeout
	}
	localRoot, rerr := resolveTarLocalRoot(localDir)
	if rerr != nil {
		res.Error = rerr.Error()
		return res, exitFailed
	}
	res.Local = localRoot
	id := c.nextRequestID("tg")
	sub, oerr := c.openRequest(id, agentID, "fbegin", "fchunk", "fend", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer sub.release()
	tstate := ""
	if opts.Compress {
		tstate = "gz"
	}
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "tar", Agent: agentID, ID: id, Path: remoteDir, State: tstate}); serr != nil {
		res.Error = "send tar: " + serr.Error()
		return res, errCode(serr)
	}
	out, derr, code := runTarGetTracked(id, sub, localRoot, remoteDir, opts.Compress, timeout, budget)
	if code == exitTimeout {
		res.TimedOut = true
	}
	if derr != nil {
		res.Error = derr.Error()
		res.Errors = append(res.Errors, res.Error)
		if out != nil {
			res.OK = false
			res.Files, res.Bytes = out.Files, out.Bytes
			res.TreePlanned, res.TreeFailed, res.TreeNotDone = out.TreePlanned, out.TreeFailed, out.TreeNotDone
			res.Cancelled = out.Cancelled
			if out.Error != "" {
				res.Error = out.Error
				res.Errors = []string{out.Error}
			}
		}
		return res, code
	}
	if out == nil {
		res.Error = "tar get returned no result"
		res.Errors = append(res.Errors, res.Error)
		return res, exitFailed
	}
	res.OK, res.Files, res.Bytes = true, out.Files, out.Bytes
	res.TreePlanned, res.TreeFailed, res.TreeNotDone = out.TreePlanned, out.TreeFailed, out.TreeNotDone
	return res, exitOK
}

func buildTarPutRequest(agentID, id, remoteDir, tstate string, size int64, sum string) *wa.Msg {
	return &wa.Msg{T: "tarput", Agent: agentID, ID: id, Path: remoteDir, State: tstate, Size: size, SHA256: sum}
}

func buildTarFend(agentID, id string, size int64, sum string) *wa.Msg {
	return &wa.Msg{T: "fend", Agent: agentID, ID: id, Size: size, SHA256: sum}
}

func validateTarFend(m *wa.Msg, wireSize int64, sum string) error {
	if m == nil || m.T != "fend" {
		return errors.New("missing tar fend response")
	}
	if !m.OK {
		return errors.New("remote reported tar fend OK=false")
	}
	if m.Size != wireSize {
		return fmt.Errorf("tar upload size mismatch: expected %d, remote reported %d", wireSize, m.Size)
	}
	if strings.TrimSpace(m.SHA256) == "" {
		return errors.New("remote tar fend did not report sha256")
	}
	if !strings.EqualFold(m.SHA256, sum) {
		return fmt.Errorf("tar upload sha256 mismatch: local=%s remote=%s", sum, m.SHA256)
	}
	return nil
}

// tarPut 把本地目录打包成 tar 流（可选 gzip）上传：先在本地隔离临时文件完成
// 打包（任何遍历/打开/读取/写入/关闭错误立即失败，不发 tarput），记录线长度与
// SHA256 后发送 tarput(Size+SHA256)、分块、fend(Size+SHA256)；只有远端 fend OK
// 且长度/摘要一致才报成功，串流/回执失败显式报错（结果未知时不自动重试）。
func (c *ctl) tarPut(agentID, localDir, remoteDir string, opts xferOpts, timeout time.Duration) (*treeOut, int) {
	return c.tarPutWithin(agentID, localDir, remoteDir, opts, timeout, c.budgetFrom(timeout, true))
}

func (c *ctl) tarPutWithin(agentID, localDir, remoteDir string, opts xferOpts, timeout time.Duration, budget waitBudget) (*treeOut, int) {
	res := &treeOut{Agent: agentID, Local: localDir, Remote: remoteDir, Mode: "tar"}
	if opts.Compress {
		res.Mode = "tar-gzip"
	}
	if !budget.valid() || budget.expired() {
		res.Error = "tar put timeout before dispatch: wait budget exhausted; nothing was sent"
		res.Errors = append(res.Errors, res.Error)
		res.TimedOut = true
		return res, exitTimeout
	}
	fail := func(msg string, code int) (*treeOut, int) {
		res.OK = false
		res.Error = msg
		res.Errors = append(res.Errors, msg)
		return res, code
	}
	localRoot, rerr := resolveLocalRoot(localDir, false)
	if rerr != nil {
		return fail("not a local directory: "+rerr.Error(), exitFailed)
	}
	res.Local = localRoot
	tf, terr := os.CreateTemp("", "lyko-tar-put-*.tmp")
	if terr != nil {
		return fail("create local tar temp: "+terr.Error(), exitFailed)
	}
	tempPath := tf.Name()
	defer func() { _ = os.Remove(tempPath) }()
	var w io.Writer = tf
	var gz *gzip.Writer
	if opts.Compress {
		gz = gzip.NewWriter(tf)
		w = gz
	}
	tw := tar.NewWriter(w)
	files, totalBytes, werr := tarWriteLocalFn(tw, localRoot)
	if cerr := tw.Close(); werr == nil {
		werr = cerr
	}
	if gz != nil {
		if cerr := gz.Close(); werr == nil {
			werr = cerr
		}
	}
	if werr == nil {
		if serr := tf.Sync(); serr != nil {
			werr = serr
		}
	}
	if cerr := tf.Close(); werr == nil {
		werr = cerr
	}
	if tarBudgetStop(budget) {
		res.TimedOut = true
		return fail("build tar timeout: wait budget exhausted; nothing was sent", exitTimeout)
	}
	if werr != nil {
		return fail("build tar: "+werr.Error(), exitFailed)
	}
	fi, serr := os.Stat(tempPath)
	if serr != nil {
		return fail("stat local tar: "+serr.Error(), exitFailed)
	}
	wireSize := fi.Size()
	sum, herr := sha256File(tempPath)
	if herr != nil {
		return fail("hash local tar: "+herr.Error(), exitFailed)
	}
	res.TreePlanned = files
	id := c.nextRequestID("tp")
	tstate := ""
	if opts.Compress {
		tstate = "gz"
	}
	// One explicit budget covers local tar build, write-queue/writes and receipt
	// waits; the fack wait keeps its 20s phase cap within the shared deadline.
	sub, oerr := c.openRequest(id, agentID, "fack", "fend", "err")
	if oerr != nil {
		res.TreeNotDone = files
		return fail("request could not be registered: "+oerr.Error(), exitFailed)
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, buildTarPutRequest(agentID, id, remoteDir, tstate, wireSize, sum)); serr != nil {
		// No payload chunk was sent, so the node cannot have committed anything.
		res.TreeNotDone = files
		return fail("send tarput: "+serr.Error(), errCode(serr))
	}
	m, werr2 := sub.wait(budget.capped(20*time.Second), "fack", "err")
	if werr2 != nil {
		res.TreeNotDone = files
		if budget.expired() || errors.Is(werr2, errTimeout) {
			res.TimedOut = true
			return fail("tarput fack timeout: "+werr2.Error(), exitTimeout)
		}
		return fail("tarput fack: "+werr2.Error(), errCode(werr2))
	}
	if m.T == "err" {
		res.TreeNotDone = files
		return fail(m.Msg, exitFailed)
	}
	if !m.OK {
		res.TreeNotDone = files
		return fail("remote tarput fack reported OK=false", exitFailed)
	}
	lf, oerr := os.Open(tempPath)
	if oerr != nil {
		res.TreeNotDone = files
		return fail("open local tar: "+oerr.Error(), exitFailed)
	}
	defer func() { _ = lf.Close() }()
	buf := make([]byte, 48*1024)
	sent := int64(0)
	for {
		n, rerr := lf.Read(buf)
		if n > 0 {
			if _, serr := c.writeTracked(budget, &wa.Msg{T: "fchunk", Agent: agentID, ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])}); serr != nil {
				// fend was never sent, so the node cannot have committed any file;
				// all planned files remain not done.
				res.TreeNotDone = files
				return fail("send tar chunk: "+serr.Error()+"; tar upload result unknown (no fend sent; no files committed)", errCode(serr))
			}
			sent += int64(n)
		}
		if tarBudgetStop(budget) {
			res.TimedOut = true
			res.TreeNotDone = files
			return fail("send tar timeout: wait budget exhausted before next chunk (no fend sent; no files committed)", exitTimeout)
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			res.TreeNotDone = files
			return fail("read local tar: "+rerr.Error()+" (no fend sent; no files committed)", exitFailed)
		}
	}
	if sent != wireSize {
		res.TreeNotDone = files
		return fail(fmt.Sprintf("local tar changed during upload: read %d of %d bytes", sent, wireSize), exitFailed)
	}
	if _, serr := c.writeTracked(budget, buildTarFend(agentID, id, wireSize, sum)); serr != nil {
		// fend delivery is not confirmed: the node may or may not have committed
		// (possibly partially). Do not invent per-file counts; state the unknown.
		return fail("send tar fend: "+serr.Error()+"; tar upload result unknown (remote may contain a partial commit; no automatic retry)", errCode(serr))
	}
	m, werr2 = sub.wait(budget, "fend", "err")
	if werr2 != nil {
		code := errCode(werr2)
		if budget.expired() || errors.Is(werr2, errTimeout) {
			code = exitTimeout
			res.TimedOut = true
		}
		return fail("tar upload result unknown: "+werr2.Error()+" (remote may contain a partial commit; no automatic retry)", code)
	}
	if m.T == "err" {
		return fail("remote tarput failed after sending the archive: "+m.Msg+" (remote may contain a partial commit; no automatic retry)", exitFailed)
	}
	if verr := validateTarFend(m, wireSize, sum); verr != nil {
		return fail(verr.Error()+" (tar upload result unconfirmed; remote may contain a partial commit; no automatic retry)", exitFailed)
	}
	res.OK, res.Files, res.Bytes = true, files, totalBytes
	return res, exitOK
}
