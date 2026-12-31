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

// writeTarDirFn 是目录打包入口（测试可注入打包/读取错误，验证绝不以 fend OK 结束）。
var writeTarDirFn = writeTarDir

// writeTarDir 把 root 目录递归打包进 tar.Writer（目录项也写入以保留空目录）。
// 任何遍历/读取/关闭错误都向上返回，宁可使打包失败也不静默生成不完整归档。
func writeTarDir(tw *tar.Writer, root string) (int, int64, error) {
	root = filepath.Clean(root)
	files := 0
	var total int64
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if path == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		name := filepath.ToSlash(rel)
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: info.ModTime()})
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

// safeJoinTar 把 tar 内路径安全拼到 root 下，拒绝 ../ 越界与绝对路径/盘符。
func safeJoinTar(root, name string) (string, bool) {
	name = filepath.FromSlash(name)
	if name == "" || filepath.IsAbs(name) || strings.Contains(name, ":") {
		return "", false
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return filepath.Join(root, clean), true
}

// extractTar 把 tar 流解包到隔离暂存 root（私有目录，成功后由 commitTarStaging 逐文件
// FileCommit 提交；失败时整个暂存目录由调用方清理）。普通文件直接 O_EXCL 写入暂存，
// 不覆盖/不截断任何目标，也不在暂存内做多余的同目录 rename/remove；任何 mkdir/open/
// write/sync/close/长度/mtime 错误立即返回。创建目录与打开文件经实例 FileCommitOps，
// 便于故障注入；文件 Sync/Close 使用真实有序收尾（提取阶段在目标提交之前）。
func extractTar(tr *tar.Reader, root string, fc *wa.FileCommitter) (int, int64, error) {
	if fc == nil {
		fc = newNodeFileCommitter()
	}
	if err := fc.Ops.MkdirAll(root, 0o755); err != nil {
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
			return files, total, fmt.Errorf("tar header: %w", err)
		}
		dst, ok := safeJoinTar(root, hdr.Name)
		if !ok {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := fc.Ops.MkdirAll(dst, 0o755); err != nil {
				return files, total, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return files, total, fmt.Errorf("tar entry %q has negative size", hdr.Name)
			}
			if err := fc.Ops.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return files, total, err
			}
			f, oerr := fc.Ops.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if oerr != nil {
				return files, total, fmt.Errorf("tar extract %s: %w", hdr.Name, oerr)
			}
			n, cerr := io.Copy(f, tr)
			serr := f.Sync()
			clerr := f.Close()
			if cerr != nil {
				return files, total, fmt.Errorf("tar extract %s: %w", hdr.Name, cerr)
			}
			if serr != nil {
				return files, total, fmt.Errorf("tar sync %s: %w", hdr.Name, serr)
			}
			if clerr != nil {
				return files, total, fmt.Errorf("tar close %s: %w", hdr.Name, clerr)
			}
			if n != hdr.Size {
				return files, total, fmt.Errorf("tar extract %s: short entry (%d of %d bytes)", hdr.Name, n, hdr.Size)
			}
			if !hdr.ModTime.IsZero() {
				if terr := fc.Ops.Chtimes(dst, hdr.ModTime, hdr.ModTime); terr != nil {
					return files, total, fmt.Errorf("tar mtime %s: %w", hdr.Name, terr)
				}
			}
			files++
			total += n
		default:
			// 忽略符号链接/设备等特殊条目
		}
	}
	return files, total, nil
}

// tarCanonicalRelPath 规范化并校验暂存相对路径（"/" 分隔）：拒绝空路径、绝对路径、
// UNC/盘符/冒号、空段、"."/".." 与控制字符，与控制器 tarCommitStageDefault 的
// canonicalRelPath 语义一致。
func tarCanonicalRelPath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty tar path")
	}
	for _, r := range name {
		if r == 0 || r == '\n' || r == '\r' || r == '\t' || r == 0x7f || r < 0x20 {
			return "", fmt.Errorf("tar path contains control character: %q", name)
		}
	}
	if strings.Contains(name, ":") {
		return "", fmt.Errorf("tar path contains drive/colon: %q", name)
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return "", fmt.Errorf("absolute tar path not allowed: %q", name)
	}
	for strings.HasSuffix(n, "/") {
		n = strings.TrimSuffix(n, "/")
	}
	if n == "" {
		return "", fmt.Errorf("empty tar path: %q", name)
	}
	parts := strings.Split(n, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("unsafe path segment in tar path: %q", name)
		}
	}
	return strings.Join(parts, "/"), nil
}

// tarPathInsideRoot 报告 target 是否为 root 内的严格子路径（不等于 root、不逃逸）。
func tarPathInsideRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == "" {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// tarIsLinkOrReparse 报告模式是否为符号链接、junction 或其他重解析点/特殊文件。
// Go 1.23+ 在 Windows 上把 symlink 标为 ModeSymlink，把 junction(mount point)
// 等名称代理重解析点标为 ModeIrregular（且不置目录位），所以两者都必须拒绝。
func tarIsLinkOrReparse(mode os.FileMode) bool {
	return mode&(os.ModeSymlink|os.ModeIrregular) != 0
}

// tarLstatRealDir 对路径做 Lstat 并拒绝符号链接/junction/重解析点与非目录。
func tarLstatRealDir(p, what string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if tarIsLinkOrReparse(fi.Mode()) {
		return fmt.Errorf("%s %q is a symlink/reparse point", what, p)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s %q is not a directory", what, p)
	}
	return nil
}

// tarEnsureDirTarget 预检目录提交目标：root 与从 root 到 target 的每个已存在组件
// 都必须是真实目录（拒绝任何 symlink/junction/重解析点、非目录）；尚不存在的尾段
// 允许随后由 MkdirAll 创建。
func tarEnsureDirTarget(root, target string) error {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	if root == target {
		if _, err := os.Lstat(root); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		return tarLstatRealDir(root, "local root")
	}
	if !tarPathInsideRoot(root, target) {
		return fmt.Errorf("tar directory target %q escapes root %q", target, root)
	}
	if _, err := os.Lstat(root); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	} else if err := tarLstatRealDir(root, "local root"); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("unsafe tar path component %q", seg)
		}
		cur = filepath.Join(cur, seg)
		if _, lerr := os.Lstat(cur); lerr != nil {
			if os.IsNotExist(lerr) {
				return nil // remaining components will be created fresh
			}
			return lerr
		}
		if err := tarLstatRealDir(cur, "local directory component"); err != nil {
			return err
		}
	}
	return nil
}

// tarEnsureFileTarget 预检文件提交目标：root 及所有已存在的父组件必须是真实目录
// （拒绝 symlink/junction/重解析点）；最终目标若已存在必须是常规文件（非链接、
// 非目录、非设备）。尚不存在的尾段允许随后创建。
func tarEnsureFileTarget(root, target string) error {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	if !tarPathInsideRoot(root, target) {
		return fmt.Errorf("tar file target %q escapes root %q", target, root)
	}
	if _, err := os.Lstat(root); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	} else if err := tarLstatRealDir(root, "local root"); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	cur := root
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("unsafe tar path component %q", seg)
		}
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil // remaining components will be created fresh
			}
			return lerr
		}
		if tarIsLinkOrReparse(fi.Mode()) {
			return fmt.Errorf("local path component %q is a symlink/reparse point", cur)
		}
		if i < len(parts)-1 {
			if !fi.IsDir() {
				return fmt.Errorf("local path component %q is not a directory", cur)
			}
			continue
		}
		if fi.IsDir() {
			return fmt.Errorf("local target %q is a directory", cur)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("local target %q is not a regular file", cur)
		}
	}
	return nil
}

// tarCommitItem 是整包预检后记录的逐文件提交条目：来源暂存文件、目标、相对路径、大小/
// 权限/mtime，以及预检阶段捕获的目标初始基线（含全量摘要，用于 FileCommit 冲突检测）。
type tarCommitItem struct {
	src      string
	dst      string
	rel      string
	dir      bool
	size     int64
	mode     os.FileMode
	mtime    time.Time
	baseline wa.FileSnapshot
}

// commitTarStaging 保留既有直接调用包装（使用节点默认 FileCommit 实例，兼容既有夹具）。
func commitTarStaging(stage, root string) error {
	return commitTarStagingWithCommitter(stage, root, newNodeFileCommitter())
}

// commitTarStaging 是 agent 流程入口：使用该 agent 的共享 FileCommit 实例（可注入 ops）。
func (a *agent) commitTarStaging(stage, root string) error {
	return commitTarStagingWithCommitter(stage, root, a.fc())
}

// commitTarStagingWithCommitter 把完整校验过的隔离暂存目录逐文件提交到 root。
// 保留节点 tar 特有校验（整包预检、路径逃逸/规范化、symlink/junction/重解析点拒绝、
// 目录安全预检与部分失败不回滚）；逐文件替换统一走 same FileCommit 提交辅助：
//   - 预检阶段（任何目标改动之前）检查全部目录/文件目标并记录每个目标文件的起始基线；
//   - 先创建目录，再对每个文件从暂存复制到目标同目录独占 FileCommit 暂存，校验来源
//     大小/复制长度，携带来源大小+SHA+Mode+mtime 调用 Commit（内部有序 Sync/Close、
//     实际长度+全量 SHA 校验、按目标串行锁、baseline 比较、原子 Rename、失败只清本次暂存）；
//   - CheckTarget 在每目标锁内再次执行 tarEnsureFileTarget(root,target)，拒绝链接穿越；
//   - 提交中途失败时已提交文件保持新内容、失败文件及后续保持旧内容并返回错误，错误文本
//     报告已提交/总文件数；不做覆盖式回滚，调用方负责删除暂存目录。
//   - 旧的直接 renameFile 逐文件替换/清理逻辑已删除；默认实例的 Rename 仅经兼容钩子转发。
func commitTarStagingWithCommitter(stage, root string, fc *wa.FileCommitter) error {
	if fc == nil {
		fc = newNodeFileCommitter()
	}
	ops := fc.Ops
	root = filepath.Clean(root)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	root = absRoot
	// 预检使用实例 ops.Lstat；root/stage 自身不得是链接/重解析点。
	if fi, lerr := ops.Lstat(root); lerr == nil {
		if tarIsLinkOrReparse(fi.Mode()) {
			return fmt.Errorf("local target %q is a symlink/reparse point; refusing", root)
		}
		if !fi.IsDir() {
			return fmt.Errorf("local target %q is not a directory", root)
		}
	} else if !os.IsNotExist(lerr) {
		return lerr
	}
	if fi, lerr := ops.Lstat(stage); lerr != nil {
		return lerr
	} else if tarIsLinkOrReparse(fi.Mode()) || !fi.IsDir() {
		return fmt.Errorf("tar staging root %q is not a real directory", stage)
	}
	var items []tarCommitItem
	werr := filepath.WalkDir(stage, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(stage, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		if tarIsLinkOrReparse(d.Type()) {
			return fmt.Errorf("tar staging contains symlink/reparse point %q", rel)
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("tar staging entry %q is not a regular file or directory", rel)
		}
		canon, cerr := tarCanonicalRelPath(filepath.ToSlash(rel))
		if cerr != nil {
			return cerr
		}
		dst := filepath.Join(root, filepath.FromSlash(canon))
		if !tarPathInsideRoot(root, dst) {
			return fmt.Errorf("tar staging entry %q escapes root", rel)
		}
		if d.IsDir() {
			items = append(items, tarCommitItem{src: p, dst: dst, rel: rel, dir: true})
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("tar staging entry %q is not a regular file", rel)
		}
		items = append(items, tarCommitItem{
			src: p, dst: dst, rel: rel, size: info.Size(),
			mode: info.Mode().Perm(), mtime: info.ModTime(),
		})
		return nil
	})
	if werr != nil {
		return werr
	}
	// 全量预检 + 起始基线捕获必须在创建目录/任何提交之前完成：任一链接/冲突/无法取基线
	// 都会让整次提交不落盘；基线含全量 SHA，使同大小同 mtime 的目标改写也能在提交时识别。
	for i := range items {
		it := &items[i]
		if it.dir {
			if err := tarEnsureDirTarget(root, it.dst); err != nil {
				return err
			}
			continue
		}
		if err := tarEnsureFileTarget(root, it.dst); err != nil {
			return err
		}
		snap := fc.Snapshot(it.dst, true)
		if !snap.Known {
			return fmt.Errorf("snapshot tar target %q: %s", it.dst, snap.Err)
		}
		if snap.Exists && (!snap.IsRegular || snap.IsSymlink || tarIsLinkOrReparse(snap.Mode)) {
			return fmt.Errorf("snapshot tar target %q is not a regular file", it.dst)
		}
		if snap.Exists && !snap.HasSHA {
			return fmt.Errorf("hash tar target baseline %q: %s", it.dst, snap.Err)
		}
		it.baseline = snap
	}
	if err := ops.MkdirAll(root, 0o755); err != nil {
		return err
	}
	if err := tarLstatRealDir(root, "local target"); err != nil {
		return err
	}
	for _, it := range items {
		if it.dir {
			if err := ops.MkdirAll(it.dst, 0o755); err != nil {
				return err
			}
		}
	}
	// 创建目录后再次确认目录/目标未穿越链接。
	for _, it := range items {
		if it.dir {
			if err := tarEnsureDirTarget(root, it.dst); err != nil {
				return err
			}
		} else if err := tarEnsureFileTarget(root, it.dst); err != nil {
			return err
		}
	}
	// CheckTarget 在 FileCommit 的每目标锁内再次确认目标/父链安全，叠加调用方已有 CheckTarget。
	commitOps := ops
	origCheck := commitOps.CheckTarget
	commitOps.CheckTarget = func(target string) error {
		if err := tarEnsureFileTarget(root, target); err != nil {
			return err
		}
		if origCheck != nil {
			return origCheck(target)
		}
		return nil
	}
	cfc := wa.NewFileCommitter(commitOps)
	fileTotal := 0
	for _, it := range items {
		if !it.dir {
			fileTotal++
		}
	}
	committed := 0
	for _, it := range items {
		if it.dir {
			continue
		}
		if err := ops.MkdirAll(filepath.Dir(it.dst), 0o755); err != nil {
			return fmt.Errorf("tar commit %s (%d of %d files committed): %w", it.rel, committed, fileTotal, err)
		}
		if err := commitTarStagedFile(it, cfc); err != nil {
			return fmt.Errorf("tar commit %s (%d of %d files committed): %w", it.rel, committed, fileTotal, err)
		}
		committed++
	}
	return nil
}

// commitTarStagedFile 把一个预检过的暂存 tar 文件复制进目标同目录独占 FileCommit 暂存，
// 再交由 FileCommit 校验长度+全量 SHA、复查目标基线并原子替换目标；来源大小/读取/写入/
// Sync/Close/Verify/冲突/Rename/清理全部错误都返回，失败只清本次暂存、不动旧目标。
func commitTarStagedFile(it tarCommitItem, fc *wa.FileCommitter) error {
	rel, src, dst := it.rel, it.src, it.dst
	srcF, err := fc.Ops.Open(src)
	if err != nil {
		return fmt.Errorf("open tar staged %s: %w", rel, err)
	}
	info, serr := srcF.Stat()
	if serr != nil || !info.Mode().IsRegular() || info.Size() != it.size {
		_ = srcF.Close()
		return fmt.Errorf("tar staged file %s changed after preflight", rel)
	}
	stage, perr := fc.NewStageWithBaseline(dst, it.baseline)
	if perr != nil {
		_ = srcF.Close()
		return fmt.Errorf("prepare %s: %w", rel, perr)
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
			if _, herr := h.Write(buf[:n]); herr != nil {
				copyErr = herr
				break
			}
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
	if copyErr == nil && written != it.size {
		copyErr = fmt.Errorf("tar staged file %s changed size: read %d of %d", rel, written, it.size)
	}
	if copyErr != nil {
		if aerr := stage.Abort(); aerr != nil {
			return fmt.Errorf("tar copy %s: %w (cleanup: %v)", rel, copyErr, aerr)
		}
		return fmt.Errorf("tar copy %s: %w", rel, copyErr)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	res := stage.Commit(wa.CommitExpectation{WantSize: it.size, WantSHA: sum, Mode: it.mode, ModTime: it.mtime})
	if !res.OK() {
		return errors.New(nodeCommitError("tar file "+rel, res))
	}
	return nil
}

// listenTarStream 解包一个 tar（可选 gzip）流：先校验 gzip/tar/管道/关闭错误，成功后才把
// 隔离暂存目录提交到最终 root。
//
// 部分失败策略：
//   - 解包/校验阶段任何错误（tar 截断、gzip CRC、panic、管道错误）都在提交前发生，
//     此时最终目录完全未被触碰，旧文件与未涉及的目录保持原样；
//   - 提交阶段逐文件同卷 rename，每个文件整体替换；若提交中途 rename 失败，
//     已完成的文件保持新内容、失败文件保持旧内容，并返回错误（fend 不报 OK）；
//   - 不保留任何暂存目录/临时文件。
func tarExtractWorker(pr *io.PipeReader, stage string, gzipOn bool, done chan error, fc *wa.FileCommitter) {
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("tar worker panic: %v", r)
			}
		}()
		var r io.Reader = pr
		var zr *gzip.Reader
		if gzipOn {
			zr, err = gzip.NewReader(pr)
			if err != nil {
				err = fmt.Errorf("gzip: %w", err)
				return
			}
			r = zr
		}
		_, _, err = extractTar(tar.NewReader(r), stage, fc)
		if err != nil {
			return
		}
		if zr != nil {
			// 排空 gzip 流以校验 CRC32/ISIZE 与多成员结束；tar 的 EOF 早于 gzip trailer。
			if _, derr := io.Copy(io.Discard, zr); derr != nil {
				err = fmt.Errorf("gzip: %w", derr)
				return
			}
			if cerr := zr.Close(); cerr != nil {
				err = fmt.Errorf("gzip: %w", cerr)
				return
			}
		}
		// 排空管道剩余字节到 EOF，让写端得到正常关闭确认并暴露管道错误。
		if _, derr := io.Copy(io.Discard, pr); derr != nil {
			err = fmt.Errorf("tar pipe: %w", derr)
			return
		}
	}()
	if err != nil {
		_ = pr.CloseWithError(err)
	} else {
		_ = pr.Close()
	}
	done <- err
}

// doTarGet：把远端目录打包成 tar（可选 gzip）后经 fbegin/fchunk/fend 流式发给控制端。
// 打包/读取/摘要/发送任一失败都以 err 结束，不发 fend OK；发送失败会立即关闭管道并等待打包协程退出。
func (a *agent) doTarGet(m *wa.Msg) {
	go func() {
		id, root := m.ID, m.Path
		fi, err := os.Stat(root)
		if err != nil || !fi.IsDir() {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "e10"})
			return
		}
		if !a.send(&wa.Msg{T: "fbegin", ID: id, Path: root, OK: true}) {
			return
		}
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
			_, _, werr := writeTarDirFn(tw, root)
			if cerr := tw.Close(); werr == nil {
				werr = cerr
			}
			if gz != nil {
				if cerr := gz.Close(); werr == nil {
					werr = cerr
				}
			}
			if cerr := pw.CloseWithError(werr); werr == nil {
				werr = cerr
			}
			werrCh <- werr
		}()
		h := sha256.New()
		buf := make([]byte, 48*1024)
		var total int64
		var readErr, sendErr error
		for {
			// io.ReadFull 凑满整块再发：避免 gzip 小 flush 经无缓冲 pipe 产生大量碎块撑爆 ctld 队列
			n, rerr := io.ReadFull(pr, buf)
			if n > 0 {
				if _, herr := h.Write(buf[:n]); herr != nil {
					readErr = fmt.Errorf("hash: %w", herr)
					break
				}
				total += int64(n)
				if !a.send(&wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])}) {
					sendErr = errors.New("connection closed while sending tar")
					break
				}
			}
			if rerr == nil {
				continue
			}
			if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
				break
			}
			readErr = rerr
			break
		}
		if sendErr != nil {
			_ = pr.CloseWithError(sendErr)
		} else {
			_ = pr.Close()
		}
		// 等待打包协程退出，保证发送失败/读错误时也不遗留 goroutine 或管道。
		werr := <-werrCh
		if sendErr != nil {
			return
		}
		if readErr != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "tar read: " + readErr.Error()})
			return
		}
		if werr != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: "tar: " + werr.Error()})
			return
		}
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: total, SHA256: hex.EncodeToString(h.Sum(nil))})
	}()
}

// handleTarPut：接收控制端发来的 tar 流（可选 gzip），校验完整后原子提交到远端目录。
// 解包在隔离暂存目录中进行，失败/断线/闲置时清理暂存与管道、等待解包协程退出；
// 任何 gzip/tar/管道/摘要错误都不会返回 fend OK，也不会破坏已有文件。
func (a *agent) handleTarPut(m *wa.Msg) {
	id, root := m.ID, m.Path
	fc := a.fc()
	fail := func(msg string) { a.sendErr(id, msg) }
	if root == "" {
		fail("empty path")
		return
	}
	if m.Size < 0 {
		fail("invalid size")
		return
	}
	root = filepath.Clean(root)
	parent := filepath.Dir(root)
	if err := fc.Ops.MkdirAll(parent, 0o755); err != nil {
		fail(err.Error())
		return
	}
	if st, err := fc.Ops.Lstat(root); err == nil {
		if tarIsLinkOrReparse(st.Mode()) || !st.IsDir() {
			fail("target is not a directory")
			return
		}
	} else if !os.IsNotExist(err) {
		fail(err.Error())
		return
	}
	stage, err := fc.Ops.MkdirTemp(parent, ".lykod-tar-*.part")
	if err != nil {
		fail(err.Error())
		return
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	gzipOn := m.Gzip || m.State == "gz"
	go tarExtractWorker(pr, stage, gzipOn, done, fc)
	u := &upload{
		p: root, stage: stage, pw: pw, pr: pr, done: done, h: sha256.New(),
		expectSize: m.Size, expectSet: m.Size > 0,
		expected:   m.SHA256,
		lastActive: time.Now(),
	}
	if !a.registerUpload(id, u) {
		_ = pr.CloseWithError(errors.New("duplicate upload id"))
		_ = pw.CloseWithError(errors.New("duplicate upload id"))
		msg := "upload id already active"
		if rerr := fc.Ops.RemoveAll(stage); rerr != nil && !os.IsNotExist(rerr) {
			msg += "; cleanup: " + rerr.Error()
		}
		select {
		case <-done:
		case <-time.After(uploadWaitTimeout):
			msg += "; cleanup: tar extract worker did not exit"
		}
		fail(msg)
		return
	}
	startUploadJanitor(a)
	if !a.send(&wa.Msg{T: "fack", ID: id, OK: true, Path: root}) {
		a.failUpload(id, u, "connection closed before fack")
	}
}

// doChtimes 设置远端文件修改时间（同步时保持 mtime 一致）。
func (a *agent) doChtimes(m *wa.Msg) {
	t := time.Unix(m.ModTime, 0)
	_ = os.Chtimes(m.Path, t, t)
}
