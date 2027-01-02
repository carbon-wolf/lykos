//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// 上传空闲回收与提交等待的默认参数；测试可通过 sweepIdleUploads 的参数直接驱动。
var (
	uploadIdleTimeout = 2 * time.Minute
	uploadJanitorTick = 20 * time.Second
	uploadWaitTimeout = 30 * time.Second
)

// renameFile 仅作为既有 B0/N1 测试夹具的兼容替换钩子：默认节点 FileCommitOps 的
// Rename 转发到这里；生产普通文件替换统一走 common.FileCommit.Commit。
// 新测试应注入实例 FileCommitOps（agent.committer），不再新增或依赖包级全局钩子。
var renameFile = os.Rename

// walkDirFn 是递归列表的遍历入口（测试可注入遍历中途错误）。
var walkDirFn = filepath.WalkDir

// uploadFile 与 common.CommitHandle 契约一致；旧 B0 夹具包装该句柄注入阻塞/关闭错误。
type uploadFile = wa.CommitHandle

// nodeFileCommitOps 返回节点默认 FileCommitOps：真实 OS 操作，仅 Rename 经 renameFile
// 兼容钩子转发（供既有 B0/N1 夹具注入替换失败）。
func nodeFileCommitOps() wa.FileCommitOps {
	ops := wa.DefaultFileCommitOps()
	ops.Rename = func(oldpath, newpath string) error { return renameFile(oldpath, newpath) }
	return ops
}

// newNodeFileCommitter 创建一个节点默认 FileCommitter 实例（不修改包级状态）。
func newNodeFileCommitter() *wa.FileCommitter { return wa.NewFileCommitter(nodeFileCommitOps()) }

// fc 返回本 agent 的 FileCommit 实例；未初始化时使用默认实例（不写回全局）。
func (a *agent) fc() *wa.FileCommitter {
	if a.committer != nil {
		return a.committer
	}
	return newNodeFileCommitter()
}

// commitWrite 通过实例 FileCommitOps 写入上传句柄：生产调用句柄的 Write，测试可注入
// 磁盘满/短写/阻塞等故障。
func (a *agent) commitWrite(h uploadFile, p []byte) (int, error) {
	if h == nil {
		return 0, errors.New("upload handle is nil")
	}
	return a.fc().Ops.Write(h, p)
}

// commitHandleWriter 让续传前缀复制等顺序写入也经由实例 FileCommitOps.Write。
type commitHandleWriter struct {
	a *agent
	h uploadFile
}

func (w commitHandleWriter) Write(p []byte) (int, error) { return w.a.commitWrite(w.h, p) }

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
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

// abortStagedUpload 通过共享 FileCommit 契约丢弃本次独占暂存：AdoptStage 校验同目录、
// 暂存文件类型与基线后，由 Abort 幂等关闭句柄并只删除仍属于本次的暂存文件。
// 无法证明归属（路径缺失/被他人替换/基线不可用）时绝不删除路径，只尽力关闭自己的句柄并上报诊断。
func (a *agent) abortStagedUpload(target, stage string, h uploadFile, baseline wa.FileSnapshot) error {
	fc := a.fc()
	if stage == "" {
		if h != nil {
			return fc.Ops.Close(h)
		}
		return nil
	}
	st, err := fc.AdoptStage(target, stage, h, baseline)
	if err != nil {
		errs := []error{err}
		if h != nil {
			if cerr := fc.Ops.Close(h); cerr != nil {
				errs = append(errs, fmt.Errorf("close upload handle: %w", cerr))
			}
		}
		return errors.Join(errs...)
	}
	return st.Abort()
}

// nodeCommitError 把 FileCommit 的失败结果渲染为节点错误文本：冲突明确说明目标变化并
// 拒绝覆盖；非成功结果附带暂存清理诊断（CleanupErr），绝不把清理失败伪装成成功。
func nodeCommitError(prefix string, res wa.CommitResult) string {
	msg := prefix + ": "
	if res.Outcome == wa.CommitUnknown {
		msg += wa.CommitUnknownCode + ": "
	}
	if errors.Is(res.Err, wa.ErrCommitConflict) {
		msg += "target changed; refusing to overwrite: "
	}
	if res.Err != nil {
		msg += res.Err.Error()
	} else {
		msg += "commit " + res.Outcome.String()
	}
	if res.CleanupErr != nil {
		msg += "; cleanup: " + res.CleanupErr.Error()
	}
	return msg
}

// copyPrefixTo 把 srcPath 的前 n 个字节复制到 dst（从当前偏移起），可选同时计算摘要。
func copyPrefixTo(srcPath string, dst io.Writer, n int64, h hash.Hash) (int64, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	w := dst
	if h != nil {
		w = io.MultiWriter(dst, h)
	}
	copied, cerr := io.Copy(w, io.LimitReader(src, n))
	if cerr != nil {
		_ = src.Close()
		return copied, cerr
	}
	if serr := src.Close(); serr != nil {
		return copied, serr
	}
	if copied != n {
		return copied, fmt.Errorf("prefix changed while copying: got %d of %d bytes", copied, n)
	}
	return copied, nil
}

// ---------- get ----------

type getSource interface {
	io.ReadSeeker
	Stat() (os.FileInfo, error)
	Close() error
}

// doGet 支持从任意偏移开始（断点续传）与限速。SHA256 覆盖整个文件（前缀 + 本次发送），
// 与控制端按本地前缀+收到的块累计校验保持一致。
func (a *agent) serveGet(id, p string, off int64, rate int, f getSource) {
	r := a.beginGet(id, "")
	if r == nil {
		_ = f.Close()
		return
	}
	defer r.release()
	r.serveGet(id, p, off, rate, f)
}

func (r *getRun) serveGet(id, p string, off int64, rate int, f getSource) {
	closed := false
	closeSource := func() error {
		if closed {
			return nil
		}
		closed = true
		err := f.Close()
		r.closeFailed = err != nil
		return err
	}
	defer func() {
		if !closed {
			_ = closeSource()
		}
	}()
	fail := func(msg string) { r.send(&wa.Msg{T: "err", ID: id, Msg: msg}) }

	st, err := f.Stat()
	if err != nil {
		fail("stat: " + err.Error())
		return
	}
	if st.IsDir() {
		fail("path is a directory or inaccessible")
		return
	}
	size := st.Size()
	if off < 0 || off > size {
		fail("invalid resume offset")
		return
	}
	h := sha256.New()
	prefixSHA := ""
	if off > 0 {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			fail("seek: " + serr.Error())
			return
		}
		if _, cerr := io.CopyN(h, getReader{r, f}, off); cerr != nil {
			fail("read prefix: " + cerr.Error())
			return
		}
		if _, serr := f.Seek(off, io.SeekStart); serr != nil {
			fail("seek: " + serr.Error())
			return
		}
		prefixSHA = hex.EncodeToString(h.Sum(nil))
	}
	if !r.send(&wa.Msg{T: "fbegin", ID: id, Size: size, Path: p, Offset: off, E: prefixSHA, ModTime: st.ModTime().Unix(), OK: true}) {
		return
	}
	// A 48 KiB chunk becomes 64 KiB on WSS, enough to occupy a 1 Mbit/s
	// link for half a second. For explicitly paced downloads target at most
	// 100 ms of payload per burst, rounded down to 4 KiB units. Keep a floor
	// to avoid tiny frames at very low rates. The clock below stays cumulative.
	const unit = 4 << 10
	chunk := 48 << 10
	if rate > 0 {
		chunk = min(chunk, max(unit, rate/10/unit*unit))
	}
	buf := make([]byte, chunk)
	start := time.Now()
	var sent int64
	emptyReads := 0
	for {
		if r.stopped() {
			return
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			emptyReads = 0
			if _, herr := h.Write(buf[:n]); herr != nil {
				fail("hash: " + herr.Error())
				return
			}
			chunkOff := off + sent
			if !r.send(&wa.Msg{T: "fchunk", ID: id, Offset: chunkOff, Size: int64(n), D: base64.StdEncoding.EncodeToString(buf[:n])}) {
				return
			}
			sent += int64(n)
			if rate > 0 {
				want := time.Duration(float64(sent) / float64(rate) * float64(time.Second))
				if d := want - time.Since(start); d > 0 {
					if !r.wait(d) {
						return
					}
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			fail("read: " + rerr.Error())
			return
		}
		if n == 0 {
			emptyReads++
			if emptyReads > 100 {
				fail("read: no progress")
				return
			}
		}
	}
	if off+sent != size {
		fail(fmt.Sprintf("file size changed while reading: expected %d bytes at offset %d, sent %d", size, off, sent))
		return
	}
	if cerr := closeSource(); cerr != nil {
		fail("close: " + cerr.Error())
		return
	}
	r.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: size, SHA256: hex.EncodeToString(h.Sum(nil))})
}

// ---------- upload table / lifecycle ----------

func (a *agent) sendErr(id, msg string) bool {
	return a.send(&wa.Msg{T: "err", ID: id, Msg: msg})
}

// registerUpload 登记一个新的上传；同一 ID 已存在时拒绝，避免覆盖活动上传。
func (a *agent) registerUpload(id string, u *upload) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.uploads == nil {
		a.uploads = map[string]*upload{}
	}
	if _, exists := a.uploads[id]; exists {
		return false
	}
	a.uploads[id] = u
	return true
}

// takeUpload 原子地摘除并返回 id 对应的上传（用于 fend/失败收尾）。
func (a *agent) takeUpload(id string) *upload {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.uploads[id]
	if u != nil {
		delete(a.uploads, id)
	}
	return u
}

// abortUploadResources 释放已从表中摘除并标记 closed 的上传句柄、管道和临时文件。
// 普通文件的暂存关闭/删除统一交给共享 FileCommit 的 AdoptStage+Abort（身份校验、幂等、
// 绝不删除目标或他人重建的路径）；tar 暂存目录与 update_stage 直接暂存使用同一实例
// FileCommitOps 的 RemoveAll/Close/Remove。返回清理诊断供错误回复或断线日志上报。
func (a *agent) abortUploadResources(u *upload, reason string) error {
	if reason == "" {
		reason = "upload aborted"
	}
	rerr := errors.New(reason)
	fc := a.fc()
	var errs []error
	// 先关闭管道两端，唤醒并终止解包协程。
	if u.pw != nil {
		_ = u.pw.CloseWithError(rerr)
	}
	if u.pr != nil {
		_ = u.pr.CloseWithError(rerr)
	}
	if u.done != nil {
		select {
		case <-u.done:
		case <-time.After(uploadWaitTimeout):
			errs = append(errs, errors.New("tar extract worker did not exit"))
		}
	}
	switch {
	case u.stage != "" && u.pw == nil:
		// 普通上传：把节点独占暂存交给共享 FileCommit 后 Abort。
		if err := a.abortStagedUpload(u.p, u.stage, u.f, u.baseline); err != nil {
			errs = append(errs, err)
		}
	case u.pw != nil:
		// tar 隔离暂存目录（解包协程已停止后才整目录删除）。
		if u.stage != "" {
			if err := fc.Ops.RemoveAll(u.stage); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("remove tar staging dir %s: %w", u.stage, err))
			}
		}
	case u.p != "" && u.f != nil:
		// update_stage 直接写自己的暂存文件；关闭句柄后经实例 ops 删除。
		if cerr := fc.Ops.Close(u.f); cerr != nil {
			errs = append(errs, fmt.Errorf("close update temp: %w", cerr))
		}
		if rerr := fc.Ops.Remove(u.p); rerr != nil && !os.IsNotExist(rerr) {
			errs = append(errs, fmt.Errorf("remove update temp %s: %w", u.p, rerr))
		}
	}
	return errors.Join(errs...)
}

// failUpload 摘除 id 对应的上传并完成清理，然后回复显式错误；并发清理方只有一个生效。
func (a *agent) failUpload(id string, u *upload, msg string) {
	if !a.removeUpload(id, u) {
		return
	}
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	u.failed = true
	u.mu.Unlock()
	if cerr := a.abortUploadResources(u, msg); cerr != nil {
		msg += "; cleanup: " + cerr.Error()
	}
	a.sendErr(id, msg)
}

// removeUpload 仅当 id 仍指向 u 时从表中删除。
func (a *agent) removeUpload(id string, u *upload) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cur := a.uploads[id]; cur != nil && cur == u {
		delete(a.uploads, id)
		return true
	}
	return false
}

// cleanupUploadTable 清理一批已从表上摘除的上传（断线或闲置回收）。
func (a *agent) cleanupUploadTable(list map[string]*upload, reason string, notify bool) {
	for id, u := range list {
		if u == nil {
			continue
		}
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			continue
		}
		u.closed = true
		u.failed = true
		u.mu.Unlock()
		cerr := a.abortUploadResources(u, reason)
		if notify {
			msg := reason
			if cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
		} else if cerr != nil {
			log.Printf("lykod: cleanup upload %s on disconnect failed: %v", id, cerr)
		}
	}
}

// cleanupUploadsOnDisconnect 在控制连接断开时关闭全部上传句柄/管道并删除暂存，不留下活动句柄。
func (a *agent) cleanupUploadsOnDisconnect() {
	a.mu.Lock()
	list := a.uploads
	a.uploads = map[string]*upload{}
	a.mu.Unlock()
	a.cleanupUploadTable(list, "connection closed", false)
}

// sweepIdleUploads 回收超过 idle 没有收到任何分块的上传。
func (a *agent) sweepIdleUploads(now time.Time, idle time.Duration) {
	a.mu.Lock()
	snapshot := make(map[string]*upload, len(a.uploads))
	for id, u := range a.uploads {
		snapshot[id] = u
	}
	a.mu.Unlock()
	for id, u := range snapshot {
		if u == nil {
			continue
		}
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			continue
		}
		if u.lastActive.IsZero() {
			// doUpdateStage 直接登记的 upload 没有活跃时间：从首次清扫开始计时。
			u.lastActive = now
			u.mu.Unlock()
			continue
		}
		isIdle := now.Sub(u.lastActive) > idle
		if isIdle {
			// 锁序固定为 u.mu -> a.mu，避免与其它路径死锁。
			a.mu.Lock()
			if a.uploads[id] == u {
				delete(a.uploads, id)
			} else {
				isIdle = false
			}
			a.mu.Unlock()
		}
		if isIdle {
			u.closed = true
			u.failed = true
		}
		u.mu.Unlock()
		if isIdle {
			msg := "upload idle timeout"
			if cerr := a.abortUploadResources(u, msg); cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
		}
	}
}

var (
	uploadAgentsMu   sync.Mutex
	uploadAgents     = map[*agent]struct{}{}
	uploadJanitorOne sync.Once
)

// startUploadJanitor 为 agent 注册全局上传回收协程（每个进程仅一个 ticker 协程）。
func startUploadJanitor(a *agent) {
	uploadAgentsMu.Lock()
	uploadAgents[a] = struct{}{}
	uploadAgentsMu.Unlock()
	uploadJanitorOne.Do(func() {
		go func() {
			t := time.NewTicker(uploadJanitorTick)
			defer t.Stop()
			for range t.C {
				now := time.Now()
				uploadAgentsMu.Lock()
				agents := make([]*agent, 0, len(uploadAgents))
				for ag := range uploadAgents {
					agents = append(agents, ag)
				}
				uploadAgentsMu.Unlock()
				for _, ag := range agents {
					ag.sweepIdleUploads(now, uploadIdleTimeout)
				}
			}
		}()
	})
}

// ---------- put ----------

// handlePut 把普通上传写入同目录唯一暂存（经实例 FileCommitOps.CreateTemp 独占创建）；
// fack 返回续传起始偏移与已保留前缀摘要；fend 通过共享 FileCommit 的校验/基线/替换/
// 清理契约提交。目标初始快照来自实例 FileCommitter.Snapshot（已知不存在与读取失败分开），
// 旧的 snapshotFile/snapshotsEqual/uniqueSibling/直接 rename 判断已全部删除。
func (a *agent) handlePut(m *wa.Msg) {
	id, p := m.ID, m.Path
	fc := a.fc()
	fail := func(msg string) { a.sendErr(id, msg) }
	if p == "" {
		fail("empty path")
		return
	}
	if m.Size < 0 {
		fail("invalid size")
		return
	}
	if err := fc.Ops.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		fail(err.Error())
		return
	}
	baseline := fc.Snapshot(p, true)
	if !baseline.Known {
		fail("stat target: " + baseline.Err)
		return
	}
	if baseline.Exists && (baseline.IsDir || baseline.IsSymlink || tarIsLinkOrReparse(baseline.Mode) || !baseline.IsRegular) {
		fail("target is a directory or not a regular file")
		return
	}
	if baseline.Exists && !baseline.HasSHA {
		fail("hash target baseline: " + baseline.Err)
		return
	}
	var off int64
	if m.Resume && baseline.Exists {
		off = baseline.Size
		if off > m.Size {
			fail(fmt.Sprintf("remote is %d bytes, larger than local %d; not resuming", off, m.Size))
			return
		}
		// 续传必须由控制端给出期望的整文件摘要：旧控制端不带摘要时无法证明本机已有前缀
		// 与本地文件一致，继续追加会在 fend 前就替换旧目标；安全优先显式拒绝（旧目标保留）。
		if off > 0 && m.SHA256 == "" {
			fail("resume requires expected SHA256 from control; cannot verify retained prefix")
			return
		}
	}
	f, ferr := fc.Ops.CreateTemp(filepath.Dir(p), ".lykod-upload-*.part")
	if ferr != nil {
		fail(ferr.Error())
		return
	}
	tmp := f.Name()
	var handle uploadFile = f
	cleanupTmp := func() error {
		return a.abortStagedUpload(p, tmp, handle, baseline)
	}
	prefixSHA := ""
	if m.Resume {
		h := sha256.New()
		if off > 0 {
			n, cerr := copyPrefixTo(p, commitHandleWriter{a: a, h: handle}, off, h)
			if cerr != nil || n != off {
				msg := "copy prefix: short copy"
				if cerr != nil {
					msg = "copy prefix: " + cerr.Error()
				}
				if aerr := cleanupTmp(); aerr != nil {
					msg += "; cleanup: " + aerr.Error()
				}
				fail(msg)
				return
			}
		}
		prefixSHA = hex.EncodeToString(h.Sum(nil))
	}
	u := &upload{
		f: handle, p: p, stage: tmp, total: off,
		expectSize: m.Size, expectSet: true,
		expected:   m.SHA256,
		baseline:   baseline,
		lastActive: time.Now(),
	}
	if !a.registerUpload(id, u) {
		msg := "upload id already active"
		if aerr := cleanupTmp(); aerr != nil {
			msg += "; cleanup: " + aerr.Error()
		}
		fail(msg)
		return
	}
	startUploadJanitor(a)
	fack := &wa.Msg{T: "fack", ID: id, OK: true, Offset: off, Path: p}
	if m.Resume {
		fack.SHA256 = prefixSHA
	}
	if !a.send(fack) {
		a.failUpload(id, u, "connection closed before fack")
	}
}

// handleChunk 接收一个 base64 分块；任何解码/写入/超长/未知上传都显式报错并清理，不静默吞掉。
func (a *agent) handleChunk(id, d string) {
	b, err := base64.StdEncoding.DecodeString(d)
	if err != nil {
		if u := a.takeUpload(id); u != nil {
			u.mu.Lock()
			if u.closed {
				u.mu.Unlock()
				return
			}
			u.closed = true
			u.failed = true
			u.mu.Unlock()
			a.abortUploadResources(u, "invalid chunk encoding")
		}
		a.sendErr(id, "invalid chunk encoding: "+err.Error())
		return
	}
	a.mu.Lock()
	u := a.uploads[id]
	a.mu.Unlock()
	if u == nil {
		a.sendErr(id, "unknown upload")
		return
	}
	u.mu.Lock()
	if u.closed || u.failed {
		u.mu.Unlock()
		return
	}
	u.lastActive = time.Now()
	if u.expectSet && u.total+int64(len(b)) > u.expectSize {
		u.mu.Unlock()
		a.failUpload(id, u, "chunk exceeds expected size")
		return
	}
	if len(b) == 0 {
		u.mu.Unlock()
		return
	}
	if u.pw != nil {
		if _, werr := u.pw.Write(b); werr != nil {
			u.mu.Unlock()
			a.failUpload(id, u, "tar stream: "+werr.Error())
			return
		}
		if u.h != nil {
			if _, herr := u.h.Write(b); herr != nil {
				u.mu.Unlock()
				a.failUpload(id, u, "tar hash: "+herr.Error())
				return
			}
		}
		u.total += int64(len(b))
		u.mu.Unlock()
		return
	}
	if u.f == nil {
		u.mu.Unlock()
		a.failUpload(id, u, "upload handle is closed")
		return
	}
	n, werr := a.commitWrite(u.f, b)
	if werr != nil || n != len(b) {
		u.mu.Unlock()
		msg := "short write"
		if werr != nil {
			msg = werr.Error()
		}
		a.failUpload(id, u, "upload write: "+msg)
		return
	}
	u.total += int64(len(b))
	u.mu.Unlock()
}

// handleFend 结束上传：普通上传交给共享 FileCommit（AdoptStage→Commit：有序 Sync→Close、
// 实际长度+全量 SHA 校验、按目标串行化、目标初末基线比较、原子 Rename、失败只清本次暂存）；
// update_stage 直接暂存不替换目标，但同样经实例 FileCommitOps 有序关闭并 Verify 实际长度+摘要；
// tarput 交由 finishTarPut 校验整包后由 commitTarStaging 逐文件 FileCommit。
// fend 可携带期望 Size/SHA256（旧控制端省略时仍校验长度与实际摘要并返回）。
func (a *agent) handleFend(m *wa.Msg) {
	id := m.ID
	u := a.takeUpload(id)
	if u == nil {
		a.sendErr(id, "unknown or duplicate fend")
		return
	}
	fail := func(msg string) {
		if cerr := a.abortUploadResources(u, msg); cerr != nil {
			msg += "; cleanup: " + cerr.Error()
		}
		a.sendErr(id, msg)
	}
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		a.sendErr(id, "upload already closed")
		return
	}
	if m.SHA256 != "" {
		if u.expected != "" && u.expected != m.SHA256 {
			u.closed = true
			u.failed = true
			u.mu.Unlock()
			fail("conflicting expected digest")
			return
		}
		u.expected = m.SHA256
	}
	if m.Size > 0 {
		if u.expectSet && u.expectSize != m.Size {
			u.closed = true
			u.failed = true
			u.mu.Unlock()
			fail("conflicting expected size")
			return
		}
		if !u.expectSet {
			u.expectSet = true
			u.expectSize = m.Size
		}
	}
	if u.pw != nil {
		u.closed = true
		u.mu.Unlock()
		a.finishTarPut(id, u)
		return
	}
	f, p, stage, baseline := u.f, u.p, u.stage, u.baseline
	total, expected, expectSet, expectSize := u.total, u.expected, u.expectSet, u.expectSize
	u.closed = true
	u.mu.Unlock()

	fc := a.fc()
	if stage == "" {
		// update_stage 直接写入自己的暂存文件：不调用 Commit/不替换目标；经同一 FileCommit
		// 实例 ops 有序 Sync→Close 并 Verify（实际长度+全量 SHA），成功保留暂存供 update_apply。
		removeTemp := func() error {
			if p == "" {
				return nil
			}
			if err := fc.Ops.Remove(p); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove update temp: %w", err)
			}
			return nil
		}
		if f == nil {
			msg := "upload handle is missing"
			if cerr := removeTemp(); cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
			return
		}
		if serr := fc.Ops.Sync(f); serr != nil {
			_ = fc.Ops.Close(f)
			msg := "sync: " + serr.Error()
			if cerr := removeTemp(); cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
			return
		}
		if cerr := fc.Ops.Close(f); cerr != nil {
			msg := "close: " + cerr.Error()
			if cerr2 := removeTemp(); cerr2 != nil {
				msg += "; cleanup: " + cerr2.Error()
			}
			a.sendErr(id, msg)
			return
		}
		if expectSet && total != expectSize {
			msg := fmt.Sprintf("length mismatch: wrote %d bytes, expected %d", total, expectSize)
			if cerr := removeTemp(); cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
			return
		}
		size, sha, verr := fc.Verify(p, total, expected)
		if verr != nil {
			msg := "verify: " + verr.Error()
			if cerr := removeTemp(); cerr != nil {
				msg += "; cleanup: " + cerr.Error()
			}
			a.sendErr(id, msg)
			return
		}
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: size, SHA256: sha})
		return
	}
	// 普通文件上传：唯一提交入口=FileCommit.Commit（AdoptStage 交接节点独占暂存）。
	if f == nil {
		msg := "upload handle is missing"
		if aerr := a.abortStagedUpload(p, stage, nil, baseline); aerr != nil {
			msg += "; cleanup: " + aerr.Error()
		}
		a.sendErr(id, msg)
		return
	}
	if expectSet && total != expectSize {
		msg := fmt.Sprintf("length mismatch: wrote %d bytes, expected %d", total, expectSize)
		if aerr := a.abortStagedUpload(p, stage, f, baseline); aerr != nil {
			msg += "; cleanup: " + aerr.Error()
		}
		a.sendErr(id, msg)
		return
	}
	st, aerr := fc.AdoptStage(p, stage, f, baseline)
	if aerr != nil {
		msg := "commit: " + aerr.Error()
		if cerr := fc.Ops.Close(f); cerr != nil {
			msg += "; close: " + cerr.Error()
		}
		a.sendErr(id, msg)
		return
	}
	res := st.Commit(wa.CommitExpectation{WantSize: total, WantSHA: expected})
	if !res.OK() {
		a.sendErr(id, nodeCommitError("commit", res))
		return
	}
	a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: res.Size, SHA256: res.SHA256})
}

// finishTarPut 等待解包协程结束，校验线字节长度/摘要后调用逐文件 FileCommit 提交隔离暂存目录。
func (a *agent) finishTarPut(id string, u *upload) {
	pw, pr, done, h := u.pw, u.pr, u.done, u.h
	total, expected, expectSet, expectSize, stage, root := u.total, u.expected, u.expectSet, u.expectSize, u.stage, u.p
	fc := a.fc()
	removeStage := func() error {
		if stage == "" {
			return nil
		}
		if err := fc.Ops.RemoveAll(stage); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove tar staging dir: %w", err)
		}
		return nil
	}
	fail := func(msg string) {
		if cerr := removeStage(); cerr != nil {
			msg += "; cleanup: " + cerr.Error()
		}
		a.sendErr(id, msg)
	}
	if pw != nil {
		if cerr := pw.Close(); cerr != nil {
			if pr != nil {
				_ = pr.CloseWithError(cerr)
			}
			fail("tar close: " + cerr.Error())
			return
		}
	}
	var derr error
	if done != nil {
		select {
		case derr = <-done:
		case <-time.After(uploadWaitTimeout):
			if pr != nil {
				_ = pr.CloseWithError(errors.New("tar extract timeout"))
			}
			select {
			case derr = <-done:
			case <-time.After(5 * time.Second):
				derr = errors.New("tar extract timeout")
			}
		}
	}
	if derr != nil {
		fail("tar extract: " + derr.Error())
		return
	}
	sha := ""
	if h != nil {
		sha = hex.EncodeToString(h.Sum(nil))
	}
	if expectSet && total != expectSize {
		fail(fmt.Sprintf("length mismatch: expected %d bytes, received %d", expectSize, total))
		return
	}
	if expected != "" && sha != expected {
		fail(fmt.Sprintf("sha256 mismatch: expected %s, got %s", expected, sha))
		return
	}
	if stage != "" {
		if cerr := a.commitTarStaging(stage, root); cerr != nil {
			fail("tar commit: " + cerr.Error())
			return
		}
	}
	fend := &wa.Msg{T: "fend", ID: id, OK: true, Size: total, SHA256: sha}
	if rerr := removeStage(); rerr != nil {
		// 已提交是事实：fend 仍为 OK，但清理失败不静默（诊断随 Msg 回传并写日志）。
		log.Printf("lykod: tarput %s committed but cleanup failed: %v", id, rerr)
		fend.Msg = "warning: cleanup: " + rerr.Error()
	}
	a.send(fend)
}

// ---------- ls / stat ----------

func (a *agent) doLs(m *wa.Msg) {
	p := m.Path
	if p == "" {
		p = "."
	}
	fi, err := os.Stat(p)
	if err != nil {
		rep := &wa.Msg{T: "err", ID: m.ID, Msg: err.Error()}
		if os.IsNotExist(err) {
			rep.Code = 404
		}
		a.send(rep)
		return
	}
	if !fi.IsDir() {
		a.send(&wa.Msg{
			T: "ls", ID: m.ID, Path: p, OK: true, State: "complete",
			Entries: []wa.Entry{{Name: filepath.Base(p), Dir: false, Size: fi.Size(), MTime: fi.ModTime().Unix()}},
		})
		return
	}
	entries := make([]wa.Entry, 0, 32)
	fail := func(msg string) { a.send(&wa.Msg{T: "err", ID: m.ID, Msg: msg}) }
	tooLarge := fmt.Errorf("listing too large for one response frame (limit %d bytes); list subdirectories separately and do not rely on a truncated result", wa.MaxWSMessage)
	// Names are a lower bound on wire size. Stop accumulating as soon as
	// even the names cannot fit. The final encoding check includes metadata.
	remaining := wa.MaxWSMessage
	add := func(e wa.Entry) error {
		remaining -= len(e.Name)
		if remaining < 0 {
			return tooLarge
		}
		entries = append(entries, e)
		return nil
	}
	if m.Recursive {
		root := filepath.Clean(p)
		werr := walkDirFn(root, func(path string, d os.DirEntry, werr error) error {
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
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			e := wa.Entry{Name: filepath.ToSlash(rel), Dir: d.IsDir()}
			if !d.IsDir() {
				e.Size = info.Size()
			}
			e.MTime = info.ModTime().Unix()
			return add(e)
		})
		if werr != nil {
			fail("ls: " + werr.Error())
			return
		}
	} else {
		if err := readFlatListing(p, add); err != nil {
			fail("ls: " + err.Error())
			return
		}
	}
	if lsEncodingTooLarge(m.ID, p, entries) {
		fail("ls: " + tooLarge.Error())
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	a.send(&wa.Msg{T: "ls", ID: m.ID, Path: p, Entries: entries, OK: true, State: "complete"})
}

// Read in batches so an oversized directory need not be loaded and sorted
// before the size guard can run. A failed batch never produces a partial ls.
func readFlatListing(path string, add func(wa.Entry) error) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		batch, err := dir.ReadDir(256)
		if err != nil && err != io.EOF {
			return err
		}
		for _, d := range batch {
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			e := wa.Entry{Name: d.Name(), Dir: d.IsDir(), MTime: info.ModTime().Unix()}
			if !e.Dir {
				e.Size = info.Size()
			}
			if eerr := add(e); eerr != nil {
				return eerr
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func lsEncodingTooLarge(id, path string, entries []wa.Entry) bool {
	rep := &wa.Msg{T: "ls", ID: id, Path: path, Entries: entries, OK: true, State: "complete"}
	return len(wa.EncodeMsg(rep)) > wa.MaxWSMessage
}

func (a *agent) doStat(m *wa.Msg) {
	fi, err := os.Stat(m.Path)
	if err != nil {
		rep := &wa.Msg{T: "err", ID: m.ID, Msg: err.Error()}
		if os.IsNotExist(err) {
			rep.Code = 404
		}
		a.send(rep)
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
		// 摘要必须对应回复中的 Size/MTime；哈希期间文件被改动则 fail-closed，避免给出不一致元数据。
		fi2, serr := os.Stat(m.Path)
		if serr != nil || fi2.IsDir() || fi2.Size() != fi.Size() || !fi2.ModTime().Equal(fi.ModTime()) {
			a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "stat: file changed while hashing"})
			return
		}
		rep.SHA256 = sha
	}
	a.send(rep)
}
