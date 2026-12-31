//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B0 节点端测试夹具（只存在于 *_test.go；不新增/不修改生产代码与生产钩子）。
// 给 B7（共享暂存/提交契约）与 B4 回归使用：
//   - 可控阻塞的上传写入句柄（Write/Sync/Close 计数与失败注入）；
//   - 基于现有 renameFile 钩子的提交替换失败注入与精确计数（串行化安装）。
// 节点端 os.Remove/os.OpenFile/os.MkdirTemp 没有现成钩子；删除/创建失败的精确注入
// 需要在 B7 的 FileCommit/提交对象上提供窄接口（B0 不加生产钩子）。

// ---------- 可控阻塞上传写入 ----------

// n11GatedUploadFile 实现 uploadFile：ArmBlockWrite 后第一次 Write 阻塞到
// ReleaseWrite（放行）或 ReleaseWriteWithError（返回错误），并统计 Write/Sync/Close。
type n11GatedUploadFile struct {
	real uploadFile

	mu            sync.Mutex
	writes        int
	syncs         int
	closes        int
	armed         bool
	entered       chan struct{}
	enteredClosed bool
	release       chan struct{}
	failErr       error
	syncErr       error
	closeErr      error
}

type n11UploadFileCounts struct {
	Writes, Syncs, Closes int
}

func (f *n11GatedUploadFile) ArmBlockWrite() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.armed = true
	f.entered = make(chan struct{})
	f.enteredClosed = false
	f.release = make(chan struct{})
	f.failErr = nil
}

func (f *n11GatedUploadFile) WaitWriteEntered(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	ch := f.entered
	f.mu.Unlock()
	if ch == nil {
		t.Fatal("n11 upload file: WaitWriteEntered before ArmBlockWrite")
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("n11 upload file: no Write entered the gate")
	}
}

func (f *n11GatedUploadFile) ReleaseWrite() { f.releaseWith(nil) }

func (f *n11GatedUploadFile) ReleaseWriteWithError(err error) { f.releaseWith(err) }

func (f *n11GatedUploadFile) releaseWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.armed {
		return
	}
	f.armed = false
	f.failErr = err
	close(f.release)
}

func (f *n11GatedUploadFile) SetSyncError(err error) {
	f.mu.Lock()
	f.syncErr = err
	f.mu.Unlock()
}

func (f *n11GatedUploadFile) SetCloseError(err error) {
	f.mu.Lock()
	f.closeErr = err
	f.mu.Unlock()
}

func (f *n11GatedUploadFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.writes++
	if f.armed {
		if !f.enteredClosed {
			close(f.entered)
			f.enteredClosed = true
		}
		rel := f.release
		f.mu.Unlock()
		<-rel
		f.mu.Lock()
		err := f.failErr
		f.failErr = nil
		f.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return f.real.Write(p)
	}
	f.mu.Unlock()
	return f.real.Write(p)
}

func (f *n11GatedUploadFile) Sync() error {
	f.mu.Lock()
	f.syncs++
	err := f.syncErr
	f.mu.Unlock()
	realErr := f.real.Sync()
	if err != nil {
		return err
	}
	return realErr
}

func (f *n11GatedUploadFile) Close() error {
	f.mu.Lock()
	f.closes++
	err := f.closeErr
	f.mu.Unlock()
	realErr := f.real.Close()
	if err != nil {
		return err
	}
	return realErr
}

func (f *n11GatedUploadFile) Counts() n11UploadFileCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return n11UploadFileCounts{Writes: f.writes, Syncs: f.syncs, Closes: f.closes}
}

// n11WrapUploadHandle 把已登记上传的写入句柄替换为测试包装（如 n11GatedUploadFile）。
func n11WrapUploadHandle(t *testing.T, a *agent, id string, wrap func(uploadFile) uploadFile) uploadFile {
	t.Helper()
	a.mu.Lock()
	u := a.uploads[id]
	a.mu.Unlock()
	if u == nil {
		t.Fatalf("n11 upload %q is not registered", id)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.f = wrap(u.f)
	return u.f
}

// ---------- 提交替换失败与精确计数（复用现有 renameFile 钩子） ----------

var n11NodeHookMu sync.Mutex

type n11NodeCommitCalls struct {
	Rename      int
	RenamePaths []string
	Failed      int
}

type n11NodeCommitFaults struct {
	mu          sync.Mutex
	calls       n11NodeCommitCalls
	restore     func()
	restoreOnce sync.Once
}

// n11InstallNodeCommitFaults 包装 renameFile：第 failAt 次（1 起）调用失败；failSuffix
// 非空时仅当目标路径以该后缀结尾才失败（用于 tar/普通文件提交定向注入）。
func n11InstallNodeCommitFaults(t *testing.T, failAt int, failSuffix string) *n11NodeCommitFaults {
	t.Helper()
	n11NodeHookMu.Lock()
	old := renameFile
	f := &n11NodeCommitFaults{}
	renameFile = func(from, to string) error {
		f.mu.Lock()
		f.calls.Rename++
		f.calls.RenamePaths = append(f.calls.RenamePaths, from+" -> "+to)
		n := f.calls.Rename
		fail := failAt > 0 && n == failAt && (failSuffix == "" || strings.HasSuffix(to, failSuffix))
		if fail {
			f.calls.Failed++
		}
		f.mu.Unlock()
		if fail {
			return errors.New("n11: injected rename failure")
		}
		return old(from, to)
	}
	f.restore = func() {
		renameFile = old
		n11NodeHookMu.Unlock()
	}
	t.Cleanup(f.Restore)
	return f
}

func (f *n11NodeCommitFaults) Restore() {
	f.restoreOnce.Do(f.restore)
}

func (f *n11NodeCommitFaults) Calls() n11NodeCommitCalls {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	out.RenamePaths = append([]string(nil), f.calls.RenamePaths...)
	return out
}

// ---------- 夹具自检 ----------

// TestN11FixtureBlockingUploadWrite 验证：fchunk 的写入可停在 Write 内部；阻塞期间
// 不产生回复；放行后 fend 可正常校验并提交，写入/Sync/Close 都被计数。
func TestN11FixtureBlockingUploadWrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "n11-bw", Path: target, Size: 5})

	var gated *n11GatedUploadFile
	n11WrapUploadHandle(t, a, "n11-bw", func(real uploadFile) uploadFile {
		gated = &n11GatedUploadFile{real: real}
		return gated
	})
	gated.ArmBlockWrite()
	done := make(chan struct{})
	go func() {
		a.handle(&wa.Msg{T: "fchunk", ID: "n11-bw", D: n1B64("hello")})
		close(done)
	}()
	gated.WaitWriteEntered(t)
	select {
	case b := <-a.hiQ:
		t.Fatalf("reply queued while upload write was still blocked: %x", b)
	default:
	}
	gated.ReleaseWrite()
	<-done

	a.handle(&wa.Msg{T: "fend", ID: "n11-bw"})
	rep := n1NextReply(t, a)
	if rep.T != "fend" || rep.ID != "n11-bw" || !rep.OK || rep.Size != 5 || rep.SHA256 != n1SHAStr("hello") {
		t.Fatalf("fend after blocked write = %+v", rep)
	}
	if got := n1Read(t, target); got != "hello" {
		t.Fatalf("target content = %q, want hello", got)
	}
	counts := gated.Counts()
	if counts.Writes == 0 || counts.Syncs == 0 || counts.Closes == 0 {
		t.Fatalf("blocked upload counts = %+v, want nonzero writes/syncs/closes", counts)
	}
	n1WantFiles(t, dir, "target.bin")
}

// TestN11FixtureNodeCommitRenameFault 验证：第 1 次提交替换被注入失败时旧目标保留、
// 暂存清理、错误回复；放行后下一次提交成功；替换调用次数精确为 2。
func TestN11FixtureNodeCommitRenameFault(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	faults := n11InstallNodeCommitFaults(t, 1, "")
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "n11-fail", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	a.handle(&wa.Msg{T: "fchunk", ID: "n11-fail", D: n1B64("NEW")})
	a.handle(&wa.Msg{T: "fend", ID: "n11-fail"})
	rep := n1ExpectErr(t, a, "n11-fail")
	if !strings.Contains(rep.Msg, "commit") {
		t.Fatalf("rename failure error should carry commit context: %q", rep.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("target after injected rename failure = %q, want OLD", got)
	}
	if files := n1ListFiles(t, dir); len(files) != 1 || files[0] != "keep.txt" {
		t.Fatalf("files after injected rename failure = %v, want only keep.txt", files)
	}
	if calls := faults.Calls(); calls.Rename != 1 || calls.Failed != 1 {
		t.Fatalf("calls after injected failure = %+v, want rename=1 failed=1", calls)
	}

	n1PutStart(t, a, &wa.Msg{T: "put", ID: "n11-ok", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	a.handle(&wa.Msg{T: "fchunk", ID: "n11-ok", D: n1B64("NEW")})
	a.handle(&wa.Msg{T: "fend", ID: "n11-ok"})
	rep2 := n1NextReply(t, a)
	if rep2.T != "fend" || rep2.ID != "n11-ok" || !rep2.OK || rep2.Size != 3 || rep2.SHA256 != n1SHAStr("NEW") {
		t.Fatalf("second put after restore = %+v, want successful fend", rep2)
	}
	if got := n1Read(t, target); got != "NEW" {
		t.Fatalf("target after successful put = %q, want NEW", got)
	}
	if calls := faults.Calls(); calls.Rename != 2 || calls.Failed != 1 {
		t.Fatalf("final calls = %+v, want rename=2 failed=1", calls)
	}
	n1WantFiles(t, dir, "keep.txt")
}
