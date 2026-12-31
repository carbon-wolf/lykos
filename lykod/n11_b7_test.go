//go:build windows

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B7b 节点接收端统一到 common FileCommit 的合同/故障测试。
//
// 覆盖：
//   - 共享 FileCommitContractCases() 整表用节点生产 FileCommitOps 跑一遍；
//   - 节点普通上传（WSS handlePut/Chunk/Fend）、P2P put（含 gzip/resume）、tar 逐文件提交
//     都通过实例化的 agent.committer/FileCommitOps 注入磁盘满/短写/关闭/Sync/Verify/
//     Rename/清理故障，验证旧内容、邻居哨兵字节与暂存清理；
//   - 空文件、续传错前缀、同目标双写串行、提交中被断线清理不抢占、取消/闲置/断线清理；
//   - B0 n11 夹具（n11GatedUploadFile）经共享提交链路仍可注入 Close/Sync/阻塞写。
//
// “分段缺口”不适用于节点接收：节点只接收单一 WSS 流或单一 P2P put（整文件/gzip/续传
// 前缀），没有分段下载合并步骤；该场景由控制端 B7a 表驱动测试覆盖。

func n11B7Neighbor(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "contract-neighbor.txt")
	if err := os.WriteFile(p, []byte(wa.FileCommitContractSentinel), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func n11B7CheckNeighbor(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read neighbor sentinel: %v", err)
	}
	if string(b) != wa.FileCommitContractSentinel {
		t.Fatalf("neighbor bytes changed: %q", b)
	}
}

func n11B7AgentWithOps(ops wa.FileCommitOps) *agent {
	a := n1Agent()
	a.committer = wa.NewFileCommitter(ops)
	return a
}

func n11B7WriteTarget(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestN11B7NodeCommitContractSharedTable 用节点生产 FileCommitOps 跑 common 的同一张
// 合同表（与 lyko/n11_b7_test.go 使用同一 FileCommitContractCases/RunFileCommitContractCase）。
func TestN11B7NodeCommitContractSharedTable(t *testing.T) {
	a := n1Agent()
	base := a.fc().Ops
	now := time.Unix(1800000000, 123456789)
	cases := wa.FileCommitContractCases()
	if len(cases) == 0 {
		t.Fatal("shared FileCommit contract table is empty")
	}
	for _, c := range cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			obs, err := wa.RunFileCommitContractCase(t.TempDir(), base, now, c)
			if err != nil {
				t.Fatalf("shared case %s: %v", c.Name, err)
			}
			if err := c.Check(obs); err != nil {
				t.Fatalf("shared case %s: %v", c.Name, err)
			}
		})
	}
}

// TestN11B7WSSUploadEmptyAndResumePrefix 覆盖节点普通上传的空文件新建/替换与续传错前缀
// （保留旧目标）。既有 N1 测试已覆盖这些路径；B7 用实例化 ops 再确认旧内容/邻居字节。
func TestN11B7WSSUploadEmptyAndResumePrefix(t *testing.T) {
	dir := t.TempDir()
	neighbor := n11B7Neighbor(t, dir)
	a := n11B7AgentWithOps(nodeFileCommitOps())

	// Empty file create.
	empty := filepath.Join(dir, "empty.bin")
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-empty-new", Path: empty, Size: 0, SHA256: n1SHAStr("")})
	a.handle(&wa.Msg{T: "fend", ID: "b7-empty-new"})
	rep := n1NextReply(t, a)
	if rep.T != "fend" || !rep.OK || rep.Size != 0 || rep.SHA256 != n1SHAStr("") {
		t.Fatalf("empty create fend = %+v", rep)
	}
	if got := n1Read(t, empty); got != "" {
		t.Fatalf("empty target content = %q", got)
	}

	// Empty file replace of existing non-empty file.
	replace := filepath.Join(dir, "replace.bin")
	n11B7WriteTarget(t, replace, "old-nonempty")
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-empty-replace", Path: replace, Size: 0, SHA256: n1SHAStr("")})
	a.handle(&wa.Msg{T: "fend", ID: "b7-empty-replace"})
	rep = n1NextReply(t, a)
	if rep.T != "fend" || !rep.OK || rep.Size != 0 || rep.SHA256 != n1SHAStr("") {
		t.Fatalf("empty replace fend = %+v", rep)
	}
	if got := n1Read(t, replace); got != "" {
		t.Fatalf("empty replace target content = %q", got)
	}

	// Resume with mismatched remote prefix: old target must stay untouched.
	resume := filepath.Join(dir, "resume.bin")
	n11B7WriteTarget(t, resume, "HELLO")
	full := "HELWORLD"
	fack := n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-resume", Path: resume, Size: int64(len(full)), Resume: true, SHA256: n1SHAStr(full)})
	if fack.Offset != 5 || fack.SHA256 != n1SHAStr("HELLO") {
		t.Fatalf("resume fack = %+v, want offset=5 prefix sha=%s", fack, n1SHAStr("HELLO"))
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-resume", D: n1B64(full[5:])})
	a.handle(&wa.Msg{T: "fend", ID: "b7-resume"})
	if m := n1ExpectErr(t, a, "b7-resume"); !strings.Contains(m.Msg, "sha256") {
		t.Fatalf("resume wrong prefix error = %q", m.Msg)
	}
	if got := n1Read(t, resume); got != "HELLO" {
		t.Fatalf("resume wrong prefix replaced target: %q", got)
	}

	n11B7CheckNeighbor(t, neighbor)
	n1WantFiles(t, dir, "contract-neighbor.txt", "empty.bin", "replace.bin", "resume.bin")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("uploads left = %d", n)
	}
}

func TestN11B7WSSUploadUsesInstanceWriteOps(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	n11B7WriteTarget(t, target, "OLD")
	neighbor := n11B7Neighbor(t, dir)
	ops := wa.DefaultFileCommitOps()
	writes := 0
	ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
		writes++
		return 0, errors.New("injected disk full")
	}
	a := n11B7AgentWithOps(ops)
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-write", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-write", D: n1B64("NEW")})
	if len(a.hiQ)+len(a.loQ) == 0 {
		t.Fatalf("node ignored instance FileCommitOps.Write fault (writes=%d); upload did not fail", writes)
	}
	m := n1ExpectErr(t, a, "b7-write")
	if !strings.Contains(m.Msg, "write") && !strings.Contains(m.Msg, "disk full") {
		t.Fatalf("write fault error = %q", m.Msg)
	}
	if writes == 0 {
		t.Fatal("instance Write op was never called")
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("write fault replaced old target: %q", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	n1WantFiles(t, dir, "contract-neighbor.txt", "target.bin")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("write fault left %d uploads", n)
	}
}

func TestN11B7WSSUploadCommitFaultsViaInstanceOps(t *testing.T) {
	cases := []struct {
		name         string
		mutate       func(ops *wa.FileCommitOps)
		putSHA       string
		wantSubstr   string
		wantTempLeft bool
	}{
		{
			name: "short-write",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					if len(p) == 0 {
						return 0, nil
					}
					_, _ = h.Write(p[:len(p)-1])
					return len(p) - 1, nil
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "short write",
		},
		{
			name: "sync-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Sync = func(h wa.CommitHandle) error { return errors.New("injected sync failure") }
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "sync",
		},
		{
			name: "close-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Close = func(h wa.CommitHandle) error {
					_ = h.Close()
					return errors.New("injected close failure")
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "close",
		},
		{
			name: "verify-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "verify",
		},
		{
			name: "verify-wrong-size-cross-checked",
			mutate: func(ops *wa.FileCommitOps) {
				orig := ops.Verify
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					sz, sha, err := orig(path, -1, "")
					return sz + 1, sha, err
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "size mismatch",
		},
		{
			name: "verify-wrong-sha-cross-checked",
			mutate: func(ops *wa.FileCommitOps) {
				orig := ops.Verify
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					sz, _, err := orig(path, -1, "")
					return sz, strings.Repeat("00", 32), err
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "sha256 mismatch",
		},
		{
			name: "rename-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Rename = func(oldpath, newpath string) error {
					return errors.New("injected rename failure")
				}
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "commit",
		},
		{
			name: "cleanup-failure-diagnostic",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					return 0, strings.Repeat("11", 32), nil // cross-check rejects (wrong size/sha)
				}
				ops.Remove = func(path string) error { return errors.New("injected remove failure") }
			},
			putSHA: n1SHAStr("NEW"), wantSubstr: "cleanup", wantTempLeft: true,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			n11B7WriteTarget(t, target, "OLD")
			neighbor := n11B7Neighbor(t, dir)
			ops := wa.DefaultFileCommitOps()
			tc.mutate(&ops)
			a := n11B7AgentWithOps(ops)
			n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-fault", Path: target, Size: 3, SHA256: tc.putSHA})
			a.handle(&wa.Msg{T: "fchunk", ID: "b7-fault", D: n1B64("NEW")})
			a.handle(&wa.Msg{T: "fend", ID: "b7-fault"})
			m := n1ExpectErr(t, a, "b7-fault")
			if !strings.Contains(strings.ToLower(m.Msg), strings.ToLower(tc.wantSubstr)) {
				t.Fatalf("error = %q, want substring %q", m.Msg, tc.wantSubstr)
			}
			if got := n1Read(t, target); got != "OLD" {
				t.Fatalf("fault replaced old target: %q", got)
			}
			n11B7CheckNeighbor(t, neighbor)
			if tc.wantTempLeft {
				if files := n1ListFiles(t, dir); len(files) != 3 {
					t.Fatalf("cleanup-failure files = %v, want target+neighbor+left temp evidence", files)
				}
			} else {
				n1WantFiles(t, dir, "contract-neighbor.txt", "target.bin")
			}
			if n := n1Uploads(a); n != 0 {
				t.Fatalf("fault left %d uploads", n)
			}
		})
	}
}

func TestN11B7P2PPutCommitFaultsViaInstanceOps(t *testing.T) {
	const data = "p2p-new-content"
	cases := []struct {
		name      string
		mutate    func(ops *wa.FileCommitOps)
		wantDone  bool
		wantCode  string
		recvOther bool
		wantTemp  bool
	}{
		{name: "success", wantDone: true},
		{
			name: "rename-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Rename = func(oldpath, newpath string) error { return errors.New("injected rename failure") }
			},
			wantCode: "rename-fail",
		},
		{
			name: "sync-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Sync = func(h wa.CommitHandle) error { return errors.New("injected sync failure") }
			},
			wantCode: "write-file",
		},
		{
			name: "close-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Close = func(h wa.CommitHandle) error {
					_ = h.Close()
					return errors.New("injected close failure")
				}
			},
			wantCode: "write-file",
		},
		{
			name: "verify-error",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			wantCode: "hash-fail",
		},
		{
			name: "sha-mismatch-with-cleanup-failure",
			mutate: func(ops *wa.FileCommitOps) {
				ops.Remove = func(path string) error { return errors.New("injected remove failure") }
			},
			recvOther: true, wantCode: "sha-mismatch", wantTemp: true,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "t.txt")
			n11B7WriteTarget(t, target, "old")
			neighbor := n11B7Neighbor(t, dir)
			ops := wa.DefaultFileCommitOps()
			if tc.mutate != nil {
				tc.mutate(&ops)
			}
			a := n11B7AgentWithOps(ops)
			a.p2p = map[string]*p2pSess{"b7p": {}}
			payload := data
			if tc.recvOther {
				payload = "other-content"
			}
			keep := a.p2pPut("b7p", p2pReq{op: "put", path: target, sha: n1SHAStr(data)}, a.p2p["b7p"], n1Recv(payload, nil))
			term := n1P2PTerminal(t, n1P2PMessages(t, a))
			if tc.wantDone {
				if !keep || term.Cmd != "done" || term.SHA256 != n1SHAStr(data) || term.Size != int64(len(data)) {
					t.Fatalf("p2p put success = keep:%v term:%+v", keep, term)
				}
				if got := n1Read(t, target); got != data {
					t.Fatalf("target = %q, want %q", got, data)
				}
				n1WantFiles(t, dir, "contract-neighbor.txt", "t.txt")
			} else {
				if term.Cmd != "err" || term.Msg != tc.wantCode {
					t.Fatalf("p2p put error = %+v, want err %q", term, tc.wantCode)
				}
				if got := n1Read(t, target); got != "old" {
					t.Fatalf("p2p fault replaced old target: %q", got)
				}
				if tc.wantTemp {
					files := n1ListFiles(t, dir)
					if len(files) != 3 {
						t.Fatalf("cleanup-failure files = %v, want target+neighbor+left temp evidence", files)
					}
				} else {
					n1WantFiles(t, dir, "contract-neighbor.txt", "t.txt")
				}
			}
			n11B7CheckNeighbor(t, neighbor)
		})
	}
}

func TestN11B7TarPutInstanceOpsRenamePartialResult(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	n11B7WriteTarget(t, filepath.Join(root, "a.txt"), "OLD-A")
	n11B7WriteTarget(t, filepath.Join(root, "b.txt"), "OLD-B")
	neighbor := filepath.Join(parent, "contract-neighbor.txt")
	if err := os.WriteFile(neighbor, []byte(wa.FileCommitContractSentinel), 0o644); err != nil {
		t.Fatal(err)
	}
	stream := n1MakeTarStream(t, map[string]string{"a.txt": "NEW-A", "b.txt": "NEW-B"})
	ops := wa.DefaultFileCommitOps()
	var mu sync.Mutex
	renameCalls := 0
	ops.Rename = func(oldpath, newpath string) error {
		mu.Lock()
		renameCalls++
		n := renameCalls
		mu.Unlock()
		if n == 2 {
			return errors.New("injected second per-file rename failure")
		}
		return os.Rename(oldpath, newpath)
	}
	a := n11B7AgentWithOps(ops)
	a.handle(&wa.Msg{T: "tarput", ID: "b7-tar", Path: root, Size: int64(len(stream)), SHA256: n1SHA(stream)})
	if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected tarput fack: %+v", fack)
	}
	n1SendChunks(a, "b7-tar", stream, 29)
	a.handle(&wa.Msg{T: "fend", ID: "b7-tar", Size: int64(len(stream)), SHA256: n1SHA(stream)})
	rep := n1NextReply(t, a)
	if rep.T != "err" || rep.ID != "b7-tar" {
		t.Fatalf("second per-file commit failure must return err, got %+v", rep)
	}
	if !strings.Contains(rep.Msg, "1 of 2") {
		t.Fatalf("partial completion not reported accurately: %q", rep.Msg)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "NEW-A" {
		t.Fatalf("first committed file = %q, want NEW-A (no rollback)", got)
	}
	if got := n1Read(t, filepath.Join(root, "b.txt")); got != "OLD-B" {
		t.Fatalf("failed file = %q, want OLD-B preserved", got)
	}
	if b, err := os.ReadFile(neighbor); err != nil || string(b) != wa.FileCommitContractSentinel {
		t.Fatalf("neighbor changed: %q err=%v", b, err)
	}
	n1WantFiles(t, parent, "contract-neighbor.txt", "dest/a.txt", "dest/b.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("tarput failure left %d uploads", n)
	}
	mu.Lock()
	calls := renameCalls
	mu.Unlock()
	if calls != 2 {
		t.Fatalf("rename calls = %d, want 2", calls)
	}
}

func TestN11B7UpdateStageUsesInstanceCreateTempOps(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "lykod.exe")
	if err := os.WriteFile(exe, []byte("EXE-OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldExe := updateExecutable
	t.Cleanup(func() { updateExecutable = oldExe })
	updateExecutable = func() (string, error) { return exe, nil }
	ops := wa.DefaultFileCommitOps()
	ops.CreateTemp = func(dir, pattern string) (*os.File, error) {
		return nil, errors.New("injected create temp failure")
	}
	a := n11B7AgentWithOps(ops)
	a.handle(&wa.Msg{T: "update_stage", ID: "b7-up", Size: 3, SHA256: n1SHAStr("NEW")})
	m := n1ExpectErr(t, a, "b7-up")
	if !strings.Contains(strings.ToLower(m.Msg), "create") && !strings.Contains(m.Msg, "injected") {
		t.Fatalf("create temp failure not reported: %q", m.Msg)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("update_stage create failure left %d uploads", n)
	}
	if got := n1Read(t, exe); got != "EXE-OLD" {
		t.Fatalf("real/fake exe was modified: %q", got)
	}
	n1WantFiles(t, dir, "lykod.exe")
}

func TestN11B7UpdateStageRegressionNoRealApply(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "lykod.exe")
	if err := os.WriteFile(exe, []byte("EXE-OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	neighbor := n11B7Neighbor(t, dir)
	oldExe := updateExecutable
	t.Cleanup(func() { updateExecutable = oldExe })
	updateExecutable = func() (string, error) { return exe, nil }
	a := n11B7AgentWithOps(nodeFileCommitOps())
	const payload = "staged-update-bytes"
	a.handle(&wa.Msg{T: "update_stage", ID: "b7-up-ok", Size: int64(len(payload)), SHA256: n1SHAStr(payload)})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK || filepath.Dir(fack.Path) != dir || fack.Path == exe {
		t.Fatalf("update_stage fack = %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-up-ok", D: n1B64(payload)})
	a.handle(&wa.Msg{T: "fend", ID: "b7-up-ok"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != int64(len(payload)) || fend.SHA256 != n1SHAStr(payload) {
		t.Fatalf("update_stage fend = %+v", fend)
	}
	if got := n1Read(t, exe); got != "EXE-OLD" {
		t.Fatalf("update_stage executed real upgrade/replaced exe: %q", got)
	}
	if got := n1Read(t, fack.Path); got != payload {
		t.Fatalf("staged update content = %q", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	// remove the staged temp explicitly; update_apply is intentionally not invoked.
	if err := os.Remove(fack.Path); err != nil {
		t.Fatalf("remove staged temp: %v", err)
	}
	n1WantFiles(t, dir, "contract-neighbor.txt", "lykod.exe")
}

// TestN11B7SameTargetDoubleWriteSerializes 两个独立上传尝试同一目标：第一个提交在
// Rename 处被阻塞时，第二个必须在共享按目标锁上等待，不能进入 Rename；第一个提交后
// 第二个按基线冲突失败，目标保持第一个结果，邻居字节不变。
func TestN11B7SameTargetDoubleWriteSerializes(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	n11B7WriteTarget(t, target, "OLD!")
	neighbor := n11B7Neighbor(t, dir)

	oldRename := renameFile
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	secondEntered := make(chan struct{})
	var secondOnce sync.Once
	var mu sync.Mutex
	renameCalls := 0
	renameFile = func(from, to string) error {
		mu.Lock()
		renameCalls++
		n := renameCalls
		mu.Unlock()
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
		} else {
			secondOnce.Do(func() { close(secondEntered) })
			<-releaseFirst
		}
		return oldRename(from, to)
	}
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseFirst) })
		renameFile = oldRename
	})

	a1 := n1Agent()
	a2 := n1Agent()
	secondVerified := make(chan struct{})
	var verifiedOnce sync.Once
	ops2 := nodeFileCommitOps()
	origVerify := ops2.Verify
	ops2.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
		sz, sha, err := origVerify(path, wantSize, wantSHA)
		verifiedOnce.Do(func() { close(secondVerified) })
		return sz, sha, err
	}
	a2.committer = wa.NewFileCommitter(ops2)

	n1PutStart(t, a1, &wa.Msg{T: "put", ID: "b7-dbl-1", Path: target, Size: 4, SHA256: n1SHAStr("AAAA")})
	a1.handle(&wa.Msg{T: "fchunk", ID: "b7-dbl-1", D: n1B64("AAAA")})
	n1PutStart(t, a2, &wa.Msg{T: "put", ID: "b7-dbl-2", Path: target, Size: 4, SHA256: n1SHAStr("BBBB")})
	a2.handle(&wa.Msg{T: "fchunk", ID: "b7-dbl-2", D: n1B64("BBBB")})

	done1 := make(chan struct{})
	go func() {
		a1.handle(&wa.Msg{T: "fend", ID: "b7-dbl-1"})
		close(done1)
	}()
	<-firstEntered
	done2 := make(chan struct{})
	go func() {
		a2.handle(&wa.Msg{T: "fend", ID: "b7-dbl-2"})
		close(done2)
	}()
	select {
	case <-secondEntered:
		t.Errorf("second commit entered Rename while first was blocked (per-target serialization missing)")
	case <-secondVerified:
		// 第二个提交已完成自身暂存校验，正在/即将在共享按目标锁上等待。
	}
	releaseOnce.Do(func() { close(releaseFirst) })
	<-done1
	<-done2

	rep1 := n1NextReply(t, a1)
	rep2 := n1NextReply(t, a2)
	if rep1.T != "fend" || !rep1.OK || rep1.Size != 4 || rep1.SHA256 != n1SHAStr("AAAA") {
		t.Fatalf("first commit fend = %+v", rep1)
	}
	if rep2.T != "err" || rep2.ID != "b7-dbl-2" || !strings.Contains(strings.ToLower(rep2.Msg), "target changed") {
		t.Fatalf("second commit must report conflict: %+v", rep2)
	}
	if got := n1Read(t, target); got != "AAAA" {
		t.Fatalf("target after double write = %q, want first committed AAAA", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	n1WantFiles(t, dir, "contract-neighbor.txt", "target.bin")
	mu.Lock()
	calls := renameCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("rename calls = %d, want exactly 1 successful commit", calls)
	}
}

// TestN11B7DisconnectCleanupDoesNotAbortCommittingUpload：fend 已把上传从 a.uploads 摘除并
// 进入提交（阻塞在 Rename）时，断线清理不得关闭/删除正在提交的暂存或目标。
func TestN11B7DisconnectCleanupDoesNotAbortCommittingUpload(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	n11B7WriteTarget(t, target, "OLD!")
	neighbor := n11B7Neighbor(t, dir)
	oldRename := renameFile
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	renameFile = func(from, to string) error {
		close(entered)
		<-release
		return oldRename(from, to)
	}
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		renameFile = oldRename
	})
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-committing", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-committing", D: n1B64("NEW")})
	done := make(chan struct{})
	go func() {
		a.handle(&wa.Msg{T: "fend", ID: "b7-committing"})
		close(done)
	}()
	<-entered
	// Upload is no longer in a.uploads: disconnect cleanup must not steal it.
	a.cleanupUploadsOnDisconnect()
	once.Do(func() { close(release) })
	<-done
	rep := n1NextReply(t, a)
	if rep.T != "fend" || rep.ID != "b7-committing" || !rep.OK || rep.Size != 3 || rep.SHA256 != n1SHAStr("NEW") {
		t.Fatalf("committing upload was disturbed by disconnect cleanup: %+v", rep)
	}
	if got := n1Read(t, target); got != "NEW" {
		t.Fatalf("target = %q, want NEW", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	n1WantFiles(t, dir, "contract-neighbor.txt", "target.bin")
}

// TestN11B7B0FixtureCloseErrorThroughCommit 使用 B0 n11 夹具（n11WrapUploadHandle/
// n11GatedUploadFile）注入 Close 错误，确认包装句柄经共享 FileCommit 提交仍生效。
func TestN11B7B0FixtureCloseErrorThroughCommit(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	n11B7WriteTarget(t, target, "OLD")
	neighbor := n11B7Neighbor(t, dir)
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-fixture", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	var gated *n11GatedUploadFile
	n11WrapUploadHandle(t, a, "b7-fixture", func(real uploadFile) uploadFile {
		gated = &n11GatedUploadFile{real: real}
		return gated
	})
	gated.SetCloseError(errors.New("n11 injected close failure"))
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-fixture", D: n1B64("NEW")})
	a.handle(&wa.Msg{T: "fend", ID: "b7-fixture"})
	m := n1ExpectErr(t, a, "b7-fixture")
	if !strings.Contains(strings.ToLower(m.Msg), "close") {
		t.Fatalf("close error from B0 fixture not propagated: %q", m.Msg)
	}
	if counts := gated.Counts(); counts.Writes == 0 || counts.Syncs == 0 || counts.Closes == 0 {
		t.Fatalf("B0 fixture counts = %+v, want nonzero writes/syncs/closes", counts)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("close failure replaced target: %q", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	n1WantFiles(t, dir, "contract-neighbor.txt", "target.bin")
}

// TestN11B7IdleCleanupReportsCleanupFailure：闲置回收经共享 FileCommit Abort 清理暂存；
// 注入 Remove 失败时错误回复必须带 cleanup 诊断（不静默），旧目标与邻居字节保持不变。
func TestN11B7IdleCleanupReportsCleanupFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	n11B7WriteTarget(t, target, "OLD")
	neighbor := n11B7Neighbor(t, dir)
	ops := wa.DefaultFileCommitOps()
	ops.Remove = func(path string) error { return errors.New("injected remove failure") }
	a := n11B7AgentWithOps(ops)
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "b7-idle", Path: target, Size: 3, SHA256: n1SHAStr("NEW")})
	a.handle(&wa.Msg{T: "fchunk", ID: "b7-idle", D: n1B64("NEW")})
	a.sweepIdleUploads(time.Now().Add(2*uploadIdleTimeout+time.Second), uploadIdleTimeout)
	m := n1ExpectErr(t, a, "b7-idle")
	low := strings.ToLower(m.Msg)
	if !strings.Contains(low, "idle") || !strings.Contains(low, "cleanup") {
		t.Fatalf("idle cleanup failure not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("idle cleanup replaced target: %q", got)
	}
	n11B7CheckNeighbor(t, neighbor)
	if files := n1ListFiles(t, dir); len(files) != 3 {
		t.Fatalf("cleanup-failure files = %v, want target+neighbor+left temp evidence", files)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("idle cleanup left %d uploads", n)
	}
}

// TestN11B7P2PPutSizeMismatchAndGzipSharedCommit 覆盖 P2P 非 gzip 实际落盘长度不足
// （size-mismatch）与 gzip 经共享 FileCommit scratch/目标暂存提交、写入故障清理。
func TestN11B7P2PPutSizeMismatchAndGzipSharedCommit(t *testing.T) {
	t.Run("non-gzip-size-mismatch", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "t.txt")
		n11B7WriteTarget(t, target, "old")
		neighbor := n11B7Neighbor(t, dir)
		a := n11B7AgentWithOps(wa.DefaultFileCommitOps())
		a.p2p = map[string]*p2pSess{"b7p": {}}
		recv := func(w io.WriterAt, base int64) (int64, error) {
			if _, err := w.WriteAt([]byte("abc"), base); err != nil {
				return 0, err
			}
			return 5, nil // declares 5 bytes but only 3 landed
		}
		a.p2pPut("b7p", p2pReq{op: "put", path: target, sha: n1SHAStr("abcde")}, a.p2p["b7p"], recv)
		term := n1P2PTerminal(t, n1P2PMessages(t, a))
		if term.Cmd != "err" || term.Msg != "size-mismatch" {
			t.Fatalf("short landed data = %+v, want size-mismatch", term)
		}
		if got := n1Read(t, target); got != "old" {
			t.Fatalf("size mismatch replaced target: %q", got)
		}
		n11B7CheckNeighbor(t, neighbor)
		n1WantFiles(t, dir, "contract-neighbor.txt", "t.txt")
	})

	t.Run("gzip-success", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "t.txt")
		n11B7WriteTarget(t, target, "old")
		neighbor := n11B7Neighbor(t, dir)
		plain := "gzip-content-through-shared-commit"
		gz := n1GzipBytes(t, []byte(plain))
		a := n11B7AgentWithOps(wa.DefaultFileCommitOps())
		a.p2p = map[string]*p2pSess{"b7p": {}}
		keep := a.p2pPut("b7p", p2pReq{op: "put", path: target, gzip: true, sha: n1SHAStr(plain)}, a.p2p["b7p"], n1Recv(string(gz), nil))
		term := n1P2PTerminal(t, n1P2PMessages(t, a))
		if !keep || term.Cmd != "done" || term.SHA256 != n1SHAStr(plain) || term.Size != int64(len(plain)) {
			t.Fatalf("gzip success = keep:%v term:%+v", keep, term)
		}
		if got := n1Read(t, target); got != plain {
			t.Fatalf("gzip target = %q, want plain", got)
		}
		n11B7CheckNeighbor(t, neighbor)
		n1WantFiles(t, dir, "contract-neighbor.txt", "t.txt")
	})

	t.Run("gzip-write-short-fault", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "t.txt")
		n11B7WriteTarget(t, target, "old")
		neighbor := n11B7Neighbor(t, dir)
		plain := "gzip-short-write"
		gz := n1GzipBytes(t, []byte(plain))
		ops := wa.DefaultFileCommitOps()
		ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
			if len(p) == 0 {
				return 0, nil
			}
			_, _ = h.Write(p[:len(p)-1])
			return len(p) - 1, nil // short write without error must be detected
		}
		a := n11B7AgentWithOps(ops)
		a.p2p = map[string]*p2pSess{"b7p": {}}
		a.p2pPut("b7p", p2pReq{op: "put", path: target, gzip: true, sha: n1SHAStr(plain)}, a.p2p["b7p"], n1Recv(string(gz), nil))
		term := n1P2PTerminal(t, n1P2PMessages(t, a))
		if term.Cmd != "err" || term.Msg != "gunzip-fail" {
			t.Fatalf("gzip short write = %+v, want gunzip-fail", term)
		}
		if got := n1Read(t, target); got != "old" {
			t.Fatalf("gzip short write replaced target: %q", got)
		}
		n11B7CheckNeighbor(t, neighbor)
		n1WantFiles(t, dir, "contract-neighbor.txt", "t.txt")
	})
}

// TestN11B7TarPutPerFileFaultsAndCleanupDiagnostics 覆盖逐文件 FileCommit 的写入短写、
// 提交期间目标被改（按文件冲突、不覆盖新版本、部分完成准确计数）与已提交后暂存清理
// 失败的上报（fend 仍为已提交事实，但 Msg 携带 cleanup 诊断）。
func TestN11B7TarPutPerFileFaultsAndCleanupDiagnostics(t *testing.T) {
	const neighborName = "contract-neighbor.txt"

	t.Run("per-file-short-write", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "dest")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		n11B7WriteTarget(t, filepath.Join(root, "a.txt"), "OLD-A")
		n11B7WriteTarget(t, filepath.Join(root, "b.txt"), "OLD-B")
		if err := os.WriteFile(filepath.Join(parent, neighborName), []byte(wa.FileCommitContractSentinel), 0o644); err != nil {
			t.Fatal(err)
		}
		stream := n1MakeTarStream(t, map[string]string{"a.txt": "NEW-A", "b.txt": "NEW-B"})
		ops := wa.DefaultFileCommitOps()
		ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
			if len(p) == 0 {
				return 0, nil
			}
			_, _ = h.Write(p[:len(p)-1])
			return len(p) - 1, nil
		}
		a := n11B7AgentWithOps(ops)
		a.handle(&wa.Msg{T: "tarput", ID: "b7-tar-w", Path: root, Size: int64(len(stream)), SHA256: n1SHA(stream)})
		if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
			t.Fatalf("unexpected tarput fack: %+v", fack)
		}
		n1SendChunks(a, "b7-tar-w", stream, 29)
		a.handle(&wa.Msg{T: "fend", ID: "b7-tar-w", Size: int64(len(stream)), SHA256: n1SHA(stream)})
		rep := n1NextReply(t, a)
		if rep.T != "err" || !strings.Contains(rep.Msg, "0 of 2") {
			t.Fatalf("short write during per-file commit = %+v", rep)
		}
		if got := n1Read(t, filepath.Join(root, "a.txt")); got != "OLD-A" {
			t.Fatalf("a.txt = %q, want OLD-A", got)
		}
		if got := n1Read(t, filepath.Join(root, "b.txt")); got != "OLD-B" {
			t.Fatalf("b.txt = %q, want OLD-B", got)
		}
		n1WantFiles(t, parent, neighborName, "dest/a.txt", "dest/b.txt")
	})

	t.Run("target-changed-during-commit", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "dest")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		n11B7WriteTarget(t, filepath.Join(root, "a.txt"), "OLD-A")
		n11B7WriteTarget(t, filepath.Join(root, "b.txt"), "OLD-B")
		if err := os.WriteFile(filepath.Join(parent, neighborName), []byte(wa.FileCommitContractSentinel), 0o644); err != nil {
			t.Fatal(err)
		}
		stream := n1MakeTarStream(t, map[string]string{"a.txt": "NEW-A", "b.txt": "NEW-B"})
		ops := wa.DefaultFileCommitOps()
		origWrite := ops.Write
		var once sync.Once
		ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
			once.Do(func() {
				// 第一个文件提交复制时，第三方把第二个目标改成同大小新内容。
				_ = os.WriteFile(filepath.Join(root, "b.txt"), []byte("MUT-B"), 0o644)
			})
			return origWrite(h, p)
		}
		a := n11B7AgentWithOps(ops)
		a.handle(&wa.Msg{T: "tarput", ID: "b7-tar-c", Path: root, Size: int64(len(stream)), SHA256: n1SHA(stream)})
		if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
			t.Fatalf("unexpected tarput fack: %+v", fack)
		}
		n1SendChunks(a, "b7-tar-c", stream, 29)
		a.handle(&wa.Msg{T: "fend", ID: "b7-tar-c", Size: int64(len(stream)), SHA256: n1SHA(stream)})
		rep := n1NextReply(t, a)
		if rep.T != "err" || !strings.Contains(rep.Msg, "1 of 2") || !strings.Contains(strings.ToLower(rep.Msg), "target changed") {
			t.Fatalf("target change during per-file commit = %+v", rep)
		}
		if got := n1Read(t, filepath.Join(root, "a.txt")); got != "NEW-A" {
			t.Fatalf("first file = %q, want NEW-A", got)
		}
		if got := n1Read(t, filepath.Join(root, "b.txt")); got != "MUT-B" {
			t.Fatalf("concurrently modified target was overwritten: %q", got)
		}
		n1WantFiles(t, parent, neighborName, "dest/a.txt", "dest/b.txt")
	})

	t.Run("committed-staging-cleanup-warning", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "dest")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		n11B7WriteTarget(t, filepath.Join(root, "a.txt"), "OLD-A")
		stream := n1MakeTarStream(t, map[string]string{"a.txt": "NEW-A"})
		ops := wa.DefaultFileCommitOps()
		ops.RemoveAll = func(path string) error { return errors.New("injected removeall failure") }
		a := n11B7AgentWithOps(ops)
		a.handle(&wa.Msg{T: "tarput", ID: "b7-tar-clean", Path: root, Size: int64(len(stream)), SHA256: n1SHA(stream)})
		if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
			t.Fatalf("unexpected tarput fack: %+v", fack)
		}
		n1SendChunks(a, "b7-tar-clean", stream, 17)
		a.handle(&wa.Msg{T: "fend", ID: "b7-tar-clean", Size: int64(len(stream)), SHA256: n1SHA(stream)})
		rep := n1NextReply(t, a)
		if rep.T != "fend" || !rep.OK || rep.Size != int64(len(stream)) || rep.SHA256 != n1SHA(stream) {
			t.Fatalf("committed tar fend must stay OK: %+v", rep)
		}
		if !strings.Contains(strings.ToLower(rep.Msg), "cleanup") {
			t.Fatalf("staging cleanup failure after commit not reported: %q", rep.Msg)
		}
		if got := n1Read(t, filepath.Join(root, "a.txt")); got != "NEW-A" {
			t.Fatalf("a.txt = %q, want NEW-A", got)
		}
		ents, rerr := os.ReadDir(parent)
		if rerr != nil {
			t.Fatal(rerr)
		}
		var leftStaging bool
		for _, e := range ents {
			if e.IsDir() && strings.HasPrefix(e.Name(), ".lykod-tar-") {
				leftStaging = true
			}
		}
		if !leftStaging {
			t.Fatalf("injected RemoveAll failure should leave staging dir as evidence: %v", ents)
		}
	})
}
