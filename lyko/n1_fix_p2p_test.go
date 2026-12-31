package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- F3 红灯复现：结果未知/校验失败/冲突绝不二次写入 ----------
//
// 以下用例在旧实现上失败：
//   - done 丢失后 stat 恰好等于期望：旧实现返回 committed；
//   - 写入后目标消失/仍像旧基线/仍不存在：旧实现回退 WSS 再次派发；
//   - 节点 sha-mismatch 等完整性失败：旧实现默认允许回退 WSS；
//   - 节点明确 target-changed 但事后内容等于期望：旧实现改判 committed；
//   - 未派发失败回退前未复核目标前置条件/源版本/连接。

func TestN1FixPutUnknownNeverReplays(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	expected := remoteSnapshot{Known: true, Exists: true, Size: size, SHA256: sum}
	old := n1OldSnapshot("old!!")
	for _, tc := range []struct {
		name       string
		snaps      []remoteSnapshot
		wantResult putResult
	}{
		// A 写后迟到提交与 B 写入相同内容对 stat 不可区分：即使现在等于期望也不得报成功。
		{"late-commit-stat-equals-expected", []remoteSnapshot{n1AbsentSnapshot(), expected}, putResultUnknown},
		// 原来存在如今消失：目标被非预期改动，冲突且不得重放。
		{"target-disappeared", []remoteSnapshot{old, n1AbsentSnapshot()}, putResultConflict},
		// 快照仍与旧基线相同不能证明旧写入者已停止：未知且不得换路。
		{"snapshot-unchanged", []remoteSnapshot{old, old}, putResultUnknown},
		// 目标一直不存在同样不能授权补写。
		{"absent-target-still-absent", []remoteSnapshot{n1AbsentSnapshot(), n1AbsentSnapshot()}, putResultUnknown},
		// 写前基线未知、事后等于期望：stat 不能独立证明本次提交。
		{"unknown-baseline-post-expected", []remoteSnapshot{{}, expected}, putResultUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{
				snaps:  tc.snaps,
				p2pErr: &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")},
			}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code == exitOK || res.OK {
				t.Fatalf("unknown write result must not report success: code=%d res=%+v", code, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("WSS must never be dispatched again after a possibly-delivered write (wss calls=%d)", rec.wssCalls)
			}
			if rec.p2pCalls != 1 {
				t.Fatalf("p2p calls = %d, want exactly 1", rec.p2pCalls)
			}
			if rec.snapCalls != 2 {
				t.Fatalf("snapshot calls = %d, want baseline + one read-only observation (2)", rec.snapCalls)
			}
		})
	}
}

func TestN1FixPutNodeIntegrityFailureNeverReplays(t *testing.T) {
	local, _, _ := n1LocalInput(t, "hello")
	for _, codeName := range []string{"sha-mismatch", "size-mismatch", "gunzip-fail", "hash-fail"} {
		t.Run(codeName, func(t *testing.T) {
			rec := &n1PutHookRecorder{
				snaps:  []remoteSnapshot{n1AbsentSnapshot()},
				p2pErr: &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: codeName, Err: errors.New(codeName)},
			}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code == exitOK || res.OK {
				t.Fatalf("integrity failure must not report success: code=%d res=%+v", code, res)
			}
			if res.Result != putResultNotCommitted {
				t.Fatalf("result = %q, want not-committed", res.Result)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("integrity failure must not trigger a second write path (wss calls=%d)", rec.wssCalls)
			}
			if rec.p2pCalls != 1 {
				t.Fatalf("p2p calls = %d, want 1", rec.p2pCalls)
			}
		})
	}
}

func TestN1FixPutExplicitConflictNotErasedByExpectedContent(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	rec := &n1PutHookRecorder{
		snaps: []remoteSnapshot{
			n1OldSnapshot("old!!"),
			{Known: true, Exists: true, Size: size, SHA256: sum},
		},
		p2pErr: &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "target-changed", Err: errors.New("target-changed")},
	}
	n1InstallPutHooks(t, rec)
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
	if code == exitOK || res.OK {
		t.Fatalf("explicit node conflict must not be turned into success by later content: code=%d res=%+v", code, res)
	}
	if res.Result != putResultConflict {
		t.Fatalf("result = %q, want conflict", res.Result)
	}
	if rec.wssCalls != 0 {
		t.Fatalf("WSS must not run after explicit conflict, wss calls=%d", rec.wssCalls)
	}
	if rec.snapCalls != 1 {
		t.Fatalf("explicit conflict must not be washed by an extra stat (snapshot calls=%d, want only the baseline)", rec.snapCalls)
	}
}

func TestN1FixPutFallbackRequiresPreconditionRecheck(t *testing.T) {
	old := n1OldSnapshot("old!!")
	changed := n1OldSnapshot("newdata")
	for _, tc := range []struct {
		name       string
		snaps      []remoteSnapshot
		p2pErr     error
		wantWSS    int
		wantOK     bool
		wantResult putResult
		wantSnaps  int
	}{
		{"not-sent-target-changed", []remoteSnapshot{old, changed},
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			0, false, putResultConflict, 2},
		{"not-sent-target-unchanged", []remoteSnapshot{old, old},
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			1, true, putResultCommitted, 2},
		{"node-transient-rejected-target-unchanged", []remoteSnapshot{old, old},
			&p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "cand-wait-timeout", Err: errors.New("cand-wait-timeout")},
			1, true, putResultCommitted, 2},
		{"not-sent-baseline-unknown", []remoteSnapshot{{}},
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			0, false, putResultNotCommitted, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, _, _ := n1LocalInput(t, "hello")
			rec := &n1PutHookRecorder{snaps: tc.snaps, p2pErr: tc.p2pErr}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if (code == exitOK) != tc.wantOK || res.OK != tc.wantOK {
				t.Fatalf("code=%d ok=%v, want ok=%v: %+v", code, res.OK, tc.wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if rec.wssCalls != tc.wantWSS {
				t.Fatalf("wss calls = %d, want %d", rec.wssCalls, tc.wantWSS)
			}
			if rec.p2pCalls != 1 {
				t.Fatalf("p2p calls = %d, want 1", rec.p2pCalls)
			}
			if rec.snapCalls != tc.wantSnaps {
				t.Fatalf("snapshot calls = %d, want %d (baseline + pre-fallback recheck)", rec.snapCalls, tc.wantSnaps)
			}
		})
	}
}

func TestN1FixPutFallbackRequiresUnchangedSourceAndLink(t *testing.T) {
	old := n1OldSnapshot("old!!")

	t.Run("source-changed-during-attempt", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "hello")
		oldP2P, oldSnap, oldWSS := putP2PFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() { putP2PFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldSnap, oldWSS })
		snaps := []remoteSnapshot{old, old}
		snapIdx := 0
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			i := snapIdx
			snapIdx++
			if i >= len(snaps) {
				i = len(snaps) - 1
			}
			return snaps[i]
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			// Same-size source edit while the first attempt is running.
			if err := os.WriteFile(localPath, []byte("HELLO"), 0644); err != nil {
				t.Errorf("rewrite source: %v", err)
			}
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		}
		wssCalls := 0
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls++
			res.OK = true
			res.Mode = "wss-relay"
			res.Result = putResultCommitted
			return res, exitOK
		}
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
		if code == exitOK || res.OK {
			t.Fatalf("source changed before fallback must stop: code=%d res=%+v", code, res)
		}
		if res.Result != putResultNotCommitted {
			t.Fatalf("result = %q, want not-committed", res.Result)
		}
		if wssCalls != 0 {
			t.Fatalf("WSS must not run after the bound source version changed (calls=%d)", wssCalls)
		}
	})

	t.Run("connection-closed-during-attempt", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "hello")
		rec := &n1PutHookRecorder{
			snaps:  []remoteSnapshot{old, old},
			p2pErr: &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
		}
		n1InstallPutHooks(t, rec)
		doneCh := make(chan struct{})
		close(doneCh)
		c := &ctl{doneCh: doneCh, routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
		if code == exitOK || res.OK {
			t.Fatalf("closed connection must stop fallback: code=%d res=%+v", code, res)
		}
		if res.Result != putResultNotCommitted {
			t.Fatalf("result = %q, want not-committed", res.Result)
		}
		if rec.wssCalls != 0 {
			t.Fatalf("WSS must not run after the connection changed/closed (calls=%d)", rec.wssCalls)
		}
	})
}

func TestN1FixCompressedPutPreservesExistingSibling(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	sibling := src + ".tx.gz"
	const sourceBytes = "source bytes that must stay intact"
	const siblingBytes = "pre-existing unrelated file named payload.bin.tx.gz"
	if err := os.WriteFile(src, []byte(sourceBytes), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte(siblingBytes), 0644); err != nil {
		t.Fatal(err)
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	if _, err := c.p2pPutFile("agent-1", "C:\\remote\\payload.bin", src, 0, true, 100*time.Millisecond, nil); err == nil {
		t.Fatal("compressed put without a connection must fail")
	}
	if b, err := os.ReadFile(sibling); err != nil || string(b) != siblingBytes {
		t.Fatalf("pre-existing sibling was modified or removed: content=%q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != sourceBytes {
		t.Fatalf("source changed during compressed put: content=%q err=%v", string(b), err)
	}
	if names := n1DirNames(t, dir); len(names) != 2 || !names["payload.bin"] || !names["payload.bin.tx.gz"] {
		t.Fatalf("directory contents changed: %v", names)
	}
}

func TestN1FixCompressedPutParallelKeepsSibling(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	sibling := src + ".tx.gz"
	if err := os.WriteFile(src, []byte(strings.Repeat("payload-bytes-", 1024)), 0644); err != nil {
		t.Fatal(err)
	}
	const siblingBytes = "concurrent-sibling-sentinel"
	if err := os.WriteFile(sibling, []byte(siblingBytes), 0644); err != nil {
		t.Fatal(err)
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.p2pPutFile("agent-1", "C:\\remote\\payload.bin", src, 0, true, 100*time.Millisecond, nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("compressed put without a connection must fail")
		}
	}
	if b, err := os.ReadFile(sibling); err != nil || string(b) != siblingBytes {
		t.Fatalf("concurrent compressed puts modified/removed pre-existing sibling: content=%q err=%v", string(b), err)
	}
	if names := n1DirNames(t, dir); len(names) != 2 || !names["payload.bin"] || !names["payload.bin.tx.gz"] {
		t.Fatalf("directory contents changed after parallel compressed puts: %v", names)
	}
}

// ---------- 真实 ctl 发送/接收路径上的 WSS fend 超时 ----------

func n1FixNewFakeCtl(t *testing.T) (*ctl, <-chan wa.Msg) {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	connCh := make(chan *websocket.Conn, 1)
	sent := make(chan wa.Msg, 256)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connCh <- sc
		for {
			_, data, err := sc.ReadMessage()
			if err != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			sent <- *m
		}
	}))
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	cc, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		srv.Close()
		t.Fatalf("dial fake hub: %v", err)
	}
	var sc *websocket.Conn
	select {
	case sc = <-connCh:
	case <-time.After(2 * time.Second):
		_ = cc.Close()
		srv.Close()
		t.Fatal("fake hub server websocket not established")
	}
	c := &ctl{
		conn:   cc,
		msgCh:  make(chan wa.Msg, 16),
		agCh:   make(chan wa.Msg, 4),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		tag:    "fix",
		paths:  map[string]string{},
		files:  map[string]*os.File{},
	}
	t.Cleanup(func() {
		_ = cc.Close()
		_ = sc.Close()
		srv.Close()
	})
	return c, sent
}

func TestN1FixWSSFendTimeoutNotWashedByStat(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	oldSnap := putSnapshotRemoteHook
	t.Cleanup(func() { putSnapshotRemoteHook = oldSnap })
	snaps := []remoteSnapshot{
		n1AbsentSnapshot(),
		{Known: true, Exists: true, Size: size, SHA256: sum},
		{Known: true, Exists: true, Size: size, SHA256: sum},
	}
	snapIdx := 0
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		i := snapIdx
		snapIdx++
		if i >= len(snaps) {
			i = len(snaps) - 1
		}
		return snaps[i]
	}
	c, sent := n1FixNewFakeCtl(t)
	type call struct {
		res  *fileOut
		code int
	}
	done := make(chan call, 1)
	go func() {
		res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, 400*time.Millisecond, xferOpts{Path: pathPolicy{RelayOnly: true}})
		done <- call{res, code}
	}()
	putCalls, fendCalls := 0, 0
	var got call
	waiting := true
	for waiting {
		select {
		case m := <-sent:
			switch m.T {
			case "put":
				putCalls++
				c.routeMsg(wa.Msg{T: "fack", ID: m.ID, OK: true, Offset: 0})
			case "fend":
				fendCalls++
				// Deliberately do not reply: the fend receipt is lost.
			case "stat":
				c.routeMsg(wa.Msg{T: "stat", ID: m.ID, OK: true, Size: size, SHA256: sum})
			}
		case got = <-done:
			waiting = false
		}
	}
	if got.code == exitOK || got.res.OK {
		t.Fatalf("WSS fend timeout must not be washed into success by a later stat: code=%d res=%+v", got.code, got.res)
	}
	if got.res.Result != putResultUnknown {
		t.Fatalf("result = %q, want unknown", got.res.Result)
	}
	if !strings.Contains(strings.ToLower(got.res.Error), "unknown") {
		t.Fatalf("error should explain unknown result: %q", got.res.Error)
	}
	if putCalls != 1 || fendCalls != 1 {
		t.Fatalf("business dispatches = put:%d fend:%d, want exactly 1/1", putCalls, fendCalls)
	}
}

// ---------- F3：WSS 写入回执判定（真实 ctl 收发路径 + 可编排节点脚本） ----------

type n1WSSPutScript struct {
	fack       *wa.Msg // nil => default fack OK Offset=0
	fackErr    string  // non-empty => reply err with this text
	silentFack bool    // do not reply to put (fack receipt lost)
	fend       *wa.Msg // nil => default fend built from received chunks
	fendErr    string  // non-empty => reply err with this text
	silentFend bool    // do not reply to fend (receipt lost)
}

type n1WSSPutStats struct {
	putCalls, chunkCalls, fendCalls, statCalls, snapCalls int
}

// n1RunWSSPut 驱动真实 putJSON → putWSS → c.send/waitMsg 路径（禁 P2P，WSS 为唯一
// 路径），由脚本化的假节点按 facks/fend 回执或沉默模拟；断言用的计数全部来自
// 实际发出的业务帧与只读 stat 调用，不依赖 sleep 猜测。
func n1RunWSSPut(t *testing.T, local string, opts xferOpts, timeout time.Duration, snaps []remoteSnapshot, script n1WSSPutScript, disableP2P bool) (*fileOut, int, n1WSSPutStats) {
	t.Helper()
	oldSnap := putSnapshotRemoteHook
	oldP2P, oldWSS := putP2PFileHook, putWSSHook
	t.Cleanup(func() {
		putSnapshotRemoteHook = oldSnap
		putP2PFileHook, putWSSHook = oldP2P, oldWSS
	})
	if disableP2P {
		opts.Path = pathPolicy{RelayOnly: true}
	}
	var snapCalls atomic.Int64
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		i := int(snapCalls.Add(1)) - 1
		if i >= len(snaps) {
			i = len(snaps) - 1
		}
		if i < 0 {
			return remoteSnapshot{}
		}
		return snaps[i]
	}
	content, rerr := os.ReadFile(local)
	if rerr != nil {
		t.Fatalf("read local: %v", rerr)
	}
	localSum := sha256.Sum256(content)
	localSize := int64(len(content))
	localSHA := hex.EncodeToString(localSum[:])

	c, sent := n1FixNewFakeCtl(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	var stats n1WSSPutStats
	go func() {
		defer close(done)
		var received []byte
		for {
			select {
			case <-stop:
				return
			case m := <-sent:
				switch m.T {
				case "put":
					stats.putCalls++
					if script.silentFack {
						continue
					}
					if script.fackErr != "" {
						c.routeMsg(wa.Msg{T: "err", ID: m.ID, Msg: script.fackErr})
						continue
					}
					resp := wa.Msg{T: "fack", ID: m.ID, OK: true, Offset: 0}
					if script.fack != nil {
						resp = *script.fack
						resp.ID = m.ID
					}
					c.routeMsg(resp)
				case "fchunk":
					stats.chunkCalls++
					if b, derr := base64.StdEncoding.DecodeString(m.D); derr == nil {
						received = append(received, b...)
					}
				case "fend":
					stats.fendCalls++
					if script.silentFend {
						continue
					}
					if script.fendErr != "" {
						c.routeMsg(wa.Msg{T: "err", ID: m.ID, Msg: script.fendErr})
						continue
					}
					resp := wa.Msg{T: "fend", ID: m.ID}
					if script.fend != nil {
						resp = *script.fend
						resp.ID = m.ID
					} else {
						sum := sha256.Sum256(received)
						resp.OK = true
						resp.Size = int64(len(received))
						resp.SHA256 = hex.EncodeToString(sum[:])
					}
					c.routeMsg(resp)
				case "stat":
					// 新实现不应通过线上 stat 洗回执；若出现则给出与期望一致的对抗性回复。
					stats.statCalls++
					c.routeMsg(wa.Msg{T: "stat", ID: m.ID, OK: true, Size: localSize, SHA256: localSHA})
				}
			}
		}
	}()
	res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, timeout, opts)
	close(stop)
	<-done
	stats.snapCalls = int(snapCalls.Load())
	return res, code, stats
}

func TestN1FixWSSPutReceiptRules(t *testing.T) {
	content := "hello wss receipt"
	sum := n1SHA(content)
	size := int64(len(content))
	absent := n1AbsentSnapshot()
	expected := remoteSnapshot{Known: true, Exists: true, Size: size, SHA256: sum}
	old := n1OldSnapshot("old-content")
	const resumeContent = "ABCDEF"
	fullResumeSHA := n1SHA(resumeContent)

	for _, tc := range []struct {
		name       string
		localText  string
		opts       xferOpts
		snaps      []remoteSnapshot
		script     n1WSSPutScript
		wantOK     bool
		wantResult putResult
		wantErrSub string
		wantPut    int
		wantChunks int
		wantFend   int
		wantSnaps  int
	}{
		{
			name: "matched-fend-receipt-committed", localText: content,
			snaps:  []remoteSnapshot{absent},
			script: n1WSSPutScript{},
			wantOK: true, wantResult: putResultCommitted,
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "empty-file-committed", localText: "",
			snaps:  []remoteSnapshot{absent},
			script: n1WSSPutScript{},
			wantOK: true, wantResult: putResultCommitted,
			wantPut: 1, wantChunks: 0, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-ok-false-with-correct-digest", localText: content,
			snaps:      []remoteSnapshot{absent, expected, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: false, Size: size, SHA256: sum}},
			wantResult: putResultNotCommitted, wantErrSub: "OK=false",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-ok-true-wrong-digest", localText: content,
			snaps:      []remoteSnapshot{absent, expected, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size, SHA256: n1SHA("different")}},
			wantResult: putResultUnknown, wantErrSub: "sha256 mismatch",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-ok-true-wrong-size", localText: content,
			snaps:      []remoteSnapshot{absent, expected, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size + 1, SHA256: sum}},
			wantResult: putResultUnknown, wantErrSub: "size mismatch",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-node-err-sha-mismatch", localText: content,
			snaps:      []remoteSnapshot{absent, expected, expected},
			script:     n1WSSPutScript{fendErr: "sha256 mismatch: expected abc, got def"},
			wantResult: putResultNotCommitted, wantErrSub: "sha256 mismatch",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-node-err-target-changed-stat-expected", localText: content,
			snaps:      []remoteSnapshot{old, expected, expected},
			script:     n1WSSPutScript{fendErr: "target changed during upload; refusing to overwrite"},
			wantResult: putResultConflict, wantErrSub: "target changed",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-hub-route-error-after-send", localText: content,
			snaps:      []remoteSnapshot{old, expected, expected},
			script:     n1WSSPutScript{fendErr: "no active session for request id"},
			wantResult: putResultUnknown, wantErrSub: "hub route error",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
		},
		{
			// B5：单一绝对预算下，fend 等待耗尽预算后不得再发起任何 observe/stat；
			// 无肯定回执 → unknown（不是 committed，也不重发）。
			name: "fend-receipt-lost-timeout", localText: content,
			snaps:      []remoteSnapshot{old, expected, expected},
			script:     n1WSSPutScript{silentFend: true},
			wantResult: putResultUnknown, wantErrSub: "unknown",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fend-receipt-lost-snapshot-unchanged", localText: content,
			snaps:      []remoteSnapshot{old, old, old},
			script:     n1WSSPutScript{silentFend: true},
			wantResult: putResultUnknown, wantErrSub: "unknown",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			// 预算耗尽后即使目标在等待期间被删除也不能补发 stat：没有预算内观察时
			// 结论保持 unknown，绝不二次写入。
			name: "fend-receipt-lost-budget-exhausted-no-stat", localText: content,
			snaps:      []remoteSnapshot{old, n1AbsentSnapshot(), expected},
			script:     n1WSSPutScript{silentFend: true},
			wantResult: putResultUnknown, wantErrSub: "unknown",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "legacy-fend-missing-digest-stat-confirms", localText: content,
			snaps:  []remoteSnapshot{absent, expected},
			script: n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size}},
			wantOK: true, wantResult: putResultCommitted,
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
		},
		{
			name: "legacy-fend-missing-digest-stat-mismatch", localText: content,
			snaps:      []remoteSnapshot{absent, old},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size}},
			wantResult: putResultUnknown, wantErrSub: "legacy",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
		},
		{
			name: "legacy-fend-ok-false-not-washed", localText: content,
			snaps:      []remoteSnapshot{absent, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: false, Size: size}},
			wantResult: putResultNotCommitted, wantErrSub: "OK=false",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "fack-ok-false", localText: content,
			snaps:      []remoteSnapshot{absent, expected},
			script:     n1WSSPutScript{fack: &wa.Msg{T: "fack", OK: false}},
			wantResult: putResultNotCommitted, wantErrSub: "fack OK=false",
			wantPut: 1, wantChunks: 0, wantFend: 0, wantSnaps: 1,
		},
		{
			name: "fack-err-target-is-dir", localText: content,
			snaps:      []remoteSnapshot{absent, expected},
			script:     n1WSSPutScript{fackErr: "target is a directory"},
			wantResult: putResultConflict, wantErrSub: "target is a directory",
			wantPut: 1, wantChunks: 0, wantFend: 0, wantSnaps: 1,
		},
		{
			name: "fack-err-agent-offline", localText: content,
			snaps:      []remoteSnapshot{absent, expected},
			script:     n1WSSPutScript{fackErr: "agent offline"},
			wantResult: putResultNotCommitted, wantErrSub: "agent offline",
			wantPut: 1, wantChunks: 0, wantFend: 0, wantSnaps: 1,
		},
		{
			name: "fack-receipt-lost-timeout", localText: content,
			snaps:      []remoteSnapshot{absent, expected},
			script:     n1WSSPutScript{silentFack: true},
			wantResult: putResultUnknown, wantErrSub: "unknown",
			wantPut: 1, wantChunks: 0, wantFend: 0, wantSnaps: 1,
		},
		{
			name: "resume-valid-prefix-committed", localText: resumeContent, opts: xferOpts{Resume: true},
			snaps: []remoteSnapshot{{Known: true, Exists: true, Size: 3, SHA256: n1SHA("ABC")}},
			script: n1WSSPutScript{
				fack: &wa.Msg{T: "fack", OK: true, Offset: 3, SHA256: n1SHA("ABC")},
				fend: &wa.Msg{T: "fend", OK: true, Size: int64(len(resumeContent)), SHA256: fullResumeSHA},
			},
			wantOK: true, wantResult: putResultCommitted,
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "resume-prefix-mismatch-stops-before-data", localText: resumeContent, opts: xferOpts{Resume: true},
			snaps: []remoteSnapshot{{Known: true, Exists: true, Size: 3, SHA256: n1SHA("XYZ")}},
			script: n1WSSPutScript{
				fack: &wa.Msg{T: "fack", OK: true, Offset: 3, SHA256: n1SHA("XYZ")},
			},
			// fack 已接受但本地拒绝发送数据；此后不会发送结束帧 fend，节点无法提交。
			wantResult: putResultNotCommitted, wantErrSub: "prefix",
			wantPut: 1, wantChunks: 0, wantFend: 0, wantSnaps: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := filepath.Join(t.TempDir(), "input.bin")
			if err := os.WriteFile(local, []byte(tc.localText), 0644); err != nil {
				t.Fatal(err)
			}
			res, code, stats := n1RunWSSPut(t, local, tc.opts, 250*time.Millisecond, tc.snaps, tc.script, true)
			if (code == exitOK) != tc.wantOK || res.OK != tc.wantOK {
				t.Fatalf("code=%d ok=%v, want ok=%v: %+v", code, res.OK, tc.wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if tc.wantErrSub != "" && !strings.Contains(strings.ToLower(res.Error), strings.ToLower(tc.wantErrSub)) {
				t.Fatalf("error %q should contain %q", res.Error, tc.wantErrSub)
			}
			if stats.putCalls != tc.wantPut || stats.chunkCalls != tc.wantChunks || stats.fendCalls != tc.wantFend {
				t.Fatalf("business dispatches put/chunk/fend = %d/%d/%d, want %d/%d/%d",
					stats.putCalls, stats.chunkCalls, stats.fendCalls, tc.wantPut, tc.wantChunks, tc.wantFend)
			}
			if stats.statCalls != 0 {
				t.Fatalf("WSS put must never use a wire stat to verify/override receipts: stat messages=%d", stats.statCalls)
			}
			if stats.snapCalls != tc.wantSnaps {
				t.Fatalf("snapshot hook calls = %d, want %d", stats.snapCalls, tc.wantSnaps)
			}
			if tc.name == "legacy-fend-missing-digest-stat-confirms" && !strings.Contains(res.P2PNote, "legacy") {
				t.Fatalf("legacy compatibility success should be explained in note: %q", res.P2PNote)
			}
		})
	}
}

// ---------- 纯决策层规则 ----------

func TestN1FixDecidePutRules(t *testing.T) {
	old := n1OldSnapshot("old!!")
	plan := putPlan{
		sourceSize: 5,
		sourceSHA:  n1SHA("hello"),
		baseline:   old,
		nextPath:   writePathWSS,
		tried:      map[writePath]bool{writePathP2P: true},
	}
	fullBudget := retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true}
	committedFacts := attemptFacts{
		delivery: deliverySent,
		receipt:  receiptCommitted,
		writer:   writerStopped,
		failure:  failureNone,
	}
	rejectedNetworkStopped := attemptFacts{
		delivery:    deliverySent,
		receipt:     receiptRejected,
		writer:      writerStopped,
		failure:     failureNetwork,
		observation: targetSameBaseline,
	}
	notSentNetwork := attemptFacts{
		delivery:    deliveryNotSent,
		receipt:     receiptNone,
		writer:      writerNotStarted,
		failure:     failureNetwork,
		observation: targetSameBaseline,
	}

	assertNext := func(name string, got putDecision, wantConclusion putResult, wantNext writePath) {
		t.Helper()
		if got.conclusion != wantConclusion || got.nextPath != wantNext {
			t.Fatalf("%s: decision={%s next=%q reason=%q}, want conclusion=%s next=%q",
				name, got.conclusion, got.nextPath, got.reason, wantConclusion, wantNext)
		}
	}

	// 只有匹配的肯定终态才是 committed。
	assertNext("matched-commit", decidePut(plan, committedFacts, retryBudget{}), putResultCommitted, "")
	assertNext("commit-without-sent-delivery", decidePut(plan, attemptFacts{
		delivery: deliveryNotSent, receipt: receiptCommitted, writer: writerStopped,
	}, fullBudget), putResultUnknown, "")
	assertNext("commit-with-integrity-failure", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped, failure: failureIntegrity,
	}, fullBudget), putResultUnknown, "")

	// 明确冲突优先，即使观察到的内容等于期望/有肯定回执也不能抹掉。
	assertNext("explicit-conflict-vs-expected", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: failureConflict,
		observation: targetExpected, explicitConflict: true,
	}, fullBudget), putResultConflict, "")
	assertNext("explicit-conflict-vs-positive-receipt", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped, failure: failureNone, explicitConflict: true,
	}, fullBudget), putResultUnknown, "")
	assertNext("contradictory-receipt", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity,
		observation: targetExpected,
	}, fullBudget), putResultUnknown, "")
	assertNext("observation-changed", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork,
		observation: targetChanged,
	}, fullBudget), putResultConflict, "")

	// 进入写调用后回执丢失/写者可能活跃：即使目标仍同基线、仍不存在或等于期望也绝不换路。
	for _, obs := range []putObservation{targetSameBaseline, targetExpected, targetUnknown} {
		assertNext("unknown-receipt-no-retry", decidePut(plan, attemptFacts{
			delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork,
			observation: obs,
		}, fullBudget), putResultUnknown, "")
	}
	assertNext("rejected-but-writer-may-still-be-active", decidePut(plan, attemptFacts{
		delivery: deliverySent, receipt: receiptRejected, writer: writerMaybeActive, failure: failureNetwork,
		observation: targetSameBaseline,
	}, fullBudget), putResultUnknown, "")
	assertNext("uncertain-delivery-without-rejection", decidePut(plan, attemptFacts{
		delivery: deliveryUncertain, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork,
		observation: targetSameBaseline,
	}, fullBudget), putResultUnknown, "")

	// 合法换路正例：确定未派发或明确未提交且写者已停止 + 瞬时网络 + 全部条件成立。
	assertNext("not-sent-network-allow-one-switch", decidePut(plan, notSentNetwork, fullBudget), putResultNotCommitted, writePathWSS)
	assertNext("rejected-network-stopped-allow-one-switch", decidePut(plan, rejectedNetworkStopped, fullBudget), putResultNotCommitted, writePathWSS)

	// 每个换路条件缺失都必须否决换路。
	noBudget := fullBudget
	noBudget.Remaining = 0
	assertNext("budget-exhausted", decidePut(plan, rejectedNetworkStopped, noBudget), putResultNotCommitted, "")
	changedSource := fullBudget
	changedSource.SourceUnchanged = false
	assertNext("source-changed", decidePut(plan, rejectedNetworkStopped, changedSource), putResultNotCommitted, "")
	changedLink := fullBudget
	changedLink.LinkUnchanged = false
	assertNext("link-changed", decidePut(plan, rejectedNetworkStopped, changedLink), putResultNotCommitted, "")
	noApproval := fullBudget
	noApproval.ApprovalOK = false
	assertNext("approval-invalid", decidePut(plan, rejectedNetworkStopped, noApproval), putResultNotCommitted, "")
	triedPlan := plan
	triedPlan.tried = map[writePath]bool{writePathP2P: true, writePathWSS: true}
	assertNext("next-path-already-tried", decidePut(triedPlan, rejectedNetworkStopped, fullBudget), putResultNotCommitted, "")
	noNextPlan := plan
	noNextPlan.nextPath = ""
	assertNext("no-next-path", decidePut(noNextPlan, rejectedNetworkStopped, fullBudget), putResultNotCommitted, "")
	wrongObservation := rejectedNetworkStopped
	wrongObservation.observation = targetUnknown
	assertNext("precondition-unconfirmed", decidePut(plan, wrongObservation, fullBudget), putResultNotCommitted, "")
	expectedObservation := rejectedNetworkStopped
	expectedObservation.observation = targetExpected
	assertNext("target-changed-to-expected-by-other", decidePut(plan, expectedObservation, fullBudget), putResultConflict, "")
	changedObservation := rejectedNetworkStopped
	changedObservation.observation = targetChanged
	assertNext("target-changed", decidePut(plan, changedObservation, fullBudget), putResultConflict, "")
	noFailure := rejectedNetworkStopped
	noFailure.failure = failureNone
	assertNext("not-a-network-failure", decidePut(plan, noFailure, fullBudget), putResultNotCommitted, "")
	// 确定未派发但本地/协议/完整性/身份/权限/证书/取消失败：一律停止，不回退。
	for _, f := range []putFailure{
		failureIntegrity, failurePermission, failureIdentity, failureCertificate,
		failureProtocol, failureLocal, failureCancel, failureConflict,
	} {
		failed := notSentNetwork
		failed.failure = f
		assertNext("non-retryable-"+failureLabel(f), decidePut(plan, failed, fullBudget), putResultNotCommitted, "")
	}
	// 协议上不可能提交（如 WSS 在发送结束帧前停止）：属于未提交，但本地/协议
	// 失败仍直接停止，不得回退。
	for _, f := range []putFailure{failureLocal, failureProtocol, failureIntegrity} {
		impossible := attemptFacts{
			delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive,
			failure: f, commitImpossible: true,
		}
		assertNext("commit-impossible-"+failureLabel(f), decidePut(plan, impossible, fullBudget), putResultNotCommitted, "")
	}
}

func TestN1FixPutLocalAndProtocolFailuresNeverReplay(t *testing.T) {
	local, _, _ := n1LocalInput(t, "hello")
	for _, tc := range []struct {
		name string
		pe   *p2pError
		want putResult
	}{
		{"local-read", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "local-read", Kind: failureLocal, Err: errors.New("read local")}, putResultNotCommitted},
		{"local-compress", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "local-compress", Kind: failureLocal, Err: errors.New("compress")}, putResultNotCommitted},
		{"bad-offset-protocol", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "bad-offset", Kind: failureProtocol, Err: errors.New("bad offset")}, putResultNotCommitted},
		{"identity", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "auth", Kind: failureIdentity, Err: errors.New("identity")}, putResultNotCommitted},
		{"permission", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "denied", Kind: failurePermission, Err: errors.New("denied")}, putResultNotCommitted},
		{"certificate", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "cert", Kind: failureCertificate, Err: errors.New("certificate")}, putResultNotCommitted},
		{"cancel", &p2pError{Op: "put", State: p2pStateNotStarted, Code: "cancel", Kind: failureCancel, Err: errors.New("canceled")}, putResultNotCommitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{snaps: []remoteSnapshot{n1OldSnapshot("old!!"), n1OldSnapshot("old!!")}, p2pErr: tc.pe}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code == exitOK || res.OK {
				t.Fatalf("failure must not report success: code=%d res=%+v", code, res)
			}
			if res.Result != tc.want {
				t.Fatalf("result = %q, want %q", res.Result, tc.want)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("non-retryable failure must not switch to WSS (calls=%d)", rec.wssCalls)
			}
			if rec.snapCalls != 1 {
				t.Fatalf("non-retryable failure must not trigger extra observations (snapCalls=%d)", rec.snapCalls)
			}
		})
	}
}

// 端到端正例：P2P 在发送 init 之前就因本地建链失败（确定未派发 + 瞬时网络），
// 目标前置条件经一次只读复核仍与基线相同，源版本未变 → 唯一一次换到真实
// putWSS 路径并收到匹配 fend 回执 → committed；WSS 只派发一次。
func TestN1FixPutFallbackToWSSEndToEnd(t *testing.T) {
	content := "fallback success content"
	sum := n1SHA(content)
	old := n1OldSnapshot("old!!")
	local := filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(local, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	oldP2P := putP2PFileHook
	t.Cleanup(func() { putP2PFileHook = oldP2P })
	var p2pCalls atomic.Int64
	putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		p2pCalls.Add(1)
		return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
	}
	res, code, stats := n1RunWSSPut(t, local, xferOpts{}, 250*time.Millisecond,
		[]remoteSnapshot{old, old, old}, n1WSSPutScript{}, false)
	if code != exitOK || !res.OK || res.Result != putResultCommitted {
		t.Fatalf("safe fallback must commit: code=%d res=%+v", code, res)
	}
	if res.Mode != "wss-relay" || res.Size != int64(len(content)) || res.SHA256 != sum {
		t.Fatalf("unexpected fallback result: %+v", res)
	}
	if p2pCalls.Load() != 1 {
		t.Fatalf("p2p attempts = %d, want 1", p2pCalls.Load())
	}
	if stats.putCalls != 1 || stats.fendCalls != 1 || stats.chunkCalls < 1 {
		t.Fatalf("WSS dispatches put/chunk/fend = %d/%d/%d, want 1/>=1/1", stats.putCalls, stats.chunkCalls, stats.fendCalls)
	}
	if stats.statCalls != 0 {
		t.Fatalf("fallback must not use wire stat verification: stat messages=%d", stats.statCalls)
	}
	if stats.snapCalls != 2 {
		t.Fatalf("snapshot hook calls = %d, want baseline + pre-fallback recheck (2)", stats.snapCalls)
	}
}

func TestN1FixPutSuccessRequiresMatchedReceipt(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")

	t.Run("matched-p2p-receipt", func(t *testing.T) {
		rec := &n1PutHookRecorder{
			snaps:  []remoteSnapshot{n1AbsentSnapshot()},
			p2pRes: p2pRes{SHA256: sum, Size: size, Mode: "direct"},
		}
		n1InstallPutHooks(t, rec)
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
		if code != exitOK || !res.OK || res.Result != putResultCommitted {
			t.Fatalf("matched p2p receipt must commit: code=%d res=%+v", code, res)
		}
		if res.Mode != "direct" || !res.Direct || res.Size != size || res.SHA256 != sum {
			t.Fatalf("unexpected success fields: %+v", res)
		}
		if rec.wssCalls != 0 || rec.p2pCalls != 1 || rec.snapCalls != 1 {
			t.Fatalf("wss/p2p/snap calls = %d/%d/%d, want 0/1/1", rec.wssCalls, rec.p2pCalls, rec.snapCalls)
		}
	})

	for _, tc := range []struct {
		name string
		res  p2pRes
	}{
		{"p2p-success-wrong-size", p2pRes{SHA256: sum, Size: size + 1, Mode: "direct"}},
		{"p2p-success-wrong-sha", p2pRes{SHA256: n1SHA("other"), Size: size, Mode: "direct"}},
		{"p2p-success-missing-sha", p2pRes{SHA256: "", Size: size, Mode: "direct"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{snaps: []remoteSnapshot{n1AbsentSnapshot()}, p2pRes: tc.res}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code == exitOK || res.OK {
				t.Fatalf("unmatched adapter success must not commit: code=%d res=%+v", code, res)
			}
			if res.Result != putResultUnknown {
				t.Fatalf("result = %q, want unknown", res.Result)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("contradictory completion evidence must not switch paths (wss calls=%d)", rec.wssCalls)
			}
		})
	}
}

// ---------- P2P 已发送 init 后的失败分类（真实 p2pRun 路径） ----------

func TestN1FixP2PRunPostInitClassification(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inject    func(t *testing.T, c *ctl, init wa.Msg)
		wantState p2pCommitState
		wantCode  string
		wantNext  writePath
	}{
		{
			name: "local-connection-closed-after-init",
			inject: func(t *testing.T, c *ctl, init wa.Msg) {
				// init 已携带 put 操作发出；本地 Close 不能证明远端写者未开始/已停止。
				close(c.doneCh)
			},
			wantState: p2pStateUnknown,
			wantNext:  "",
		},
		{
			name: "node-explicit-reject-after-init",
			inject: func(t *testing.T, c *ctl, init wa.Msg) {
				c.routeMsg(wa.Msg{T: "p2p", ID: init.ID, Cmd: "err", Msg: "cand-wait-timeout"})
			},
			wantState: p2pStateFailed,
			wantCode:  "cand-wait-timeout",
			wantNext:  writePathWSS,
		},
		{
			name: "hub-route-error-before-any-other-message",
			inject: func(t *testing.T, c *ctl, init wa.Msg) {
				// 只发过 init：hub 路由拒绝意味着操作未送达。
				c.routeMsg(wa.Msg{T: "err", ID: init.ID, Msg: "agent offline"})
			},
			wantState: p2pStateNotStarted,
			wantCode:  "hub-route",
			wantNext:  writePathWSS,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, sum, size := n1LocalInput(t, "hello")
			c, sent := n1FixNewFakeCtl(t)
			type call struct {
				res p2pRes
				err error
			}
			done := make(chan call, 1)
			go func() {
				res, err := c.p2pPutFile("agent-1", "C:\\remote\\x.bin", local, 0, false, 2*time.Second, nil)
				done <- call{res, err}
			}()
			var initMsg wa.Msg
			deadline := time.After(5 * time.Second)
			found := false
			for !found {
				select {
				case m := <-sent:
					if m.T == "p2p" && m.Cmd == "init" {
						initMsg = m
						found = true
					}
				case got := <-done:
					t.Fatalf("p2pPutFile returned before sending init: res=%+v err=%v", got.res, got.err)
				case <-deadline:
					t.Fatal("timed out waiting for p2p init message")
				}
			}
			if initMsg.Msg != "put" || initMsg.Path != "C:\\remote\\x.bin" || initMsg.SHA256 != sum || initMsg.Agent != "agent-1" {
				t.Fatalf("init did not carry the put operation: %+v", initMsg)
			}
			tc.inject(t, c, initMsg)
			var got call
			select {
			case got = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("p2pPutFile did not return after injected failure")
			}
			if got.err == nil {
				t.Fatalf("injected post-init failure must return an error, got res=%+v", got.res)
			}
			state, _, code := p2pErrorDetails(got.err)
			if state != tc.wantState || (tc.wantCode != "" && code != tc.wantCode) {
				t.Fatalf("classification = state=%s code=%q, want state=%s code=%q (%v)", state, code, tc.wantState, tc.wantCode, got.err)
			}
			facts := p2pPutAttemptFacts(got.err)
			old := n1OldSnapshot("old!!")
			plan := putPlan{
				sourceSize: size, sourceSHA: sum, baseline: old,
				nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true},
			}
			facts.observation = targetSameBaseline
			dec := decidePut(plan, facts, retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true})
			if dec.nextPath != tc.wantNext {
				t.Fatalf("nextPath = %q, want %q (facts=%+v decision=%+v)", dec.nextPath, tc.wantNext, facts, dec)
			}
			if state == p2pStateUnknown && dec.conclusion != putResultUnknown {
				t.Fatalf("post-init local close must stay unknown, got %q", dec.conclusion)
			}
			if state == p2pStateFailed && dec.conclusion != putResultNotCommitted {
				t.Fatalf("explicit transient node rejection should be not-committed (may switch), got %q", dec.conclusion)
			}
		})
	}
}
