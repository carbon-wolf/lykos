package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func saveRecursivePutHooks(t *testing.T) {
	t.Helper()
	oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
	t.Cleanup(func() {
		putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
	})
}

func newRecursivePutFixture(t *testing.T) (*n11TestHub, *ctl, *replState, *lockedBuffer, string) {
	t.Helper()
	oldConsole := console
	buf := &lockedBuffer{}
	console = buf
	t.Cleanup(func() { console = oldConsole })

	h := newN11TestHub(t)
	c := h.Ctl
	c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
	c.setCurrentAgent("node1")
	r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha recursive payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("bravo recursive payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, c, r, buf, dir
}

// TestN11ReplRecursivePutApproval verifies task-33: REPL `put -r` passes the
// tree approval into putTree. putTree validates the root approval before any
// remote dispatch and derives per-file approvals that inherit the frozen REPL
// target epoch/connection, so a target switch or reconnect blocks both the
// per-file initial write and any WSS fallback (zero hooks/frames). A valid
// recursive put still succeeds, and callers passing no approval (CLI) keep the
// old behavior.
func TestN11ReplRecursivePutApproval(t *testing.T) {
	t.Run("normal recursive relay put succeeds with repl audit and explicit approvals", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, _, r, buf, dir := newRecursivePutFixture(t)
		var mu sync.Mutex
		var gotOpts []xferOpts
		var p2pCalls, wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("unexpected P2P with --relay")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("unexpected policy P2P with --relay")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			mu.Lock()
			gotOpts = append(gotOpts, opts)
			mu.Unlock()
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
			return res, exitOK
		}
		r.handleLine("put -r --relay " + dir + " remote/tree")
		out := buf.String()
		if p2pCalls.Load() != 0 || wssCalls.Load() != 2 {
			t.Fatalf("recursive relay put dispatch p2p=%d wss=%d, want 0/2; out=%q", p2pCalls.Load(), wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[uploaded 2 files") || strings.Contains(out, "FAILED") {
			t.Fatalf("recursive put did not report success: %q", out)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(gotOpts) != 2 {
			t.Fatalf("got %d per-file opts, want 2", len(gotOpts))
		}
		for _, o := range gotOpts {
			if o.AuditSource != "repl" || !o.Path.RelayOnly {
				t.Fatalf("per-file opts not propagated: %+v", o)
			}
		}
		for i := 0; i < 2; i++ {
			if m := h.Next(t, "chtimes after recursive put"); m.T != "chtimes" {
				t.Fatalf("unexpected frame after recursive put: %+v", m)
			}
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("putTree without approval keeps legacy CLI behavior", func(t *testing.T) {
		saveRecursivePutHooks(t)
		oldConsole := console
		console = &lockedBuffer{}
		t.Cleanup(func() { console = oldConsole })
		h := newN11TestHub(t)
		c := h.Ctl
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "one.txt"), []byte("legacy caller payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		var wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected P2P with --relay")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected policy P2P with --relay")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
			return res, exitOK
		}
		opts := xferOpts{Path: pathPolicy{RelayOnly: true}, AuditSource: "cli"}
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, opts)
		if code != exitOK || res == nil || !res.OK || res.Files != 1 || wssCalls.Load() != 1 {
			t.Fatalf("legacy putTree failed: code=%d res=%+v wss=%d", code, res, wssCalls.Load())
		}
		if m := h.Next(t, "chtimes after legacy putTree"); m.T != "chtimes" {
			t.Fatalf("unexpected frame after legacy putTree: %+v", m)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("foreground recursive mid-attempt target switch blocks WSS fallback for all files", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, buf, dir := newRecursivePutFixture(t)
		var p2pCalls, wssCalls atomic.Int32
		var switchOnce sync.Once
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		p2pFunc := func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			switchOnce.Do(func() { r.cmdUse("node2") })
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		}
		putP2PFileHook = p2pFunc
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			return p2pFunc(c, agentID, remote, localPath, offset, gzip, timeout, prog)
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		r.handleLine("put -r " + dir + " remote/tree")
		out := buf.String()
		if p2pCalls.Load() == 0 {
			t.Fatalf("no P2P attempt was made before the target switch; out=%q", out)
		}
		if wssCalls.Load() != 0 {
			t.Fatalf("target switch did not invalidate recursive file approvals; WSS fallback dispatched %d time(s): %q", wssCalls.Load(), out)
		}
		if c.currentAgent() != "node2" {
			t.Fatalf("switch did not take effect: target=%q", c.currentAgent())
		}
		if !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") {
			t.Fatalf("recursive put failure did not explain invalid approval: %q", out)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("background recursive mid-attempt target switch blocks WSS fallback", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, buf, dir := newRecursivePutFixture(t)
		entered := make(chan struct{})
		release := make(chan struct{})
		var enteredOnce sync.Once
		var p2pCalls, wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		p2pFunc := func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			enteredOnce.Do(func() { close(entered) })
			<-release
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		}
		putP2PFileHook = p2pFunc
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			return p2pFunc(c, agentID, remote, localPath, offset, gzip, timeout, prog)
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		bgBefore := atomic.LoadInt32(&replBgRun)
		r.handleLine("put -r --bg " + dir + " remote/tree")
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("background recursive put did not reach P2P adapter")
		}
		c.setCurrentAgent("node2")
		close(release)
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&replBgRun) != bgBefore {
			if time.Now().After(deadline) {
				t.Fatal("background recursive put did not settle")
			}
			runtime.Gosched()
		}
		out := buf.String()
		if p2pCalls.Load() == 0 {
			t.Fatalf("background recursive put made no P2P attempt; out=%q", out)
		}
		if wssCalls.Load() != 0 {
			t.Fatalf("background target switch did not invalidate recursive approvals; WSS fallback dispatched %d time(s): %q", wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[bg #") || !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") {
			t.Fatalf("background recursive failure missing approval explanation: %q", out)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("foreground recursive relay switch before WSS dispatch blocks WSS", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, buf, dir := newRecursivePutFixture(t)
		var wssCalls atomic.Int32
		var switchOnce sync.Once
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			switchOnce.Do(func() { r.cmdUse("node2") })
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected P2P with --relay")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected policy P2P with --relay")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		r.handleLine("put -r --relay " + dir + " remote/tree")
		out := buf.String()
		if wssCalls.Load() != 0 {
			t.Fatalf("target switch before WSS dispatch was ignored; WSS dispatched %d time(s): %q", wssCalls.Load(), out)
		}
		if c.currentAgent() != "node2" {
			t.Fatalf("switch did not take effect: target=%q", c.currentAgent())
		}
		if !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") {
			t.Fatalf("relay recursive failure did not explain invalid approval: %q", out)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("foreground recursive p2p-first baseline switch blocks P2P dispatch", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, buf, dir := newRecursivePutFixture(t)
		var p2pCalls, wssCalls atomic.Int32
		var switchOnce sync.Once
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			switchOnce.Do(func() { r.cmdUse("node2") })
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("must not dispatch P2P")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("must not dispatch policy P2P")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		r.handleLine("put -r " + dir + " remote/tree")
		out := buf.String()
		if p2pCalls.Load() != 0 || wssCalls.Load() != 0 {
			t.Fatalf("recursive p2p-first baseline switch dispatched p2p=%d wss=%d, want 0/0; out=%q", p2pCalls.Load(), wssCalls.Load(), out)
		}
		if c.currentAgent() != "node2" {
			t.Fatalf("switch did not take effect: target=%q", c.currentAgent())
		}
		if !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") || !strings.Contains(out, "nothing was sent") {
			t.Fatalf("recursive p2p-first failure missing approval/nothing sent: %q", out)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("background recursive p2p-first baseline switch blocks P2P dispatch", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, buf, dir := newRecursivePutFixture(t)
		entered := make(chan struct{})
		release := make(chan struct{})
		var enteredOnce, releaseOnce sync.Once
		releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
		var p2pCalls, wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			enteredOnce.Do(func() { close(entered) })
			<-release
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("must not dispatch P2P")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("must not dispatch policy P2P")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		bgBefore := atomic.LoadInt32(&replBgRun)
		t.Cleanup(func() {
			releaseFn()
			deadline := time.Now().Add(3 * time.Second)
			for atomic.LoadInt32(&replBgRun) != bgBefore && time.Now().Before(deadline) {
				runtime.Gosched()
			}
		})
		r.handleLine("put -r --bg " + dir + " remote/tree")
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("background recursive p2p-first put did not reach baseline snapshot")
		}
		c.setCurrentAgent("node2")
		releaseFn()
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&replBgRun) != bgBefore {
			if time.Now().After(deadline) {
				t.Fatal("background recursive p2p-first put did not settle")
			}
			runtime.Gosched()
		}
		out := buf.String()
		if p2pCalls.Load() != 0 || wssCalls.Load() != 0 {
			t.Fatalf("background recursive baseline switch dispatched p2p=%d wss=%d, want 0/0; out=%q", p2pCalls.Load(), wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[bg #") || !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") || !strings.Contains(out, "nothing was sent") {
			t.Fatalf("background recursive p2p-first failure missing approval/nothing sent: %q", out)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("tree approval invalidated before dispatch makes zero hooks and frames", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h, c, r, _, dir := newRecursivePutFixture(t)
		var calls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			calls.Add(1)
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			calls.Add(1)
			return p2pRes{}, errors.New("must not dispatch")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			calls.Add(1)
			return p2pRes{}, errors.New("must not dispatch")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			calls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		opts := xferOpts{Path: pathPolicy{RelayOnly: true}, AuditSource: "repl"}
		ap, err := newApproval(c, r, "node1", "put", "remote/tree", dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		c.setCurrentAgent("node2")
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, opts, withPutApproval(ap))
		if code != exitDenied || res == nil || res.OK || !strings.Contains(strings.ToLower(res.Error), "approval") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("changed epoch putTree result code=%d res=%+v", code, res)
		}
		if calls.Load() != 0 {
			t.Fatalf("invalid tree approval dispatched %d hook(s)", calls.Load())
		}
		h.AssertNoExtraFrames(t)

		// Connection generation change: approval bound to the old repl connection.
		h2, c2, r2, _, dir2 := newRecursivePutFixture(t)
		ap2, err := newApproval(c2, r2, "node1", "put", "remote/tree", dir2, opts)
		if err != nil {
			t.Fatal(err)
		}
		r2.setC(&ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}})
		res, code = c2.putTree("node1", dir2, "remote/tree", 0, time.Second, opts, withPutApproval(ap2))
		if code != exitDenied || res == nil || res.OK || !strings.Contains(strings.ToLower(res.Error), "approval") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("changed connection putTree result code=%d res=%+v", code, res)
		}
		if calls.Load() != 0 {
			t.Fatalf("changed connection tree approval dispatched %d hook(s)", calls.Load())
		}
		h2.AssertNoExtraFrames(t)
	})
}
