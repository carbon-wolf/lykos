package main

import (
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// TestN11ReplPutApprovalWiring verifies the B5 integration: REPL put (foreground
// and background) passes its B1 approval into put_orchestrator via
// withPutApproval, so a target switch/epoch change before a fallback blocks any
// second write attempt (zero WSS dispatch) and a valid approved put still
// reaches the WSS hook with AuditSource="repl".
func TestN11ReplPutApprovalWiring(t *testing.T) {
	t.Run("foreground mid-attempt target switch blocks fallback", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "foreground approval payload")
		oldP2P, oldSnap, oldWSS := putP2PFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() { putP2PFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldSnap, oldWSS })
		oldConsole := console
		buf := &lockedBuffer{}
		console = buf
		t.Cleanup(func() { console = oldConsole })

		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		var wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			// Target changes after the request entered the P2P adapter but before
			// any fallback decision; the frozen approval epoch must block WSS.
			r.cmdUse("node2")
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		r.handleLine("put " + local + " remote/x")
		out := buf.String()
		if wssCalls.Load() != 0 {
			t.Fatalf("target switch did not invalidate REPL put approval; WSS fallback dispatched %d time(s): %q", wssCalls.Load(), out)
		}
		if !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") {
			t.Fatalf("REPL put failure did not explain invalid approval: %q", out)
		}
		if c.currentAgent() != "node2" {
			t.Fatalf("test switch did not take effect: target=%q", c.currentAgent())
		}
	})

	t.Run("background mid-attempt target switch blocks fallback", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "background approval payload")
		oldP2P, oldSnap, oldWSS := putP2PFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() { putP2PFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldSnap, oldWSS })
		oldConsole := console
		buf := &lockedBuffer{}
		console = buf
		t.Cleanup(func() { console = oldConsole })

		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		var wssCalls atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			close(entered)
			<-release
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		bgBefore := atomic.LoadInt32(&replBgRun)
		r.handleLine("put --bg " + local + " remote/x")
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("background put did not reach P2P adapter")
		}
		c.setCurrentAgent("node2")
		close(release)
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&replBgRun) != bgBefore {
			if time.Now().After(deadline) {
				t.Fatal("background put did not settle")
			}
			runtime.Gosched()
		}
		out := buf.String()
		if wssCalls.Load() != 0 {
			t.Fatalf("background target switch did not invalidate approval; WSS fallback dispatched %d time(s): %q", wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[bg #") || !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") {
			t.Fatalf("background put failure missing approval explanation: %q", out)
		}
	})

	t.Run("approved put relay reaches WSS with repl audit source", func(t *testing.T) {
		local, sum, size := n1LocalInput(t, "approved relay payload")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		oldConsole := console
		buf := &lockedBuffer{}
		console = buf
		t.Cleanup(func() { console = oldConsole })

		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}})
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		var p2pCalls, wssCalls atomic.Int32
		var gotOpts xferOpts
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
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sumWant string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			gotOpts = opts
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, size, sum
			return res, exitOK
		}
		r.handleLine("put --relay " + local + " remote/x")
		out := buf.String()
		if p2pCalls.Load() != 0 || wssCalls.Load() != 1 {
			t.Fatalf("approved relay put dispatch p2p=%d wss=%d, want 0/1; out=%q", p2pCalls.Load(), wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[uploaded") || !strings.Contains(out, "mode=wss-relay") {
			t.Fatalf("approved REPL put did not report success: %q", out)
		}
		if gotOpts.AuditSource != "repl" || !gotOpts.Path.RelayOnly {
			t.Fatalf("REPL put options not propagated: %+v", gotOpts)
		}
	})

	t.Run("orchestrator rejects changed epoch/connection approval with zero dispatch", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "invalid approval payload")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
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
		opts := xferOpts{}
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r := &replState{c: c}
		ap, err := newApproval(c, r, "node1", "put", "remote/x", local, opts)
		if err != nil {
			t.Fatal(err)
		}
		c.setCurrentAgent("node2")
		res, code := c.putJSON("node1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap))
		if code != exitDenied || res == nil || res.OK || !strings.Contains(strings.ToLower(res.Error), "approval") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("changed epoch put approval result code=%d res=%+v", code, res)
		}
		if calls.Load() != 0 {
			t.Fatalf("invalid epoch approval dispatched %d hook(s)", calls.Load())
		}
		// Connection generation change: approval bound to old ctl/repl generation.
		c2 := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r2 := &replState{c: c2}
		ap2, err := newApproval(c2, r2, "node1", "put", "remote/x", local, opts)
		if err != nil {
			t.Fatal(err)
		}
		r2.setC(&ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}})
		res, code = c2.putJSON("node1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap2))
		if code != exitDenied || res == nil || res.OK || !strings.Contains(strings.ToLower(res.Error), "approval") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("changed connection approval result code=%d res=%+v", code, res)
		}
		if calls.Load() != 0 {
			t.Fatalf("invalid connection approval dispatched %d hook(s)", calls.Load())
		}
	})
}

// TestN11PutP2PFirstApprovalRecheck covers M-APPROVAL-P2P: after approval was
// valid at entry, a target switch during local hashing / skip-existing stat /
// P2P baseline snapshot must prevent the first P2P dispatch as well as any WSS
// fallback or new read-only request. A still-valid P2P-first operation keeps
// dispatching normally.
func TestN11PutP2PFirstApprovalRecheck(t *testing.T) {
	t.Run("single-file p2p-first baseline target switch blocks first P2P dispatch", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "p2p first baseline switch payload")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		var p2pCalls, wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			c.setCurrentAgent("node2")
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
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c}
		opts := xferOpts{}
		ap, err := newApproval(c, r, "node1", "put", "remote/x", local, opts)
		if err != nil {
			t.Fatal(err)
		}
		res, code := c.putJSON("node1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap))
		if code != exitDenied || res == nil || res.OK || !strings.Contains(strings.ToLower(res.Error), "approval") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("p2p-first baseline switch result code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 0 || wssCalls.Load() != 0 {
			t.Fatalf("invalid approval dispatched p2p=%d wss=%d hook(s)", p2pCalls.Load(), wssCalls.Load())
		}
		if c.currentAgent() != "node2" {
			t.Fatalf("switch did not take effect: target=%q", c.currentAgent())
		}
	})

	t.Run("valid p2p-first put still dispatches P2P once", func(t *testing.T) {
		local, sum, size := n1LocalInput(t, "valid p2p first payload")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		var p2pCalls, wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{SHA256: sum, Size: size, Mode: "direct"}, nil
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{SHA256: sum, Size: size, Mode: "direct"}, nil
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c}
		opts := xferOpts{}
		ap, err := newApproval(c, r, "node1", "put", "remote/x", local, opts)
		if err != nil {
			t.Fatal(err)
		}
		res, code := c.putJSON("node1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap))
		if code != exitOK || res == nil || !res.OK || res.Mode != "direct" {
			t.Fatalf("valid p2p-first put failed: code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 1 || wssCalls.Load() != 0 {
			t.Fatalf("valid p2p-first dispatch p2p=%d wss=%d, want 1/0", p2pCalls.Load(), wssCalls.Load())
		}
	})

	t.Run("repl background p2p-first baseline switch blocks P2P dispatch", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "background p2p-first baseline payload")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		oldConsole := console
		buf := &lockedBuffer{}
		console = buf
		t.Cleanup(func() { console = oldConsole })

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
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		bgBefore := atomic.LoadInt32(&replBgRun)
		t.Cleanup(func() {
			releaseFn()
			deadline := time.Now().Add(3 * time.Second)
			for atomic.LoadInt32(&replBgRun) != bgBefore && time.Now().Before(deadline) {
				runtime.Gosched()
			}
		})
		r.handleLine("put --bg " + local + " remote/x")
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("background p2p-first put did not reach the baseline snapshot")
		}
		c.setCurrentAgent("node2")
		releaseFn()
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&replBgRun) != bgBefore {
			if time.Now().After(deadline) {
				t.Fatal("background p2p-first put did not settle")
			}
			runtime.Gosched()
		}
		out := buf.String()
		if p2pCalls.Load() != 0 || wssCalls.Load() != 0 {
			t.Fatalf("background baseline switch dispatched p2p=%d wss=%d, want 0/0; out=%q", p2pCalls.Load(), wssCalls.Load(), out)
		}
		if !strings.Contains(out, "[bg #") || !strings.Contains(out, "FAILED") || !strings.Contains(strings.ToLower(out), "approval") || !strings.Contains(out, "nothing was sent") {
			t.Fatalf("background p2p-first failure missing approval/nothing sent: %q", out)
		}
	})
}
