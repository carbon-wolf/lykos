package main

import (
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B3 审计修复（task-30）：
// M1 REPL waitFor 的 drain→select 窗口若投递最后 exit/err/kill，旧顺序会丢唤醒
// （timeout 0 永久卡住，有限 timeout 拖到超时）。测试通过 waitForAfterDrainHook
// 确定性地在该窗口投递终态帧，要求立即唤醒且终态/审计恰好一次。
// L1 request.release 先摘除再置 released 的窗口修复后用顺序回归覆盖。

func TestN11FixReplWaitForLostWakeup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		timeoutArg string
		finite     bool
	}{
		{name: "timeout0_exit", timeoutArg: "0", finite: false},
		{name: "finite_exit", timeoutArg: "5s", finite: true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			h := newN11TestHub(t)
			c := h.Ctl
			clk := newFakeBudgetClock()
			c.budgetClk = clk
			harness := n1NewReplHarness(t, c, nil)

			gate := make(chan struct{})
			var once sync.Once
			var targetID string
			waitForAfterDrainHook = func() {
				once.Do(func() {
					<-gate
					c.routeMsg(wa.Msg{T: "exit", ID: targetID, Agent: "node1", Code: 7})
				})
			}
			defer func() { waitForAfterDrainHook = nil }()

			done := make(chan struct{})
			go func() {
				harness.r.handleLine("exec -y --timeout " + tc.timeoutArg + " echo hi")
				close(done)
			}()
			req := h.Next(t, "exec request")
			targetID = req.ID
			before := clk.Now()
			close(gate)
			select {
			case <-done:
			case <-time.After(800 * time.Millisecond):
				h.Disconnect()
				t.Fatal("REPL exec did not wake after exit was delivered in the drain→select window (lost wakeup)")
			}
			if tc.finite && clk.Now() != before {
				t.Fatal("finite-budget exec only woke after the timeout clock advanced")
			}
			out := harness.out.String()
			if !strings.Contains(out, "[exit 7]") {
				t.Fatalf("terminal exit was not dispatched: %q", out)
			}
			entries := harness.auditEntries(t)
			if len(entries) != 1 {
				t.Fatalf("expected exactly 1 audit entry, got %d: %+v", len(entries), entries)
			}
			if e := entries[0]; e.Source != "repl" || e.Action != "exec" || !e.OK || e.ExitCode != exitOK || e.Error != "" {
				t.Fatalf("unexpected audit entry: %+v", e)
			}
			if got := c.activeRequestCount(); got != 0 {
				t.Fatalf("active requests after REPL exec = %d, want 0", got)
			}
			h.AssertNoExtraFrames(t)
		})
	}

	for _, tc := range []struct {
		name       string
		timeoutArg string
		finite     bool
	}{
		{name: "timeout0_err", timeoutArg: "0", finite: false},
		{name: "finite_err", timeoutArg: "5s", finite: true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			h := newN11TestHub(t)
			c := h.Ctl
			clk := newFakeBudgetClock()
			c.budgetClk = clk
			harness := n1NewReplHarness(t, c, nil)

			gate := make(chan struct{})
			var once sync.Once
			var targetID string
			waitForAfterDrainHook = func() {
				once.Do(func() {
					<-gate
					c.routeMsg(wa.Msg{T: "err", ID: targetID, Agent: "node1", Msg: "remote failure"})
				})
			}
			defer func() { waitForAfterDrainHook = nil }()

			done := make(chan struct{})
			go func() {
				harness.r.handleLine("exec -y --timeout " + tc.timeoutArg + " echo hi")
				close(done)
			}()
			req := h.Next(t, "exec request")
			targetID = req.ID
			before := clk.Now()
			close(gate)
			select {
			case <-done:
			case <-time.After(800 * time.Millisecond):
				h.Disconnect()
				t.Fatal("REPL exec did not wake after err was delivered in the drain→select window (lost wakeup)")
			}
			if tc.finite && clk.Now() != before {
				t.Fatal("finite-budget exec only woke after the timeout clock advanced")
			}
			out := harness.out.String()
			if !strings.Contains(out, "[err] remote failure") {
				t.Fatalf("remote err was not dispatched: %q", out)
			}
			entries := harness.auditEntries(t)
			if len(entries) != 1 {
				t.Fatalf("expected exactly 1 audit entry, got %d: %+v", len(entries), entries)
			}
			if e := entries[0]; e.Source != "repl" || e.Action != "exec" || e.OK || e.ExitCode != exitFailed || e.Error != "remote failure" {
				t.Fatalf("unexpected audit entry: %+v", e)
			}
			if got := c.activeRequestCount(); got != 0 {
				t.Fatalf("active requests after REPL exec = %d, want 0", got)
			}
			h.AssertNoExtraFrames(t)
		})
	}

	t.Run("finite_kill_receipt", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		harness := n1NewReplHarness(t, c, nil)

		gate := make(chan struct{})
		var calls int
		var targetID string
		waitForAfterDrainHook = func() {
			calls++
			switch calls {
			case 1:
				// Block the normal-phase loop until the test has both the exec
				// frame and a fired timeout event; the drain happened before this
				// hook, so delivering in call #2 exercises the cancelling-phase
				// drain→select window.
				<-gate
			case 2:
				c.routeMsg(wa.Msg{T: "kill", ID: targetID, Agent: "node1", OK: false, State: "kill_failed", Msg: "access denied"})
			}
		}
		defer func() { waitForAfterDrainHook = nil }()

		done := make(chan struct{})
		go func() {
			harness.r.handleLine("exec -y --timeout 20ms ping -n 30 127.0.0.1")
			close(done)
		}()
		req := h.Next(t, "exec request")
		targetID = req.ID
		clk.waitTimerOf(t, 20*time.Millisecond, "exec timeout timer")
		clk.Advance(20 * time.Millisecond) // timeout event queued; waitFor is blocked in hook #1
		close(gate)
		select {
		case <-done:
		case <-time.After(800 * time.Millisecond):
			h.Disconnect()
			t.Fatal("REPL exec did not wake after kill_failed was delivered in the cancelling drain→select window (lost wakeup)")
		}
		if calls < 2 {
			t.Fatalf("kill_failed hook was not reached in the cancelling phase: calls=%d", calls)
		}
		killFrame := h.Next(t, "kill request")
		if killFrame.T != "kill" {
			t.Fatalf("unexpected cancelling frame: %+v", killFrame)
		}
		out := harness.out.String()
		if !strings.Contains(out, "cancel failed: access denied") || !strings.Contains(out, "timeout after 20ms") {
			t.Fatalf("cancellation failure was not surfaced: %q", out)
		}
		entries := harness.auditEntries(t)
		if len(entries) != 1 {
			t.Fatalf("expected exactly 1 audit entry, got %d: %+v", len(entries), entries)
		}
		if e := entries[0]; e.Source != "repl" || e.Action != "exec" || e.OK || e.ExitCode != exitTimeout || !strings.Contains(e.Error, "cancellation failed") || !strings.Contains(e.Error, "access denied") {
			t.Fatalf("unexpected audit entry: %+v", e)
		}
		if got := c.activeRequestCount(); got != 0 {
			t.Fatalf("active requests after REPL exec = %d, want 0", got)
		}
		h.AssertNoExtraFrames(t)
	})
}

func TestN11FixSubscriptionReleaseWindow(t *testing.T) {
	h := newN11TestHub(t)
	c := h.Ctl
	id := c.nextRequestID("q")
	sub, err := c.openRequest(id, "agent-1", "job_data", "err")
	if err != nil {
		t.Fatalf("openRequest: %v", err)
	}
	h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running"})
	h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running"})
	before := c.droppedFrameCount()
	sub.release()
	if got := c.activeRequestCount(); got != 0 {
		t.Fatalf("active requests after release = %d, want 0", got)
	}
	// Frames already queued before release must not be delivered after release.
	if m, ok, derr := sub.tryRecv(); ok || m != nil || derr == nil {
		t.Fatalf("released subscription still delivered a queued frame: m=%+v ok=%v err=%v", m, ok, derr)
	}
	// Any delivery after release is rejected and counted as a drop; nothing is
	// revived, queued, or mirrored into msgCh.
	for i := 0; i < 5; i++ {
		h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "exited", Code: 0})
	}
	if got := c.droppedFrameCount() - before; got != 5 {
		t.Fatalf("post-release drops counted=%d, want 5", got)
	}
	c.routeMu.Lock()
	_, hasReq := c.requests[id]
	_, hasRoute := c.routes[id]
	c.routeMu.Unlock()
	if hasReq || hasRoute {
		t.Fatalf("released request revived registry entries: req=%v route=%v", hasReq, hasRoute)
	}
	select {
	case m := <-c.msgCh:
		t.Fatalf("post-release frame was mirrored into msgCh: %+v", m)
	default:
	}
	h.AssertNoExtraFrames(t)
}
