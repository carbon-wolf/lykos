package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// N1.1 B4（task-25）：
//   - CLI doExecJSON 与 REPL execStream/waitFor 共用 exec_state.go 的 reduceExec；
//   - TestN11ExecParity 用同一事件序列驱动两条路径，比较终态/取消/截断/审计；
//   - 任务状态表驱动测试覆盖 running/starting/cancelling 进行中、exited/killed
//     终态、空值/pending/未知值非终态，以及旧节点弱 killed 回执的保守分类；
//   - 截止优先（B3 审计 L2）、迟到帧丢弃、心跳/连接退出回归（B2 审计 L3）。

type n11ExecParityCase struct {
	name          string
	timeout       time.Duration
	grace         time.Duration
	maxOut        int
	queuedExpired bool
	skipSentinel  bool
	script        func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg)
	wantCode      int
	wantStatus    string
	wantRequest   string
	wantCancel    string
	wantTerminal  bool
	wantUnknown   bool
	wantOK        bool
	wantTruncated bool
	wantStdout    string
	wantStderr    string
	wantError     string
	wantExit      *int
	// forbidConsole 只用于 REPL handleLine 的控制台输出回归（截断后不得出现）。
	forbidConsole []string
}

func n11IntPtr(v int) *int { return &v }

func n11ExecParityCases() []n11ExecParityCase {
	return []n11ExecParityCase{
		{
			name: "success_with_output_truncation", timeout: 5 * time.Second, grace: 50 * time.Millisecond, maxOut: 5,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				c.routeMsg(wa.Msg{T: "out", ID: req.ID, Agent: "agent-1", D: "hello"})
				c.routeMsg(wa.Msg{T: "out", ID: req.ID, Agent: "agent-1", D: " world"})
				c.routeMsg(wa.Msg{T: "eout", ID: req.ID, Agent: "agent-1", E: "error!"})
				c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 0})
			},
			wantCode: exitOK, wantStatus: execStatusOK, wantRequest: reqSent, wantTerminal: true, wantOK: true, wantTruncated: true,
			wantStdout: "hello", wantStderr: "error", wantExit: n11IntPtr(0),
			forbidConsole: []string{" world", "error!"},
		},
		{
			name: "send_queue_expired_zero_frames", timeout: 20 * time.Millisecond, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			queuedExpired: true,
			wantCode:      exitTimeout, wantStatus: execStatusTimeout, wantRequest: reqNotSent,
			wantError: "timeout after 20ms before the request could be sent; request not sent, command was not executed",
		},
		{
			name: "timeout_terminal_in_grace_keeps_timeout", timeout: 20 * time.Millisecond, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				clk.waitTimerOf(t, 20*time.Millisecond, "exec main budget timer")
				clk.Advance(20 * time.Millisecond)
				kill := h.next(t, "kill request after timeout")
				if kill.T != "kill" || kill.ID != req.ID {
					t.Fatalf("unexpected cancel frame: %+v", kill)
				}
				c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "cancel_requested"})
				c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 7})
			},
			wantCode: exitTimeout, wantStatus: execStatusTimeout, wantRequest: reqSent, wantCancel: cancelConfirmed,
			wantTerminal: true, wantExit: n11IntPtr(7),
			wantError: "timeout after 20ms; cancellation confirmed: command terminated (exit 7)",
		},
		{
			name: "timeout_kill_failed", timeout: 20 * time.Millisecond, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				clk.waitTimerOf(t, 20*time.Millisecond, "exec main budget timer")
				clk.Advance(20 * time.Millisecond)
				kill := h.next(t, "kill request after timeout")
				if kill.T != "kill" || kill.ID != req.ID {
					t.Fatalf("unexpected cancel frame: %+v", kill)
				}
				c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: false, State: "kill_failed", Msg: "access denied"})
			},
			wantCode: exitTimeout, wantStatus: execStatusTimeout, wantRequest: reqSent, wantCancel: cancelFailed,
			wantUnknown: true,
			wantError:   "timeout after 20ms; cancellation failed: access denied; command may still be running (result unknown)",
		},
		{
			name: "timeout_cancel_rejected_by_err", timeout: 20 * time.Millisecond, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				clk.waitTimerOf(t, 20*time.Millisecond, "exec main budget timer")
				clk.Advance(20 * time.Millisecond)
				kill := h.next(t, "kill request after timeout")
				if kill.T != "kill" || kill.ID != req.ID {
					t.Fatalf("unexpected cancel frame: %+v", kill)
				}
				c.routeMsg(wa.Msg{T: "err", ID: req.ID, Agent: "agent-1", Msg: "route already reclaimed"})
			},
			wantCode: exitTimeout, wantStatus: execStatusTimeout, wantRequest: reqSent, wantCancel: cancelRejected,
			wantUnknown: true,
			wantError:   "timeout after 20ms; cancellation rejected: route already reclaimed; command may still be running (result unknown)",
		},
		{
			name: "timeout_cancel_unacknowledged", timeout: 20 * time.Millisecond, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				clk.waitTimerOf(t, 20*time.Millisecond, "exec main budget timer")
				clk.Advance(20 * time.Millisecond)
				kill := h.next(t, "kill request after timeout")
				if kill.T != "kill" || kill.ID != req.ID {
					t.Fatalf("unexpected cancel frame: %+v", kill)
				}
				clk.waitTimerOf(t, 50*time.Millisecond, "exec cancel grace timer")
				clk.Advance(50 * time.Millisecond)
			},
			wantCode: exitTimeout, wantStatus: execStatusTimeout, wantRequest: reqSent, wantCancel: cancelUnacknowledged,
			wantUnknown: true,
			wantError:   "timeout after 20ms; cancellation request was not acknowledged within 50ms; command may still be running (result unknown)",
		},
		{
			name: "disconnect_after_send_unknown", timeout: 5 * time.Second, grace: 50 * time.Millisecond, maxOut: 1 << 20,
			skipSentinel: true,
			script: func(t *testing.T, c *ctl, h *fakeExecHub, clk *fakeBudgetClock, req wa.Msg) {
				close(c.doneCh)
			},
			wantCode: exitNoAgent, wantStatus: execStatusUnknown, wantRequest: reqSent,
			wantUnknown: true,
			wantError:   "connection closed after request was sent; delivery to the agent is unconfirmed, command may still be running (result unknown)",
		},
	}
}

func n11ExecLine(tc n11ExecParityCase) string {
	return fmt.Sprintf("exec -y --timeout %s echo hi", tc.timeout)
}

func n11RunCLIExecParity(t *testing.T, tc n11ExecParityCase) (execOut, int, *ctl, *fakeExecHub) {
	t.Helper()
	setExecTestWaits(t, tc.grace, 5*time.Millisecond)
	c, h, clk := newFakeClockCtl(t)
	release := func() {}
	if tc.queuedExpired {
		release = occupyWriteToken(c)
		defer release()
	}
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", tc.timeout, tc.maxOut)
		done <- execCall{res, code}
	}()
	if tc.queuedExpired {
		clk.waitTimerOf(t, tc.timeout, "CLI exec send queue wait")
		clk.Advance(tc.timeout)
	} else {
		req := h.next(t, "exec request")
		if req.T != "exec" || !strings.HasPrefix(req.ID, trackedRequestPrefix) {
			t.Fatalf("unexpected CLI exec request: %+v", req)
		}
		tc.script(t, c, h, clk, req)
	}
	r := waitResult(t, done, "CLI exec "+tc.name)
	if tc.queuedExpired {
		release()
		assertNextFrameIsSentinel(t, c, h)
	} else if !tc.skipSentinel {
		// 超时/取消/正常结束之后不得再写出第二个 kill、轮询或其它帧。
		assertNextFrameIsSentinel(t, c, h)
	}
	return *r.res, r.code, c, h
}

func n11RunREPLExecParity(t *testing.T, tc n11ExecParityCase) (replExecResult, *ctl, *fakeExecHub) {
	t.Helper()
	setExecTestWaits(t, tc.grace, 5*time.Millisecond)
	oldMax := replExecMaxOut
	replExecMaxOut = tc.maxOut
	defer func() { replExecMaxOut = oldMax }()
	c, h, clk := newFakeClockCtl(t)
	c.setAgents([]wa.AgentInfo{{ID: "agent-1"}})
	c.cur = "agent-1"
	harness := n1NewReplHarness(t, c, nil)
	release := func() {}
	if tc.queuedExpired {
		release = occupyWriteToken(c)
		defer release()
	}
	done := make(chan replExecResult, 1)
	go func() {
		done <- harness.r.execStream("echo hi", tc.timeout)
	}()
	if tc.queuedExpired {
		clk.waitTimerOf(t, tc.timeout, "REPL exec send queue wait")
		clk.Advance(tc.timeout)
	} else {
		req := h.next(t, "exec request")
		if req.T != "exec" || !strings.HasPrefix(req.ID, trackedRequestPrefix) {
			t.Fatalf("unexpected REPL exec request: %+v", req)
		}
		tc.script(t, c, h, clk, req)
	}
	res := waitResult(t, done, "REPL exec "+tc.name)
	if tc.queuedExpired {
		release()
		assertNextFrameIsSentinel(t, c, h)
	} else if !tc.skipSentinel {
		assertNextFrameIsSentinel(t, c, h)
	}
	return res, c, h
}

func n11RunREPLAuditParity(t *testing.T, tc n11ExecParityCase) (clientAuditEntry, string, *n1ReplHarness, *ctl, *fakeExecHub) {
	t.Helper()
	setExecTestWaits(t, tc.grace, 5*time.Millisecond)
	oldMax := replExecMaxOut
	replExecMaxOut = tc.maxOut
	defer func() { replExecMaxOut = oldMax }()
	c, h, clk := newFakeClockCtl(t)
	c.setAgents([]wa.AgentInfo{{ID: "agent-1"}})
	c.cur = "agent-1"
	harness := n1NewReplHarness(t, c, nil)
	release := func() {}
	if tc.queuedExpired {
		release = occupyWriteToken(c)
		defer release()
	}
	done := make(chan struct{})
	go func() {
		harness.r.handleLine(n11ExecLine(tc))
		close(done)
	}()
	if tc.queuedExpired {
		clk.waitTimerOf(t, tc.timeout, "REPL handleLine send queue wait")
		clk.Advance(tc.timeout)
	} else {
		req := h.next(t, "exec request")
		if req.T != "exec" || !strings.HasPrefix(req.ID, trackedRequestPrefix) {
			t.Fatalf("unexpected REPL handleLine exec request: %+v", req)
		}
		tc.script(t, c, h, clk, req)
	}
	n1WaitDone(t, done, "REPL handleLine "+tc.name, 5*time.Second)
	if tc.queuedExpired {
		release()
		assertNextFrameIsSentinel(t, c, h)
	} else if !tc.skipSentinel {
		assertNextFrameIsSentinel(t, c, h)
	}
	entries := harness.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("REPL exec %s wrote %d audit entries, want 1: %+v", tc.name, len(entries), entries)
	}
	return entries[0], harness.out.String(), harness, c, h
}

func n11SameExit(a, b *int) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	return *a == *b
}

func n11CheckParityResult(t *testing.T, tc n11ExecParityCase, cli execOut, cliCode int, repl replExecResult) {
	t.Helper()
	replOK := repl.code == exitOK && repl.errText == ""
	if cli.OK != replOK {
		t.Fatalf("%s: ok parity CLI=%v REPL=%v", tc.name, cli.OK, replOK)
	}
	if cliCode != repl.code || cli.Status != repl.status || cli.Request != repl.request || cli.Cancel != repl.cancel ||
		cli.Terminal != repl.terminal || cli.ResultUnknown != repl.resultUnknown || !n11SameExit(cli.Exit, repl.exit) ||
		cli.Stdout != repl.stdout || cli.Stderr != repl.stderr || cli.Truncated != repl.truncated || cli.Error != repl.errText {
		t.Fatalf("%s: CLI/REPL divergence:\nCLI  code=%d %+v\nREPL %+v", tc.name, cliCode, cli, repl)
	}
	if cliCode != tc.wantCode || cli.Status != tc.wantStatus || cli.Request != tc.wantRequest || cli.Cancel != tc.wantCancel ||
		cli.Terminal != tc.wantTerminal || cli.ResultUnknown != tc.wantUnknown || cli.OK != tc.wantOK ||
		cli.Truncated != tc.wantTruncated || cli.Error != tc.wantError || !n11SameExit(cli.Exit, tc.wantExit) ||
		cli.Stdout != tc.wantStdout || cli.Stderr != tc.wantStderr {
		t.Fatalf("%s: unexpected result:\n got code=%d %+v\nwant code=%d ok=%v status=%q req=%q cancel=%q terminal=%v unknown=%v truncated=%v stdout=%q stderr=%q exit=%v err=%q",
			tc.name, cliCode, cli, tc.wantCode, tc.wantOK, tc.wantStatus, tc.wantRequest, tc.wantCancel, tc.wantTerminal,
			tc.wantUnknown, tc.wantTruncated, tc.wantStdout, tc.wantStderr, tc.wantExit, tc.wantError)
	}
}

func TestN11ExecParity(t *testing.T) {
	t.Run("job_status_weak_killed_and_unknown_pending", func(t *testing.T) {
		n11CheckJobStateTable(t)
	})
	cases := n11ExecParityCases()
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cli, cliCode, _, _ := n11RunCLIExecParity(t, tc)
			repl, _, _ := n11RunREPLExecParity(t, tc)
			n11CheckParityResult(t, tc, cli, cliCode, repl)

			entry, console, _, c, _ := n11RunREPLAuditParity(t, tc)
			if entry.Source != "repl" || entry.Action != "exec" || entry.Agent != "agent-1" {
				t.Fatalf("unexpected audit entry identity: %+v", entry)
			}
			if entry.OK != (cliCode == exitOK) || entry.ExitCode != cliCode || entry.Error != cli.Error {
				t.Fatalf("%s: audit truth differs from CLI/REPL result: audit=%+v CLI code=%d error=%q", tc.name, entry, cliCode, cli.Error)
			}
			for _, bad := range tc.forbidConsole {
				if strings.Contains(console, bad) {
					t.Fatalf("%s: REPL console leaked output beyond shared truncation: %q", tc.name, bad)
				}
			}
			if strings.Contains(strings.ToLower(console+" "+entry.Error), "command killed") {
				t.Fatalf("%s: normal/timeout result must not claim command killed: console=%q err=%q", tc.name, console, entry.Error)
			}
			if got := c.droppedFrameCount(); got != 0 {
				t.Fatalf("%s: unexpected dropped frames before late delivery: %d", tc.name, got)
			}
		})
	}

	t.Run("late_exit_after_return_is_dropped_and_audit_once", func(t *testing.T) {
		var tc n11ExecParityCase
		for _, c := range cases {
			if c.name == "timeout_cancel_unacknowledged" {
				tc = c
				break
			}
		}
		if tc.name == "" {
			t.Fatal("missing timeout_cancel_unacknowledged scenario")
		}
		cli, cliCode, cliCtl, _ := n11RunCLIExecParity(t, tc)
		cliCtl.routeMsg(wa.Msg{T: "exit", ID: "rq-late-cli-1", Agent: "agent-1", Code: 0})
		if got := cliCtl.droppedFrameCount(); got != 1 {
			t.Fatalf("CLI late exit after return: dropped=%d want 1", got)
		}
		if cliCode != exitTimeout || cli.Error == "" || cli.Terminal {
			t.Fatalf("CLI late exit must not rewrite returned result: code=%d %+v", cliCode, cli)
		}

		_, consoleBefore, replHarness, replCtl, _ := n11RunREPLAuditParity(t, tc)
		replCtl.routeMsg(wa.Msg{T: "exit", ID: "rq-late-repl-1", Agent: "agent-1", Code: 0})
		if got := replCtl.droppedFrameCount(); got != 1 {
			t.Fatalf("REPL late exit after return: dropped=%d want 1", got)
		}
		if entries := replHarness.auditEntries(t); len(entries) != 1 {
			t.Fatalf("late exit after return added/changed audit entries: %+v", entries)
		}
		if got := replHarness.out.String(); got != consoleBefore {
			t.Fatalf("late exit after return changed REPL output: before=%q after=%q", consoleBefore, got)
		}
	})
}

func n11CheckJobStateTable(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		state    string
		want     jobStateClass
		terminal bool
	}{
		{"running", jobStateActive, false},
		{"starting", jobStateActive, false},
		{"cancelling", jobStateActive, false},
		{"exited", jobStateTerminal, true},
		{"killed", jobStateTerminal, true},
		{"", jobStateUnknown, false},
		{"pending", jobStateUnknown, false},
		{"future_state", jobStateUnknown, false},
		{"KILLED", jobStateUnknown, false},
	} {
		got := classifyJobState(tc.state)
		if got != tc.want || got.terminal() != tc.terminal {
			t.Fatalf("classifyJobState(%q)=%v terminal=%v, want %v/%v", tc.state, got, got.terminal(), tc.want, tc.terminal)
		}
	}
	for _, tc := range []struct {
		name string
		msg  wa.Msg
		want jobStateClass
		weak bool
	}{
		{"old node killed without already prefix", wa.Msg{T: "job", State: "killed", OK: true}, jobStateTerminal, true},
		{"old node killed with ok detail", wa.Msg{T: "job", State: "killed", OK: true, Msg: "ok"}, jobStateTerminal, true},
		{"new node already killed", wa.Msg{T: "job", State: "killed", OK: true, Msg: "already killed"}, jobStateTerminal, false},
		{"new node already exited", wa.Msg{T: "job", State: "exited", OK: true, Msg: "already exited"}, jobStateTerminal, false},
		{"exited without already prefix", wa.Msg{T: "job", State: "exited", OK: true}, jobStateTerminal, false},
		{"running cancel ack", wa.Msg{T: "job", State: "running", OK: true, Msg: "cancel requested"}, jobStateActive, false},
		{"starting cancel ack", wa.Msg{T: "job", State: "starting", OK: true}, jobStateActive, false},
		{"cancelling ack", wa.Msg{T: "job", State: "cancelling", OK: true}, jobStateActive, false},
		{"pending ack is unknown", wa.Msg{T: "job", State: "pending", OK: true}, jobStateUnknown, false},
		{"empty state ack is unknown", wa.Msg{T: "job", State: "", OK: true}, jobStateUnknown, false},
		{"future state ack is unknown", wa.Msg{T: "job", State: "paused", OK: true}, jobStateUnknown, false},
	} {
		class, weak := classifyKillReceipt(&tc.msg)
		if class != tc.want || weak != tc.weak {
			t.Fatalf("%s: classifyKillReceipt=%v/%v want %v/%v", tc.name, class, weak, tc.want, tc.weak)
		}
	}
}

func TestN11JobStateTable(t *testing.T) {
	n11CheckJobStateTable(t)
	// 同步 exec 事件归并器绝不接受异步 job 协议帧；job 状态只走 classifyJobState。
	for _, typ := range []string{"job", "job_data", "job_kill", "jobs"} {
		if ev := execEventFromMsg(&wa.Msg{T: typ, State: "killed", OK: true}); ev.kind != execEvIgnore {
			t.Fatalf("async %q frame leaked into exec reducer: %+v", typ, ev)
		}
	}
}

func TestN11ExecAsyncStateTable(t *testing.T) {
	for _, tc := range []struct {
		state string
		label string
	}{
		{"running", "running"}, {"starting", "starting"}, {"cancelling", "cancelling"},
		{"exited", "exited"}, {"killed", "killed"}, {"", "empty"}, {"pending", "pending"}, {"future_state", "future"},
	} {
		tc := tc
		t.Run(tc.label, func(t *testing.T) {
			c, h := newFakeExecCtl(t)
			done := make(chan jobCall, 1)
			go func() {
				res, code := c.execAsync("agent-1", "echo hi")
				done <- jobCall{res, code}
			}()
			req := h.next(t, "exec_async request")
			if req.T != "exec_async" || !strings.HasPrefix(req.ID, trackedRequestPrefix) {
				t.Fatalf("unexpected exec_async frame: %+v", req)
			}
			c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: tc.state, OK: true, Msg: "receipt"})
			r := waitResult(t, done, "execAsync "+tc.label)
			if r.code != exitOK || r.res == nil || !r.res.OK || r.res.Status != execStatusOK || r.res.Request != reqSent {
				t.Fatalf("execAsync(%q) result: code=%d res=%+v", tc.state, r.code, r.res)
			}
			wantTerminal := classifyJobState(tc.state).terminal()
			if r.res.Terminal != wantTerminal {
				t.Fatalf("execAsync(%q) terminal=%v want %v", tc.state, r.res.Terminal, wantTerminal)
			}
			if wantTerminal {
				if r.res.Exit == nil || *r.res.Exit != 0 {
					t.Fatalf("terminal job receipt must carry exit code: %+v", r.res)
				}
			} else if r.res.Exit != nil || r.res.State != tc.state {
				t.Fatalf("non-terminal/unknown state %q must not invent exit or alter state: %+v", tc.state, r.res)
			}
			if r.res.Cancel != "" || r.res.ResultUnknown {
				t.Fatalf("start receipt must not claim cancel/unknown: %+v", r.res)
			}
			assertNextFrameIsSentinel(t, c, h)
		})
	}
}

func TestN11ExecReducerRules(t *testing.T) {
	st := newExecState(5, 20*time.Millisecond, 50*time.Millisecond)
	st.request = reqSent
	st, eff := reduceExec(st, execEvent{kind: execEvDeadline, reason: execCancelTimeout})
	if eff.kind != execEffectSendCancel || !st.cancelling || st.cancelRequests != 1 || st.reason != execCancelTimeout {
		t.Fatalf("deadline must emit one SendCancel: state=%+v eff=%+v", st, eff)
	}
	st, eff = reduceExec(st, execEvent{kind: execEvDeadline, reason: execCancelTimeout})
	if eff.kind != execEffectNone || st.cancelRequests != 1 {
		t.Fatalf("duplicate deadline must not send a second cancel: state=%+v eff=%+v", st, eff)
	}
	st, eff = reduceExec(st, execEvent{kind: execEvCancelSent})
	if eff.kind != execEffectStartGrace || st.cancel != cancelUnacknowledged {
		t.Fatalf("cancel sent must start grace once: state=%+v eff=%+v", st, eff)
	}
	// 终态在取消宽限内到达：只补充取消信息，保留原超时退出码，不写成成功。
	st, eff = reduceExec(st, execEvent{kind: execEvExit, code: 9})
	if eff.kind != execEffectNone || !st.done || st.ok || st.code != exitTimeout || st.status != execStatusTimeout ||
		!st.terminal || st.cancel != cancelConfirmed || st.resultUnknown || st.exit == nil || *st.exit != 9 ||
		st.errText != "timeout after 20ms; cancellation confirmed: command terminated (exit 9)" {
		t.Fatalf("trusted terminal during cancel must supplement only: %+v", st)
	}
	// done 之后任何迟到/重复事件都无效。
	for _, ev := range []execEvent{
		{kind: execEvOut, text: "late"},
		{kind: execEvErrOut, text: "late"},
		{kind: execEvExit, code: 0},
		{kind: execEvErr, text: "late err"},
		{kind: execEvKill, state: "kill_failed", text: "late"},
		{kind: execEvDeadline, reason: execCancelInterrupt},
		{kind: execEvCancelSent},
		{kind: execEvCancelSendFailed, delivery: writeNotSent, text: "late"},
		{kind: execEvDisconnect},
		{kind: execEvGraceExpired},
		{kind: execEvStreamFailed, text: "late"},
	} {
		got, e := reduceExec(st, ev)
		if e.kind != execEffectNone || got.code != st.code || got.status != st.status || got.errText != st.errText ||
			got.outLen != st.outLen || got.errLen != st.errLen || got.cancelRequests != st.cancelRequests ||
			got.terminal != st.terminal || got.resultUnknown != st.resultUnknown || !n11SameExit(got.exit, st.exit) {
			t.Fatalf("late event %+v changed done state: before=%+v after=%+v eff=%+v", ev, st, got, e)
		}
	}

	// 正常 exit 先到：成功终态，取消/超时事件不得再改写或触发 kill。
	normal := newExecState(5, 20*time.Millisecond, 50*time.Millisecond)
	normal.request = reqSent
	normal, _ = reduceExec(normal, execEvent{kind: execEvExit, code: 0})
	if !normal.done || !normal.ok || normal.code != exitOK || normal.status != execStatusOK || !normal.terminal ||
		normal.cancelRequests != 0 || normal.cancel != "" {
		t.Fatalf("normal exit state: %+v", normal)
	}
	after, eff := reduceExec(normal, execEvent{kind: execEvDeadline, reason: execCancelTimeout})
	if eff.kind != execEffectNone || after.cancelRequests != 0 || !after.ok || after.cancel != "" {
		t.Fatalf("deadline after normal exit must be ignored: %+v eff=%+v", after, eff)
	}

	// 输出分别按 out/eout 独立截断。
	tr := newExecState(4, time.Second, time.Second)
	tr, eff = reduceExec(tr, execEvent{kind: execEvOut, text: "abcdef"})
	if eff.kind != execEffectOutput || eff.stream != "out" || eff.text != "abcd" || !tr.truncated || tr.outLen != 4 {
		t.Fatalf("out truncation: state=%+v eff=%+v", tr, eff)
	}
	tr, eff = reduceExec(tr, execEvent{kind: execEvErrOut, text: "wxyz"})
	if eff.kind != execEffectOutput || eff.stream != "eout" || eff.text != "wxyz" || tr.errLen != 4 {
		t.Fatalf("eout independent limit: state=%+v eff=%+v", tr, eff)
	}
	tr, eff = reduceExec(tr, execEvent{kind: execEvOut, text: "more"})
	if eff.text != "" || !tr.truncated || tr.outLen != 4 {
		t.Fatalf("out overflow after limit: state=%+v eff=%+v", tr, eff)
	}

	// 取消失败/未证实/not_found/断线分支。
	cases := []struct {
		name       string
		events     []execEvent
		wantCode   int
		wantStatus string
		wantCancel string
		wantTerm   bool
		wantUnk    bool
		wantErrSub []string
	}{
		{"cancel_not_sent", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSendFailed, delivery: writeNotSent, text: "no conn"}},
			exitTimeout, execStatusTimeout, cancelNotSent, false, true, []string{"cancellation not sent", "no conn", "may still be running"}},
		{"cancel_send_uncertain", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSendFailed, delivery: writeUncertain, text: "write failed"}},
			exitTimeout, execStatusTimeout, cancelSendUncertain, false, true, []string{"cancellation send failed", "delivery uncertain"}},
		{"cancel_cleanup_expired", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSendFailed, delivery: writeNotSent, text: "expired", budgetExpired: true}},
			exitTimeout, execStatusTimeout, cancelNotSent, false, true, []string{"cleanup window expired", "may still be running"}},
		{"already_exited_no_exit_frame", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "already_exited", ok: true}, {kind: execEvGraceExpired}},
			exitTimeout, execStatusTimeout, cancelConfirmed, true, false, []string{"agent reports command already exited", "exit code not received"}},
		{"not_found_then_grace", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "not_found"}, {kind: execEvGraceExpired}},
			exitTimeout, execStatusTimeout, cancelUnknown, false, true, []string{"not confirmed", "no running command"}},
		{"cancel_requested_then_grace", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "cancel_requested", ok: true}, {kind: execEvGraceExpired}},
			exitTimeout, execStatusTimeout, cancelRequested, false, true, []string{"cancellation requested", "not confirmed", "may still be running"}},
		{"cancel_requested_then_disconnect", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "cancel_requested", ok: true}, {kind: execEvDisconnect}},
			exitTimeout, execStatusTimeout, cancelRequested, false, true, []string{"connection closed", "not confirmed"}},
		{"confirmed_then_disconnect_keeps_terminal", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "already_exited", ok: true}, {kind: execEvDisconnect}},
			exitTimeout, execStatusTimeout, cancelConfirmed, true, false, []string{"cancellation confirmed", "connection closed"}},
		{"stream_failed_during_cancel", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvStreamFailed, text: "stream broke"}},
			exitTimeout, execStatusTimeout, cancelUnacknowledged, false, true, []string{"response stream failed", "stream broke", "result unknown"}},
		{"legacy_weak_killed_receipt_not_confirmed", []execEvent{{kind: execEvDeadline, reason: execCancelTimeout}, {kind: execEvCancelSent}, {kind: execEvKill, state: "killed", ok: true}, {kind: execEvGraceExpired}},
			exitTimeout, execStatusTimeout, cancelRequested, false, true, []string{"cancellation requested", "not confirmed", "may still be running"}},
		{"interrupt_confirmed", []execEvent{{kind: execEvDeadline, reason: execCancelInterrupt}, {kind: execEvCancelSent}, {kind: execEvExit, code: 130}},
			exitFailed, replExecInterrupted, cancelConfirmed, true, false, []string{"interrupted by user (^C);", "cancellation confirmed", "exit 130"}},
		{"interrupt_disconnect_no_agent", []execEvent{{kind: execEvDeadline, reason: execCancelInterrupt}, {kind: execEvCancelSent}, {kind: execEvDisconnect}},
			exitNoAgent, replExecInterrupted, cancelUnacknowledged, false, true, []string{"interrupted by user (^C);", "connection closed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newExecState(1<<20, 20*time.Millisecond, 50*time.Millisecond)
			s.request = reqSent
			for _, ev := range tc.events {
				var e execEffect
				s, e = reduceExec(s, ev)
				_ = e
			}
			if !s.done || s.code != tc.wantCode || s.status != tc.wantStatus || s.cancel != tc.wantCancel ||
				s.terminal != tc.wantTerm || s.resultUnknown != tc.wantUnk || s.ok {
				t.Fatalf("unexpected state: %+v", s)
			}
			for _, sub := range tc.wantErrSub {
				if !strings.Contains(s.errText, sub) {
					t.Fatalf("error %q missing %q", s.errText, sub)
				}
			}
			if strings.Contains(strings.ToLower(s.errText), "command killed") {
				t.Fatalf("must not claim killed: %q", s.errText)
			}
			if s.cancelRequests > 1 {
				t.Fatalf("cancel requests=%d want at most 1", s.cancelRequests)
			}
		})
	}
}

// TestN11ExecDeadlinePrecedence 用 waitForAfterDrainHook 在 drain→select 窗口
// 推进假时钟到主截止并投递 exit：旧 REPL 会把刚入队的 exit 当正常成功；B4 要求
// 截止先走超时分支，随后把该帧作为宽限内可信终态只补充取消信息（保留 exitTimeout）。
func TestN11ExecDeadlinePrecedence(t *testing.T) {
	for _, viaHandleLine := range []bool{false, true} {
		viaHandleLine := viaHandleLine
		name := "direct_execStream"
		if viaHandleLine {
			name = "handleLine_audit"
		}
		t.Run(name, func(t *testing.T) {
			setExecTestWaits(t, 50*time.Millisecond, 5*time.Millisecond)
			c, h, clk := newFakeClockCtl(t)
			c.setAgents([]wa.AgentInfo{{ID: "agent-1"}})
			c.cur = "agent-1"
			harness := n1NewReplHarness(t, c, nil)
			var targetID string
			gate := make(chan struct{})
			var once sync.Once
			waitForAfterDrainHook = func() {
				once.Do(func() {
					<-gate
					clk.Advance(20 * time.Millisecond)
					c.routeMsg(wa.Msg{T: "exit", ID: targetID, Agent: "agent-1", Code: 0})
				})
			}
			defer func() { waitForAfterDrainHook = nil }()
			done := make(chan struct{})
			var resCh chan replExecResult
			if viaHandleLine {
				go func() {
					harness.r.handleLine("exec -y --timeout 20ms echo hi")
					close(done)
				}()
			} else {
				resCh = make(chan replExecResult, 1)
				go func() {
					resCh <- harness.r.execStream("echo hi", 20*time.Millisecond)
					close(done)
				}()
			}
			req := h.next(t, "exec request")
			if req.T != "exec" {
				t.Fatalf("unexpected exec request: %+v", req)
			}
			targetID = req.ID
			close(gate)
			kill := h.next(t, "kill request after deadline")
			if kill.T != "kill" || kill.ID != req.ID {
				t.Fatalf("deadline must trigger one kill for %s: %+v", req.ID, kill)
			}
			n1WaitDone(t, done, "REPL deadline precedence", 5*time.Second)
			wantErr := "timeout after 20ms; cancellation confirmed: command terminated (exit 0)"
			if viaHandleLine {
				entries := harness.auditEntries(t)
				if len(entries) != 1 {
					t.Fatalf("audit entries=%d want 1", len(entries))
				}
				if e := entries[0]; e.OK || e.ExitCode != exitTimeout || e.Error != wantErr {
					t.Fatalf("deadline precedence audit: %+v want error %q", e, wantErr)
				}
				if !strings.Contains(harness.out.String(), "[exit 0]") {
					t.Fatalf("expected terminal display after deadline: %q", harness.out.String())
				}
			} else {
				res := <-resCh
				if res.code != exitTimeout || res.status != execStatusTimeout || res.cancel != cancelConfirmed ||
					!res.terminal || res.resultUnknown || res.exit == nil || *res.exit != 0 || res.errText != wantErr {
					t.Fatalf("deadline must win over terminal delivered at deadline, then confirm cancel: %+v", res)
				}
			}
		})
	}
}

func TestN11HeartbeatConnExit(t *testing.T) {
	up := websocket.Upgrader{}
	connCh := make(chan *websocket.Conn, 1)
	releaseHandler := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connCh <- sc
		// Wait for the client's initial ctrl frame, then send a WS Close frame
		// while deliberately keeping the TCP connection open (half-open peer).
		if _, _, err := sc.ReadMessage(); err != nil {
			return
		}
		_ = sc.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(time.Second))
		<-releaseHandler
		_ = sc.Close()
	}))
	defer func() {
		release()
		srv.Close()
	}()
	base := runtime.NumGoroutine()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, err := dial([]string{wsURL}, nil, "", "", "", "", true)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	select {
	case <-connCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server websocket not established")
	}
	select {
	case <-c.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("read loop exit did not close doneCh after server Close frame")
	}
	// Read-loop exit must close the underlying socket even though the peer keeps
	// TCP open: control writes must fail instead of silently succeeding forever.
	deadline := time.Now().Add(2 * time.Second)
	for {
		werr := c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(100*time.Millisecond))
		if werr != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection stayed writable after read-loop exit (conn was not closed; heartbeat could keep half-open peer alive)")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Heartbeat and route-janitor goroutines must exit on doneCh. The single
	// server handler is still blocked in <-releaseHandler, so base+1 is the floor.
	n1WaitCond(t, "ctl heartbeat/read-loop goroutines to exit", 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= base+1
	})
	release()
	_ = c.conn.Close()
}
