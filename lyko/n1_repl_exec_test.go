package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- REPL 测试夹具（A2 exec 与 F4 get --sync --delete） ----------

type n1ReplHarness struct {
	r         *replState
	c         *ctl
	out       *lockedBuffer
	auditPath string
}

// n1NewReplHarness 捕获 console 输出与审计日志；c 可以是假 WS 连接的 ctl、无连接 ctl 或同步 hook ctl。
func n1NewReplHarness(t *testing.T, c *ctl, ed *lineEditor) *n1ReplHarness {
	t.Helper()
	h := &n1ReplHarness{
		out:       &lockedBuffer{},
		auditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
		c:         c,
	}
	oldConsole, oldAudit := console, activeAudit
	console = h.out
	activeAudit = &clientAuditLogger{path: h.auditPath, actor: "n1-test", warn: io.Discard}
	t.Cleanup(func() {
		console = oldConsole
		activeAudit = oldAudit
	})
	if ed == nil {
		ed = newEd()
		ed.out = io.Discard
	}
	if ed.inCh == nil && ed.raw {
		ed.inCh = make(chan byte, 16)
	}
	if len(c.agentSnapshot()) == 0 {
		c.setAgents([]wa.AgentInfo{{ID: "node1"}})
	}
	if c.cur == "" {
		c.cur = c.agentSnapshot()[0].ID
	}
	if c.msgCh == nil {
		c.msgCh = make(chan wa.Msg, 64)
	}
	if c.doneCh == nil {
		c.doneCh = make(chan struct{})
	}
	if c.routes == nil {
		c.routes = map[string]*routeEnt{}
	}
	h.r = &replState{c: c, ed: ed}
	return h
}

func (h *n1ReplHarness) auditEntries(t *testing.T) []clientAuditEntry {
	t.Helper()
	b, err := os.ReadFile(h.auditPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read audit log: %v", err)
	}
	var out []clientAuditEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		var e clientAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode audit line %q: %v", ln, err)
		}
		out = append(out, e)
	}
	return out
}

func n1WaitDone(t *testing.T, done <-chan struct{}, what string, timeout time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("%s did not return within %s", what, timeout)
	}
}

func n1RunLine(t *testing.T, h *n1ReplHarness, line string, timeout time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		h.r.handleLine(line)
		close(done)
	}()
	n1WaitDone(t, done, "REPL line "+line, timeout)
}

func n1WaitCond(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func n1NoKilledClaim(t *testing.T, where, text string) {
	t.Helper()
	low := strings.ToLower(text)
	if strings.Contains(low, "command killed") || strings.Contains(low, "[killed]") {
		t.Fatalf("%s still claims command killed: %q", where, text)
	}
}

func n1SingleExecAudit(t *testing.T, h *n1ReplHarness) clientAuditEntry {
	t.Helper()
	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 audit entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl" || e.Action != "exec" {
		t.Fatalf("unexpected audit entry source/action: %+v", e)
	}
	return e
}

// ---------- A2：REPL exec 发送失败 / 流式输出 / 取消确认 ----------

func TestN1ReplExecSendFailureNotSent(t *testing.T) {
	c := newIdleCtl() // conn == nil：c.send 必然返回 connection is not initialized
	h := n1NewReplHarness(t, c, nil)
	n1RunLine(t, h, "exec -y echo hi", 3*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "not sent") || !strings.Contains(out, "not executed") {
		t.Fatalf("send failure must state not sent/not executed: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitFailed {
		t.Fatalf("not-sent exec must not audit OK: %+v", e)
	}
	if !strings.Contains(e.Error, "not sent") || !strings.Contains(e.Error, "not executed") {
		t.Fatalf("audit error must match console truth: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecStreamsOutputAndAuditsSuccess(t *testing.T) {
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y echo hi")
		close(done)
	}()
	req := hub.next(t, "exec request")
	if req.T != "exec" || req.Cmd != "echo hi" {
		t.Fatalf("unexpected exec wire request: %+v", req)
	}
	c.routeMsg(wa.Msg{T: "out", ID: req.ID, Agent: "node1", D: "hello-repl "})
	c.routeMsg(wa.Msg{T: "eout", ID: req.ID, Agent: "node1", E: "warn-repl"})
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 0})
	n1WaitDone(t, done, "repl exec success", 5*time.Second)

	out := h.out.String()
	for _, want := range []string{"hello-repl ", "warn-repl", "[exit 0]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stream output missing %q: %q", want, out)
		}
	}
	e := n1SingleExecAudit(t, h)
	if !e.OK || e.ExitCode != exitOK || e.Error != "" {
		t.Fatalf("successful exec audit mismatch: %+v", e)
	}
}

func TestN1ReplExecTimeoutCancelConfirmed(t *testing.T) {
	setExecTestWaits(t, 500*time.Millisecond, 5*time.Millisecond)
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 25ms ping -n 30 127.0.0.1")
		close(done)
	}()
	req := hub.next(t, "exec request")
	kill := hub.next(t, "kill request")
	if kill.T != "kill" || kill.ID != req.ID {
		t.Fatalf("unexpected kill request: %+v", kill)
	}
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "node1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 1})
	n1WaitDone(t, done, "repl exec timeout confirmed", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "timeout after 25ms") || !strings.Contains(out, "cancellation confirmed") || !strings.Contains(out, "terminated (exit 1)") {
		t.Fatalf("timeout-confirmed console output unexpected: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitTimeout {
		t.Fatalf("timeout must keep exit 3 and not audit OK: %+v", e)
	}
	if !strings.Contains(e.Error, "timeout after") || !strings.Contains(e.Error, "cancellation confirmed") {
		t.Fatalf("audit error not consistent with confirmed cancellation: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecTimeoutCancelUnconfirmed(t *testing.T) {
	setExecTestWaits(t, 35*time.Millisecond, 5*time.Millisecond)
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 15ms ping -n 30 127.0.0.1")
		close(done)
	}()
	req := hub.next(t, "exec request")
	_ = hub.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "node1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	n1WaitDone(t, done, "repl exec timeout unconfirmed", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "cancellation requested") || !strings.Contains(out, "not confirmed") || !strings.Contains(out, "may still be running") {
		t.Fatalf("unconfirmed timeout must say so: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitTimeout {
		t.Fatalf("unconfirmed timeout must keep exit 3: %+v", e)
	}
	if !strings.Contains(e.Error, "not confirmed") || !strings.Contains(e.Error, "may still be running") {
		t.Fatalf("audit error must record result unknown: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)

	// 迟到终态：仅在返回后到达，不得改写已经返回的审计/输出。
	before := len(h.auditEntries(t))
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 0})
	if after := len(h.auditEntries(t)); after != before {
		t.Fatalf("late terminal changed audit entries: %d -> %d", before, after)
	}
}

func TestN1ReplExecTimeoutCancelFailed(t *testing.T) {
	setExecTestWaits(t, 400*time.Millisecond, 5*time.Millisecond)
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 15ms ping -n 30 127.0.0.1")
		close(done)
	}()
	req := hub.next(t, "exec request")
	_ = hub.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "node1", OK: false, State: "kill_failed", Msg: "access denied"})
	n1WaitDone(t, done, "repl exec timeout cancel failed", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "cancellation failed") || !strings.Contains(out, "access denied") || !strings.Contains(out, "may still be running") {
		t.Fatalf("cancel failure text unexpected: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitTimeout || !strings.Contains(e.Error, "cancellation failed") {
		t.Fatalf("cancel failure audit mismatch: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecTimeoutKillSendFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		breakConn func(c *ctl)
		want      string
	}{
		{
			name: "not_sent",
			breakConn: func(c *ctl) {
				c.mu.Lock()
				c.conn = nil
				c.mu.Unlock()
			},
			want: "cancellation not sent",
		},
		{
			name: "send_uncertain",
			breakConn: func(c *ctl) {
				_ = c.conn.Close()
			},
			want: "delivery uncertain",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setExecTestWaits(t, 40*time.Millisecond, 5*time.Millisecond)
			c, hub := newFakeExecCtl(t)
			h := n1NewReplHarness(t, c, nil)
			done := make(chan struct{})
			go func() {
				h.r.handleLine("exec -y --timeout 15ms ping -n 30 127.0.0.1")
				close(done)
			}()
			_ = hub.next(t, "exec request")
			tc.breakConn(c)
			n1WaitDone(t, done, "repl exec kill send failure", 5*time.Second)

			out := h.out.String()
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "may still be running") {
				t.Fatalf("kill send failure text unexpected: %q", out)
			}
			n1NoKilledClaim(t, "console", out)
			e := n1SingleExecAudit(t, h)
			if e.OK || e.ExitCode != exitTimeout || !strings.Contains(e.Error, tc.want) {
				t.Fatalf("kill send failure audit mismatch: %+v", e)
			}
			n1NoKilledClaim(t, "audit", e.Error)
		})
	}
}

func TestN1ReplExecCtrlCCancelConfirmed(t *testing.T) {
	setExecTestWaits(t, 500*time.Millisecond, 5*time.Millisecond)
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 5s ping -n 30 127.0.0.1")
		close(done)
	}()
	req := hub.next(t, "exec request")
	h.r.ed.inCh <- 3 // Ctrl-C
	kill := hub.next(t, "kill request after Ctrl-C")
	if kill.T != "kill" || kill.ID != req.ID {
		t.Fatalf("unexpected kill request: %+v", kill)
	}
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "node1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 130})
	n1WaitDone(t, done, "repl exec ctrl-c confirmed", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "interrupted by user") || !strings.Contains(out, "cancellation confirmed") || !strings.Contains(out, "terminated (exit 130)") {
		t.Fatalf("Ctrl-C confirmed output unexpected: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitFailed || !strings.Contains(e.Error, "interrupted by user") || !strings.Contains(e.Error, "terminated (exit 130)") {
		t.Fatalf("Ctrl-C confirmed audit mismatch: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecCtrlCCancelUnconfirmed(t *testing.T) {
	setExecTestWaits(t, 35*time.Millisecond, 5*time.Millisecond)
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 5s ping -n 30 127.0.0.1")
		close(done)
	}()
	req := hub.next(t, "exec request")
	h.r.ed.inCh <- 3 // Ctrl-C
	_ = hub.next(t, "kill request after Ctrl-C")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "node1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	n1WaitDone(t, done, "repl exec ctrl-c unconfirmed", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "interrupted by user") || !strings.Contains(out, "not confirmed") || !strings.Contains(out, "may still be running") {
		t.Fatalf("Ctrl-C unconfirmed output unexpected: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitFailed || !strings.Contains(e.Error, "interrupted by user") || !strings.Contains(e.Error, "not confirmed") {
		t.Fatalf("Ctrl-C unconfirmed audit mismatch: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecDisconnectAfterSend(t *testing.T) {
	c, hub := newFakeExecCtl(t)
	h := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		h.r.handleLine("exec -y --timeout 5s echo hi")
		close(done)
	}()
	_ = hub.next(t, "exec request")
	close(c.doneCh)
	n1WaitDone(t, done, "repl exec disconnect", 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "connection closed") || !strings.Contains(out, "may still be running") {
		t.Fatalf("disconnect must report possible running state: %q", out)
	}
	n1NoKilledClaim(t, "console", out)
	e := n1SingleExecAudit(t, h)
	if e.OK || e.ExitCode != exitNoAgent || !strings.Contains(e.Error, "connection closed") {
		t.Fatalf("disconnect audit mismatch: %+v", e)
	}
	n1NoKilledClaim(t, "audit", e.Error)
}

func TestN1ReplExecDispatchRecognizesKillReceipt(t *testing.T) {
	h := n1NewReplHarness(t, newIdleCtl(), nil)
	c := h.r.getC()
	c.dispatch(wa.Msg{T: "kill", ID: "e-1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	c.dispatch(wa.Msg{T: "kill", ID: "e-1", OK: false, State: "kill_failed", Msg: "access denied"})
	c.dispatch(wa.Msg{T: "kill", ID: "e-1", OK: true, State: "already_exited", Msg: "command already exited"})
	out := h.out.String()
	if !strings.Contains(out, "cancel requested") || !strings.Contains(out, "cancel failed: access denied") || !strings.Contains(out, "already exited") {
		t.Fatalf("dispatch did not surface kill receipts: %q", out)
	}
	n1NoKilledClaim(t, "dispatch output", out)
}

// ---------- F4：REPL get --sync --delete 显式报错、计划绑定、先确认后执行 ----------

func TestN1ReplGetDeleteRequiresExplicitPlanFlags(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("local-extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		line     string
		want     string
		wantPlan bool
	}{
		{"missing_recursive_and_sync", "get -y --delete C:\\remote\\tree " + root, "get --delete requires -r --sync", false},
		{"missing_sync", "get -y -r --delete C:\\remote\\tree " + root, "get --delete requires -r --sync", false},
		{"missing_recursive", "get -y --sync --delete C:\\remote\\tree " + root, "get --delete requires -r --sync", false},
		{"with_tar", "get -y -r --sync --delete --tar C:\\remote\\tree " + root, "get --delete requires -r --sync", false},
		{"missing_local", "get -y -r --sync --delete C:\\remote\\tree", "get --delete requires an explicit local directory", false},
		{"current_dir", "get -y -r --sync --delete C:\\remote\\tree .", "current directory", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fetchCalls, downloadCalls, removeCalls := 0, 0, 0
			n1InstallSyncHooks(t,
				func(agentID, remoteDir string) ([]manifestEntry, error) {
					fetchCalls++
					return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
				},
				n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
				func(p string) error { removeCalls++; return os.Remove(p) },
				nil,
			)
			c := n1SyncCtl()
			h := n1NewReplHarness(t, c, nil)
			n1RunLine(t, h, tc.line, 3*time.Second)
			out := h.out.String()
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output missing %q: %q", tc.want, out)
			}
			if strings.Contains(out, "[gate: confirm]") {
				t.Fatalf("invalid --delete invocation reached the gate prompt: %q", out)
			}
			if tc.wantPlan {
				if fetchCalls != 0 {
					t.Fatalf("invalid local root must be rejected before remote manifest fetch: fetch=%d", fetchCalls)
				}
			} else if fetchCalls != 0 || downloadCalls != 0 || removeCalls != 0 {
				t.Fatalf("invalid --delete invocation had side effects: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
			}
			n1MustExist(t, extra, true)
			if entries := h.auditEntries(t); len(entries) != 0 {
				t.Fatalf("invalid --delete invocation wrote audit entries: %+v", entries)
			}
		})
	}
}

func TestN1ReplGetDeletePlanBindingAndExecution(t *testing.T) {
	root := n1SyncTempRoot(t)
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("local-extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	downloadCalls, removeCalls := 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	h := n1NewReplHarness(t, c, nil)
	n1RunLine(t, h, "get -r --sync --delete -y C:\\remote\\tree "+root, 10*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "[sync-delete]") || !strings.Contains(out, "deleted 1") {
		t.Fatalf("sync-delete result missing from console: %q", out)
	}
	if downloadCalls != 1 || removeCalls != 1 {
		t.Fatalf("expected one planned download and one planned delete: download=%d remove=%d", downloadCalls, removeCalls)
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), false)
	got, err := os.ReadFile(filepath.Join(root, "keep.txt"))
	if err != nil || string(got) != "remote" {
		t.Fatalf("keep.txt not updated to planned remote content: %q err=%v", string(got), err)
	}

	entries := h.auditEntries(t)
	found := false
	for _, e := range entries {
		if e.Action == "sync-delete" && e.Agent == "node1" {
			found = true
			if e.Source != "repl" || !e.OK || e.ExitCode != exitOK || e.Decision != syncAuditDecisionApplied {
				t.Fatalf("applied audit mismatch: %+v", e)
			}
			for _, want := range []string{"sync-delete remote=", root, "plan="} {
				if !strings.Contains(e.Target, want) {
					t.Fatalf("applied audit target %q missing binding %q", e.Target, want)
				}
			}
		}
	}
	if !found {
		t.Fatalf("no sync-delete applied audit entry: %+v", entries)
	}
}

func TestN1ReplGetDeleteDeclineBindsPlanAndDeletesNothing(t *testing.T) {
	root := n1SyncTempRoot(t)
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("local-extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	ed := &lineEditor{out: io.Discard, prompt: "> ", br: bufio.NewReader(strings.NewReader("n\n"))}
	h := n1NewReplHarness(t, c, ed)
	n1RunLine(t, h, "get -r --sync --delete C:\\remote\\tree "+root, 5*time.Second)

	out := h.out.String()
	if !strings.Contains(out, "[gate: confirm]") || !strings.Contains(out, "sync-delete remote=") || !strings.Contains(out, root) || !strings.Contains(out, "plan=") {
		t.Fatalf("gate prompt must show the plan-bound target/local root/digest: %q", out)
	}
	if !strings.Contains(out, "[cancelled]") {
		t.Fatalf("declined confirmation missing cancelled notice: %q", out)
	}
	if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
		t.Fatalf("plan should be built once, nothing downloaded/deleted: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
	n1MustExist(t, filepath.Join(root, "keep.txt"), true)
	got, err := os.ReadFile(filepath.Join(root, "keep.txt"))
	if err != nil || string(got) != "old" {
		t.Fatalf("declined delete changed keep.txt: %q err=%v", string(got), err)
	}

	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected one decline audit entry, got %+v", entries)
	}
	e := entries[0]
	if e.Action != "sync-delete" || e.Decision != "user_declined" || e.OK || e.ExitCode != exitDenied {
		t.Fatalf("unexpected decline audit entry: %+v", e)
	}
	for _, want := range []string{"sync-delete remote=", root, "plan="} {
		if !strings.Contains(e.Target, want) {
			t.Fatalf("decline audit target %q missing binding %q", e.Target, want)
		}
	}
}

func TestN1ReplGetDeleteBackgroundConfirmsBoundPlanBeforeStart(t *testing.T) {
	t.Run("declined background never starts", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		extra := filepath.Join(root, "extra.txt")
		if err := os.WriteFile(extra, []byte("local-extra"), 0o644); err != nil {
			t.Fatal(err)
		}
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		baseBg := atomic.LoadInt32(&replBgRun)
		c := n1SyncCtl()
		ed := &lineEditor{out: io.Discard, prompt: "> ", br: bufio.NewReader(strings.NewReader("n\n"))}
		h := n1NewReplHarness(t, c, ed)
		n1RunLine(t, h, "get -r --sync --delete --bg C:\\remote\\tree "+root, 5*time.Second)
		if bg := atomic.LoadInt32(&replBgRun); bg != baseBg {
			t.Fatalf("declined --bg delete started a background task: before=%d after=%d", baseBg, bg)
		}
		out := h.out.String()
		if strings.Contains(out, "[bg #") {
			t.Fatalf("declined --bg delete printed background start: %q", out)
		}
		if !strings.Contains(out, "[gate: confirm]") || !strings.Contains(out, "plan=") || !strings.Contains(out, root) {
			t.Fatalf("background delete did not confirm the bound plan: %q", out)
		}
		if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("declined background delete side effects: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustExist(t, extra, true)
		entries := h.auditEntries(t)
		if len(entries) != 1 || entries[0].Decision != "user_declined" || !strings.Contains(entries[0].Target, "plan=") {
			t.Fatalf("declined --bg audit mismatch: %+v", entries)
		}
	})

	t.Run("invalid background delete rejected synchronously", func(t *testing.T) {
		fetchCalls := 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
			},
			nil, nil, nil,
		)
		baseBg := atomic.LoadInt32(&replBgRun)
		h := n1NewReplHarness(t, n1SyncCtl(), nil)
		n1RunLine(t, h, "get -r --sync --delete --bg C:\\remote\\tree", 3*time.Second)
		out := h.out.String()
		if !strings.Contains(out, "get --delete requires an explicit local directory") {
			t.Fatalf("missing local root not reported synchronously: %q", out)
		}
		if strings.Contains(out, "[bg #") || atomic.LoadInt32(&replBgRun) != baseBg || fetchCalls != 0 {
			t.Fatalf("invalid --bg delete had side effects: out=%q bg=%d fetch=%d", out, atomic.LoadInt32(&replBgRun), fetchCalls)
		}
	})

	t.Run("approved background delete runs bound plan", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		extra := filepath.Join(root, "extra.txt")
		if err := os.WriteFile(extra, []byte("local-extra"), 0o644); err != nil {
			t.Fatal(err)
		}
		downloadCalls, removeCalls := 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		baseBg := atomic.LoadInt32(&replBgRun)
		t.Cleanup(func() {
			deadline := time.Now().Add(10 * time.Second)
			for atomic.LoadInt32(&replBgRun) != baseBg && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
		})
		h := n1NewReplHarness(t, n1SyncCtl(), nil)
		n1RunLine(t, h, "get -r --sync --delete --bg -y C:\\remote\\tree "+root, 5*time.Second)
		n1WaitCond(t, "background sync-delete completion", 10*time.Second, func() bool {
			_, err := os.Stat(extra)
			return os.IsNotExist(err) && atomic.LoadInt32(&replBgRun) == baseBg
		})
		out := h.out.String()
		if !strings.Contains(out, "[bg #") || !strings.Contains(out, "[sync-delete]") || !strings.Contains(out, "deleted 1") {
			t.Fatalf("background sync-delete output unexpected: %q", out)
		}
		if downloadCalls != 1 || removeCalls != 1 {
			t.Fatalf("background sync-delete did not run bound plan: download=%d remove=%d", downloadCalls, removeCalls)
		}
		found := false
		for _, e := range h.auditEntries(t) {
			if e.Action == "sync-delete" && e.Decision == syncAuditDecisionApplied && e.OK {
				found = true
				if e.Source != "repl" {
					t.Fatalf("background applied audit source=%q want repl", e.Source)
				}
				for _, want := range []string{root, "plan="} {
					if !strings.Contains(e.Target, want) {
						t.Fatalf("background applied audit target %q missing %q", e.Target, want)
					}
				}
			}
		}
		if !found {
			t.Fatalf("background sync-delete missing applied audit: %+v", h.auditEntries(t))
		}
	})
}

func TestN1ReplGetDeleteRemoteChangeAfterPlanAborts(t *testing.T) {
	root := n1SyncTempRoot(t)
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("local-extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			if fetchCalls == 1 {
				return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
			}
			// 批准后远端新增文件：清单摘要变化，必须中止删除。
			return n1RemoteEntries(map[string]string{"keep.txt": "remote", "added.txt": "new"}), nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	h := n1NewReplHarness(t, n1SyncCtl(), nil)
	n1RunLine(t, h, "get -r --sync --delete -y C:\\remote\\tree "+root, 10*time.Second)
	out := h.out.String()
	if !strings.Contains(out, "sync-delete FAILED") || !strings.Contains(out, "remote manifest changed") {
		t.Fatalf("remote change after plan must abort delete: %q", out)
	}
	if fetchCalls != 2 || downloadCalls != 1 || removeCalls != 0 {
		t.Fatalf("unexpected plan/download/remove calls: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustExist(t, extra, true)
	found := false
	for _, e := range h.auditEntries(t) {
		if e.Action == "sync-delete" && e.Decision == syncAuditDecisionAborted && !e.OK {
			found = true
			if e.Source != "repl" {
				t.Fatalf("aborted audit source=%q want repl", e.Source)
			}
			for _, want := range []string{root, "plan="} {
				if !strings.Contains(e.Target, want) {
					t.Fatalf("aborted audit target %q missing %q", e.Target, want)
				}
			}
		}
	}
	if !found {
		t.Fatalf("aborted sync-delete audit missing: %+v", h.auditEntries(t))
	}
}
