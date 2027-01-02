package main

import (
	"bufio"
	"io"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// startBacklogLineShell enters a real raw line shell through the REPL path and
// returns its session ID after draining the shell_start frame from the wire.
func startBacklogLineShell(t *testing.T, h *replShellHarness) string {
	t.Helper()
	resetShellHarnessToREPL(t, h)
	h.r.handleLine("shell --unsafe")
	if !h.r.shellOn || h.r.shellRec == nil {
		t.Fatalf("raw shell did not start: %q", h.out.String())
	}
	sid := h.r.shellID
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].ID != sid {
		t.Fatalf("unexpected shell_start wire frames: %s", formatShellWire(msgs))
	}
	return sid
}

func waitBacklogOutput(t *testing.T, h *replShellHarness, want string, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out := h.out.String()
		if strings.Contains(out, want) {
			return
		}
		if time.Now().After(deadline) {
			tail := out
			if len(tail) > 300 {
				tail = tail[len(tail)-300:]
			}
			t.Fatalf("%s: output did not contain %q; tail=%q", what, want, tail)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func nextBacklogWire(t *testing.T, h *replShellHarness, what string) *wa.Msg {
	t.Helper()
	select {
	case m := <-h.wire:
		return m
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// runBacklogReader starts the real REPL read loop against a blocking local
// stdin, so queued shell frames are consumed by the production path rather than
// by a test-only drain helper.
func runBacklogReader(t *testing.T, h *replShellHarness) (closeInput func(), done <-chan struct{}) {
	t.Helper()
	pr, pw := io.Pipe()
	h.r.ed.br = bufio.NewReader(pr)
	closed := false
	closeFn := func() {
		if !closed {
			closed = true
			_ = pw.Close()
			_ = pr.Close()
		}
	}
	lineDone := make(chan struct{})
	go func() {
		defer close(lineDone)
		_, _ = h.r.readLine()
	}()
	t.Cleanup(closeFn)
	return closeFn, lineDone
}

func waitBacklogReaderDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// TestShellBacklogDoesNotSilentlyLoseExit reproduces the field report with the
// production 4096-frame shared msgCh: 4095 queued outputs + shell_exit fit, but
// 4096/4097 outputs previously dropped shell_exit silently and left droppedFrameCount at 0.
// After the session-inbox fix the same backlog either completes normally (4095)
// or ends the session explicitly with an overflow report and non-zero drop count.
func TestShellBacklogDoesNotSilentlyLoseExit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outputs  int
		overflow bool
	}{
		{name: "4095 fits with exit", outputs: 4095},
		{name: "4096 must report overflow", outputs: 4096, overflow: true},
		{name: "4097 must report overflow", outputs: 4097, overflow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newShellHarness(t, strings.NewReader(""))
			// Match production capacity: the bug only appears once this fills.
			h.c.msgCh = make(chan wa.Msg, 4096)
			h.c.routes = map[string]*routeEnt{}
			resetShellHarnessToREPL(t, h)
			h.r.handleLine("shell --unsafe")
			if !h.r.shellOn || h.r.shellRec == nil {
				t.Fatalf("raw shell did not start: %q", h.out.String())
			}
			sid := h.r.shellID
			recPath := h.r.shellRec.Path()
			if msgs := h.barrier(t); len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].ID != sid {
				t.Fatalf("unexpected shell_start wire frames: %s", formatShellWire(msgs))
			}

			// No reader is running yet: this is the real backlog condition.
			for i := 0; i < tc.outputs; i++ {
				h.c.routeMsg(wa.Msg{T: "sout", ID: sid, Agent: "node1", D: "x"})
			}
			h.c.routeMsg(wa.Msg{T: "shell_exit", ID: sid, Agent: "node1"})
			if !tc.overflow && h.c.droppedFrameCount() != 0 {
				t.Fatalf("in-capacity backlog counted %d dropped frames", h.c.droppedFrameCount())
			}

			closeInput, done := runBacklogReader(t, h)
			want := "[shell exited]"
			if tc.overflow {
				want = "output incomplete"
			}
			waitBacklogOutput(t, h, want, "backlog consumer")
			closeInput()
			waitBacklogReaderDone(t, done, "backlog reader")

			if h.r.shellOn || h.r.shellRec != nil {
				t.Fatalf("session left active after backlog: shellOn=%v rec=%v", h.r.shellOn, h.r.shellRec != nil)
			}
			entries := h.auditEntries(t)
			if len(entries) != 2 {
				t.Fatalf("expected shell_open + shell_close audits, got %d: %+v", len(entries), entries)
			}
			closeEntry := entries[len(entries)-1]
			if closeEntry.Action != "shell_close" || closeEntry.Session != sid {
				t.Fatalf("unexpected shell_close audit: %+v", closeEntry)
			}
			events := readShellRecord(t, recPath)
			end := events[len(events)-1]
			if end.Event != "session_end" {
				t.Fatalf("recording was not finalized: %+v", end)
			}
			if tc.overflow {
				if closeEntry.OK || closeEntry.Decision != "output_overflow" || closeEntry.Error == "" {
					t.Fatalf("overflow close audit is not explicit: %+v", closeEntry)
				}
				if end.Reason != "output_overflow" || end.Error == "" {
					t.Fatalf("overflow recording end is not explicit: %+v", end)
				}
				if out := h.out.String(); !strings.Contains(out, "exit status unknown") || !strings.Contains(out, "queue overflow") {
					t.Fatalf("overflow was not visible to the operator: %q", out)
				}
				if got := h.c.droppedFrameCount(); got < 1 {
					t.Fatalf("overflow drop count stayed at %d", got)
				}
				if m := nextBacklogWire(t, h, "shell_stop after overflow"); m.T != "shell_stop" || m.ID != sid || m.Agent != "node1" {
					t.Fatalf("overflow did not attempt to stop the remote shell: %+v", m)
				}
				if got := h.c.activeRequestCount(); got != 0 {
					t.Fatalf("overflow left %d active shell subscription(s)", got)
				}
			} else {
				if !closeEntry.OK || closeEntry.Decision != "remote_exit" || end.Reason != "remote_exit" {
					t.Fatalf("normal backlog exit was not clean: audit=%+v record=%+v", closeEntry, end)
				}
				if got := h.c.droppedFrameCount(); got != 0 {
					t.Fatalf("normal backlog counted %d dropped frames", got)
				}
				if got := h.c.activeRequestCount(); got != 0 {
					t.Fatalf("normal exit left %d active shell subscription(s)", got)
				}
			}
		})
	}
}

// TestShellSessionUsesOwnedInbox checks that a started shell owns a tracked
// per-session inbox before shell_start, releases it on quit, and that late
// frames cannot recreate a legacy route or leak into the shared REPL channel.
func TestShellSessionUsesOwnedInbox(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	h.c.routes = map[string]*routeEnt{}
	sid := startBacklogLineShell(t, h)
	if got := h.c.activeRequestCount(); got != 1 || h.c.requests[sid] == nil {
		t.Fatalf("shell session has no owned inbox: active=%d requests=%d", got, len(h.c.requests))
	}
	h.r.handleLine(":quit")
	if got := h.c.activeRequestCount(); got != 0 {
		t.Fatalf("local quit left %d active subscription(s)", got)
	}
	before := h.c.droppedFrameCount()
	h.c.routeMsg(wa.Msg{T: "sout", ID: sid, Agent: "node1", D: "late"})
	h.c.routeMsg(wa.Msg{T: "shell_exit", ID: sid, Agent: "node1"})
	if got := h.c.droppedFrameCount() - before; got != 2 {
		t.Fatalf("late shell frames counted %d drops, want 2", got)
	}
	if len(h.c.routes) != 0 {
		t.Fatalf("late shell frames recreated legacy routes: %d", len(h.c.routes))
	}
	select {
	case m := <-h.c.msgCh:
		t.Fatalf("late shell frame leaked into shared msgCh: %+v", m)
	default:
	}
}

// TestPTYShellBacklogDoesNotBlockSharedMsgCh routes PTY output and shell_exit
// through routeMsg while the shared msgCh is full of unrelated frames. The PTY
// loop must consume its owned inbox and exit cleanly without relying on msgCh.
func TestPTYShellBacklogDoesNotBlockSharedMsgCh(t *testing.T) {
	pinPTYSizeForTest(t)
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	h.r.ed.raw = true
	h.r.ed.inCh = make(chan byte, 32)
	h.c.agents = []wa.AgentInfo{{ID: "node1", Ver: "litenode/0.5.0", Since: 1}}
	h.c.setAgents(h.c.agentSnapshot())
	h.c.setCurrentAgent("node1")
	for i := 0; i < cap(h.c.msgCh); i++ {
		h.c.msgCh <- wa.Msg{T: "msg", Msg: "unrelated"}
	}

	h.r.startUnsafeRawShellMode(true)
	if !h.r.shellOn || !h.r.shellPTY {
		t.Fatalf("PTY shell did not start: %q", h.out.String())
	}
	sid := h.r.shellID
	done := make(chan struct{})
	go func() {
		h.r.runPTYShell()
		close(done)
	}()
	h.c.routeMsg(wa.Msg{T: "sout", ID: sid, Agent: "node1", D: "PTY-INBOX-\x1b[31mOK\x1b[0m\r\n"})
	h.c.routeMsg(wa.Msg{T: "shell_exit", ID: sid, Agent: "node1"})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("PTY loop did not exit; shared msgCh backlog blocked its terminal frame")
	}
	if h.r.shellOn || h.r.shellPTY {
		t.Fatalf("PTY state left active: shellOn=%v pty=%v", h.r.shellOn, h.r.shellPTY)
	}
	if out := h.out.String(); !strings.Contains(out, "PTY-INBOX-\x1b[31mOK") {
		t.Fatalf("PTY output from owned inbox was not rendered: %q", out)
	}
	if got := h.c.activeRequestCount(); got != 0 {
		t.Fatalf("PTY exit left %d active subscription(s)", got)
	}
}
