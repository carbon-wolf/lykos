package main

import (
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestGate_H1SingleQuoteAndPercentFailClosed(t *testing.T) {
	cases := []string{
		"echo ' & whoami & rem '",
		"echo 'x > C:\\temp\\pwn.txt & rem '",
		"echo 'x | whoami | rem '",
		"echo %X%",
		`echo "%X%"`,
		"echo '%X%'",
	}
	for _, cmd := range cases {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestGate_Tier0ChcpAndNslookupPolicy(t *testing.T) {
	for _, cmd := range []string{"chcp 65001", "nslookup"} {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s", cmd, dec.Tier, dec.Rule)
		}
	}
	for _, cmd := range []string{"chcp", "nslookup example.com"} {
		dec := evaluateExec(cmd)
		if dec.Tier != tierAllow {
			t.Errorf("%q: expected Tier 0 allow, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestReplShell_RemoteErrorClosesSessionAndRecorder(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	recPath := h.r.shellRec.Path()

	h.r.asyncMsg(wa.Msg{T: "err", ID: "sh-test-1", Msg: "agent is running in read-only mode"})

	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatalf("remote error did not close raw shell: shellOn=%v recorder=%v", h.r.shellOn, h.r.shellRec != nil)
	}
	if strings.Contains(h.r.prompt(), "unsafe") {
		t.Fatalf("prompt still marks raw shell after remote error: %q", h.r.prompt())
	}
	if !strings.Contains(h.out.String(), "read-only mode") {
		t.Fatalf("remote error was not shown: %q", h.out.String())
	}
	events := readShellRecord(t, recPath)
	if len(events) == 0 || events[len(events)-1].Event != "session_end" || events[len(events)-1].Reason != "remote_error" {
		t.Fatalf("remote error did not finalize recording: %+v", events)
	}
}

func TestGuideRawShellReturnsFromGuide(t *testing.T) {
	h := newShellHarness(t, strings.NewReader("3\nunsafe\n"))
	resetShellHarnessToREPL(t, h)

	h.r.runGuide()

	if !h.r.shellOn {
		t.Fatalf("guide did not enter raw shell: %q", h.out.String())
	}
	if got := strings.Count(h.out.String(), "=== lyko 新手引导 ==="); got != 1 {
		t.Fatalf("guide redrew its menu after entering raw shell: count=%d output=%q", got, h.out.String())
	}
	if strings.Contains(h.out.String(), "继续引导") {
		t.Fatalf("guide continued after entering raw shell: %q", h.out.String())
	}
	h.r.handleLine(":quit")
	if msgs := h.barrier(t); len(msgs) < 1 || msgs[0].T != "shell_start" {
		t.Fatalf("guide shell_start missing: %s", formatShellWire(msgs))
	}
}

func TestCtlDispatchIgnoresLateShellMessages(t *testing.T) {
	oldConsole := console
	buf := &lockedBuffer{}
	console = buf
	t.Cleanup(func() { console = oldConsole })

	c := &ctl{}
	c.dispatch(wa.Msg{T: "sout", ID: "old-shell", D: "LATE-SOUT"})
	c.dispatch(wa.Msg{T: "shell_exit", ID: "old-shell"})
	if buf.String() != "" {
		t.Fatalf("dispatch printed late raw-shell messages: %q", buf.String())
	}
}

func TestRawShellOpenAudited(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)

	h.r.handleLine("shell --unsafe")
	if !h.r.shellOn || h.r.shellRec == nil {
		t.Fatal("shell --unsafe did not start raw shell")
	}
	recPath := h.r.shellRec.Path()
	sessionID := h.r.shellID
	_ = h.barrier(t)

	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 shell_open audit entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl-shell" || e.Action != "shell_open" || e.Decision != "unsafe_flag" || !e.OK || e.ExitCode != exitOK {
		t.Fatalf("unexpected shell_open audit entry: %+v", e)
	}
	if e.Agent != "node1" || e.Session != sessionID || e.Recording != recPath {
		t.Fatalf("shell_open audit missing session/recording metadata: %+v", e)
	}
}

func TestRawShellRecordingCloseFailureAudited(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	rec := h.r.shellRec
	recPath := rec.Path()
	rec.mu.Lock()
	f := rec.f
	rec.mu.Unlock()
	if err := f.Close(); err != nil {
		t.Fatalf("force-close test recording file: %v", err)
	}

	h.r.finishRawShellReport("test_close_failure", "forced close")

	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 shell_close error audit, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl-shell" || e.Action != "shell_close" || e.Decision != "error" || e.OK || e.ExitCode != exitFailed || e.Error == "" {
		t.Fatalf("unexpected shell_close audit entry: %+v", e)
	}
	if e.Session != "sh-test-1" || e.Recording != recPath || e.Agent != "node1" {
		t.Fatalf("shell_close audit missing metadata: %+v", e)
	}
}
