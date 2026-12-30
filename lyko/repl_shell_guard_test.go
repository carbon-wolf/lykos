package main

import (
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestGate_Tier0ArgumentPolicy(t *testing.T) {
	mutating := []string{
		"date 01-01-2030",
		"date",
		"hostname new-name",
		"dmesg -c",
		"dmesg -C",
		"dmesg --clear",
		"journalctl --vacuum-time=1s",
		"journalctl --vacuum-size=10M",
		"journalctl --rotate",
	}
	for _, cmd := range mutating {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s", cmd, dec.Tier, dec.Rule)
		}
	}
	safe := []string{"date /t", "hostname", "dmesg", "journalctl"}
	for _, cmd := range safe {
		dec := evaluateExec(cmd)
		if dec.Tier != tierAllow {
			t.Errorf("%q: expected Tier 0 allow, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestReplShell_SendFailureAuditedAsError(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	if err := h.client.Close(); err != nil {
		t.Fatalf("close test websocket: %v", err)
	}

	h.r.handleLine("whoami")

	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("expected the failed-line error plus shell_close audit, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl-shell" || e.Decision != "error" || e.OK || e.ExitCode != exitFailed || e.Error == "" {
		t.Fatalf("send failure was not audited as an error: %+v", e)
	}
	if c := entries[1]; c.Action != "shell_close" || c.Decision != "send_error" || !c.OK || c.ExitCode != exitOK {
		t.Fatalf("send failure did not emit shell_close send_error audit: %+v", c)
	}
	if h.r.shellOn {
		t.Fatal("send failure must leave raw shell mode")
	}
}

func TestReplShell_StaleAsyncMessagesAreIgnored(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))

	h.r.asyncMsg(wa.Msg{T: "shell_exit", ID: "sh-old-session"})
	if !h.r.shellOn || h.r.shellID != "sh-test-1" {
		t.Fatalf("stale shell_exit closed the current session: shellOn=%v shellID=%q", h.r.shellOn, h.r.shellID)
	}
	h.r.asyncMsg(wa.Msg{T: "sout", ID: "sh-old-session", D: "STALE-OUTPUT"})
	if strings.Contains(h.out.String(), "STALE-OUTPUT") {
		t.Fatalf("stale sout leaked into the current session: %q", h.out.String())
	}

	h.r.asyncMsg(wa.Msg{T: "sout", ID: "sh-test-1", D: "live-output"})
	if !strings.Contains(h.out.String(), "live-output") {
		t.Fatalf("current session output was dropped: %q", h.out.String())
	}
	h.r.asyncMsg(wa.Msg{T: "shell_exit", ID: "sh-test-1"})
	if h.r.shellOn || !strings.Contains(h.out.String(), "[shell exited]") {
		t.Fatalf("matching shell_exit did not close the current session: shellOn=%v output=%q", h.r.shellOn, h.out.String())
	}
}
