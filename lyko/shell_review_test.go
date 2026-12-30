package main

import (
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestRawShellStaleErrDoesNotCloseCurrentSession(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))

	h.r.asyncMsg(wa.Msg{T: "err", ID: "sh-old-session", Msg: "stale failure"})
	if !h.r.shellOn || h.r.shellID != "sh-test-1" {
		t.Fatalf("stale err closed the current shell session: shellOn=%v id=%q", h.r.shellOn, h.r.shellID)
	}
	h.r.asyncMsg(wa.Msg{T: "err", ID: "sh-test-1", Msg: "remote failure"})
	if h.r.shellOn {
		t.Fatal("matching err did not close the current shell session")
	}
}

func TestHandleShellLineWithoutRecorderAbortsAndAudits(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	rec := h.r.shellRec
	_ = rec.close("test_replaced", "test replaced")
	h.r.shellRec = nil

	h.r.handleShellLine("whoami")

	if h.r.shellOn {
		t.Fatal("missing recorder must end the raw shell session")
	}
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "shell_stop" || msgs[0].ID != "sh-test-1" {
		t.Fatalf("missing recorder must stop remote shell without sending sin: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("expected exec error + shell_close audit entries, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != replShellAuditSource || e.Decision != "error" || e.OK {
		t.Fatalf("unexpected missing-recorder audit: %+v", e)
	}
	if c := entries[1]; c.Action != "shell_close" || c.Decision != "record_error" || !c.OK || c.Session != "sh-test-1" {
		t.Fatalf("missing-recorder shell_close audit wrong: %+v", c)
	}
}

func TestLocalQuitStopFailureAuditedAsNotOK(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	if err := h.client.Close(); err != nil {
		t.Fatalf("close test websocket: %v", err)
	}

	h.r.handleLine(":quit")

	if h.r.shellOn {
		t.Fatal(":quit left shell enabled after stop failure")
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected one shell_close audit entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Action != "shell_close" || e.Decision != "local_quit" || e.OK || e.ExitCode != exitFailed {
		t.Fatalf("local quit stop failure must not be reported as ok: %+v", e)
	}
	if !strings.Contains(e.Error, "shell_stop") {
		t.Fatalf("local quit audit missing shell_stop failure detail: %+v", e)
	}
}

func TestSendFailureAttemptsShellStopAndAuditsFailure(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	if err := h.client.Close(); err != nil {
		t.Fatalf("close test websocket: %v", err)
	}

	h.r.handleLine("whoami")

	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("expected exec error + shell_close audit, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Decision != "error" || e.OK || !strings.Contains(e.Error, "shell_stop") {
		t.Fatalf("send failure audit must record the best-effort shell_stop failure: %+v", e)
	}
}

func TestHandleShellLineAgentOfflineClosesWithAgentOfflineReason(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	h.c.setAgents(nil)

	h.r.handleShellLine("whoami")

	if h.r.shellOn {
		t.Fatal("offline target must close the raw shell session")
	}
	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("line sent to offline target: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	var closeEntry *clientAuditEntry
	for i := range entries {
		if entries[i].Action == "shell_close" {
			closeEntry = &entries[i]
		}
	}
	if closeEntry == nil || closeEntry.Decision != "agent_offline" {
		t.Fatalf("expected shell_close with decision agent_offline, got %+v", entries)
	}
}

func TestReplExitStopsRemoteRawShell(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))

	h.r.run()

	if h.r.shellOn {
		t.Fatal("REPL exit left raw shell enabled")
	}
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "shell_stop" || msgs[0].Agent != "node1" || msgs[0].ID != "sh-test-1" {
		t.Fatalf("REPL exit did not send shell_stop: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Action != "shell_close" || entries[0].Decision != "repl_exit" || !entries[0].OK {
		t.Fatalf("unexpected REPL exit audit: %+v", entries)
	}
}

func TestHandleShellLineWithoutRecorderStopFailureAudited(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	rec := h.r.shellRec
	_ = rec.close("test_replaced", "test replaced")
	h.r.shellRec = nil
	if err := h.client.Close(); err != nil {
		t.Fatalf("close test websocket: %v", err)
	}

	h.r.handleShellLine("whoami")

	if h.r.shellOn {
		t.Fatal("missing recorder must end the raw shell session")
	}
	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("expected exec error + shell_close audit entries, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != replShellAuditSource || e.Decision != "error" || e.OK {
		t.Fatalf("unexpected missing-recorder audit: %+v", e)
	}
	if !strings.Contains(e.Error, "shell_stop send failed") {
		t.Fatalf("stop failure branch not recorded in audit error: %+v", e)
	}
	if c := entries[1]; c.Action != "shell_close" || c.Decision != "record_error" || !c.OK || c.Session != "sh-test-1" {
		t.Fatalf("missing-recorder shell_close audit wrong: %+v", c)
	}
}
