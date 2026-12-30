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
	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("line was sent without a session recorder: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected one error audit entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != replShellAuditSource || e.Decision != "error" || e.OK {
		t.Fatalf("unexpected missing-recorder audit: %+v", e)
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
