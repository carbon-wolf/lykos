package main

import (
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// R3 audit/recording gap matrix: whenever a response stream cannot be kept
// whole, the operator, the JSON result and the local audit entry must all say
// so explicitly. Silent truncation or a clean "exit 0" over a partial stream is
// the gap this matrix guards against.

// REPL exec: overflowing the owned response subscription must end the command
// as an explicit unknown result and write a non-OK audit entry.
func TestFieldR3REPLExecOverflowAuditsUnknown(t *testing.T) {
	h := newN11TestHub(t)
	h.Ctl.setAgents([]wa.AgentInfo{{ID: "agent-1"}})
	h.Ctl.cur = "agent-1"
	harness := n1NewReplHarness(t, h.Ctl, nil)
	done := make(chan struct{})
	go func() {
		harness.r.handleLine("exec -y --timeout 5s echo hi")
		close(done)
	}()
	req := h.Next(t, "exec request")
	if req.T != "exec" {
		t.Fatalf("unexpected exec request: %+v", req)
	}
	// Fill the 1024-message subscription queue without the consumer draining it.
	big := strings.Repeat("x", 64<<10)
	for i := 0; i < 1100; i++ {
		h.Route(wa.Msg{T: "out", ID: req.ID, Agent: "agent-1", D: big})
	}
	n1WaitDone(t, done, "REPL exec overflow", 10*time.Second)
	entries := harness.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d want 1: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Action != "exec" || e.OK || e.ExitCode == exitOK {
		t.Fatalf("overflow audit must be a failed, non-OK entry: %+v", e)
	}
	if !strings.Contains(strings.ToLower(e.Error), "result unknown") {
		t.Fatalf("overflow audit error must say result unknown: %q", e.Error)
	}
	if h.Ctl.droppedFrameCount() == 0 {
		t.Fatal("overflow frames were not counted")
	}
	if got := h.Ctl.activeRequestCount(); got != 0 {
		t.Fatalf("overflow left %d active subscription(s)", got)
	}
}

// CLI jobLog: truncation from the --max byte cap must be visible in the JSON
// result (truncated=true) even when the job itself exited cleanly.
func TestFieldR3JobLogAuditTruncationVisible(t *testing.T) {
	h := newN11TestHub(t)
	type result struct {
		res  *jobLogOut
		code int
	}
	done := make(chan result, 1)
	go func() {
		res, code := h.Ctl.jobLog("agent-1", "job1", false, 5*time.Second, 8)
		done <- result{res, code}
	}()
	req := h.Next(t, "job_poll")
	h.Route(wa.Msg{T: "job_data", ID: req.ID, Agent: "agent-1", Job: "job1", OK: true, State: "exited",
		D: "MTIzNDU2Nzg5MGFiY2RlZg==", TotOut: 16}) // "1234567890abcdef"
	got := waitResult(t, done, "jobLog truncation")
	if got.code != exitOK || got.res == nil || !got.res.OK {
		t.Fatalf("jobLog code=%d res=%+v", got.code, got.res)
	}
	if !got.res.Truncated || got.res.Stdout != "12345678" || got.res.TotOut != 16 {
		t.Fatalf("truncation not reported: truncated=%v stdout=%q totOut=%d", got.res.Truncated, got.res.Stdout, got.res.TotOut)
	}
}

// Watch consumes agent snapshots from its own bounded channel. When snapshots
// are dropped under pressure the gap counter must rise so the watcher can end
// with an explicit "watch incomplete" error instead of silently missing a
// transition.
func TestFieldR3WatchSnapshotGapCounted(t *testing.T) {
	c := &ctl{agCh: make(chan wa.Msg, 1), msgCh: make(chan wa.Msg, 1), doneCh: make(chan struct{})}
	c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "a"}}})
	c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "b"}}})
	if got := c.agentGaps.Load(); got != 1 {
		t.Fatalf("agent gaps=%d want 1 (older snapshot dropped)", got)
	}
	if m := <-c.agCh; m.List[0].ID != "b" {
		t.Fatalf("kept stale snapshot %q", m.List[0].ID)
	}
}
