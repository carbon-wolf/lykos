package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestFieldAuditDownload(t *testing.T) {
	for _, late := range []bool{false, true} {
		h := newN11TestHub(t)
		p := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(p, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		clk := newFakeBudgetClock()
		b := newDeadlineBudget(clk, time.Second)
		id := h.Ctl.nextRequestID("get")
		s, e := h.Ctl.openRequest(id, "a", "fbegin", "fchunk", "fend")
		if e != nil {
			t.Fatal(e)
		}
		_, err, code := runWSSDownloadTracked(id, s, p, "remote", 0, time.Second, false, nil, func() error {
			if late {
				clk.Advance(2 * time.Second)
			}
			for _, m := range []wa.Msg{{T: "fbegin", Size: 3, OK: true}, {T: "fchunk", D: "bmV3", Size: 3}, {T: "fend", Size: 3, OK: true, SHA256: sha256Hex([]byte("new"))}} {
				m.ID = id
				m.Agent = "a"
				h.Route(m)
			}
			return nil
		}, b)
		s.release()
		data, _ := os.ReadFile(p)
		t.Logf("late=%v code=%d data=%s err=%v", late, code, data, err)
		if late && (code == 0 || string(data) != "old") {
			t.Error("late download replaced destination")
		}
		if !late && (code != 0 || string(data) != "new") {
			t.Error("normal download failed")
		}
	}
}
func TestFieldAuditJob(t *testing.T) {
	for _, m := range []wa.Msg{{Job: "one", OK: true}, {Job: "two", OK: true}, {Job: "one", OK: false}} {
		h := newN11TestHub(t)
		ch := make(chan *jobStartOut, 1)
		go func() { r, _ := h.Ctl.jobKill("a", "one", 2*time.Second); ch <- r }()
		req := h.Next(t, "job_kill")
		m.ID = req.ID
		m.Agent = req.Agent
		m.State = "exited"
		m.T = "job"
		h.Route(m)
		r := <-ch
		t.Logf("receipt job=%s ok=%v -> ok=%v terminal=%v cancel=%s", m.Job, m.OK, r.OK, r.Terminal, r.Cancel)
		if (m.OK && m.Job == "one") != (r.OK && r.Terminal) {
			t.Error("inconsistent cancellation result")
		}
	}
}
func TestFieldAuditLog(t *testing.T) {
	for _, extra := range []int64{0, 1} {
		h := newN11TestHub(t)
		ch := make(chan *jobLogOut, 1)
		go func() { r, _ := h.Ctl.jobLog("a", "one", false, 3*time.Second, 2<<20); ch <- r }()
		req := h.Next(t, "job_poll")
		h.Route(wa.Msg{ID: req.ID, Agent: req.Agent, T: "job_data", Job: req.Job, OK: true, State: "exited", D: base64.StdEncoding.EncodeToString(make([]byte, 1<<20)), TotOut: (1 << 20) + extra})
		r := <-ch
		t.Logf("received=%d total=%d ok=%v truncated=%v", len(r.Stdout), r.TotOut, r.OK, r.Truncated)
		if r.Truncated != (extra > 0) || !r.OK {
			t.Error("log completeness")
		}
	}
}
func TestFieldAuditPut(t *testing.T) {
	local := filepath.Join(t.TempDir(), "source")
	if e := os.WriteFile(local, []byte("input"), 0600); e != nil {
		t.Fatal(e)
	}
	r, code, stats := n1RunWSSPut(t, local, xferOpts{}, 2*time.Second, []remoteSnapshot{n1AbsentSnapshot(), n1AbsentSnapshot()}, n1WSSPutScript{fendErr: "commit: rename local file: I/O error (target state unknown: stat failed)"}, true)
	t.Logf("code=%d result=%s writes=%d error=%s", code, r.Result, stats.putCalls, r.Error)
	if r.Result != putResultUnknown || stats.putCalls != 1 {
		t.Error("expected unknown and no replay")
	}
}
func TestFieldAuditNodeRefresh(t *testing.T) {
	c := newN11TestHub(t).Ctl
	c.setCurrentAgent("a")
	c.setAgents([]wa.AgentInfo{{ID: "a", Since: 100}})
	a, e := newApproval(c, &replState{c: c}, "a", "put", "remote", "local", xferOpts{})
	if e != nil {
		t.Fatal(e)
	}
	if e = a.validate(xferOpts{}); e != nil {
		t.Fatal(e)
	}
	c.setAgents([]wa.AgentInfo{{ID: "a", Since: 200}})
	if e = a.validate(xferOpts{}); e == nil {
		t.Error("approval still valid after observed node restart")
	}
	c.setCurrentAgent("b")
	if a.validate(xferOpts{}) == nil {
		t.Error("switch control failed")
	}
}
func TestFieldAuditQueue(t *testing.T) {
	h := newN11GatedTestHub(t)
	h.Gate.ArmBlock()
	defer h.Gate.Release()
	done := make(chan error, 1)
	go func() { done <- h.Ctl.send(&wa.Msg{T: "ping", ID: "b1", Agent: "b"}) }()
	h.Gate.WaitBlocked(t, "b")
	opened := make(chan error, 1)
	go func() {
		_, err := h.Ctl.newPutOperation("a", "src", "dst", 0, 25*time.Millisecond, xferOpts{})
		opened <- err
	}()
	select {
	case <-time.After(300 * time.Millisecond):
		t.Error("25 ms operation still waiting for connection snapshot after 300 ms")
		h.Gate.Release()
		<-opened
	case <-opened:
		h.Gate.Release()
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestFieldAuditClassification(t *testing.T) {
	for _, code := range []string{"rx:write: disk full", "handshake-confirm", "relay-wait-timeout"} {
		f := classifyP2PFailureCode(code)
		t.Logf("code=%q category=%s", code, failureLabel(f))
		if (f == failureNetwork) != (code == "relay-wait-timeout") {
			t.Error("unexpected classification")
		}
	}
}

func TestFieldAuditJobPages(t *testing.T) {
	for _, bad := range []bool{false, true} {
		h := newN11TestHub(t)
		ch := make(chan *jobLogOut, 1)
		go func() { r, _ := h.Ctl.jobLog("a", "one", false, 2*time.Second, 4096); ch <- r }()
		req := h.Next(t, "poll")
		m := wa.Msg{T: "job_data", ID: req.ID, Job: req.Job, Agent: "a", State: "exited", OK: true, D: "YQ==", TotOut: 1, TotErr: 1, Resume: true}
		if bad {
			m.D = "!"
		}
		h.Route(m)
		if !bad {
			select {
			case q := <-h.Sent:
				if q.Offset != 1 || q.Size != 0 {
					t.Fatal(q)
				}
				m.ID = q.ID
				m.D = ""
				m.E = "Yg=="
				m.Resume = false
				h.Route(m)
			case <-ch:
				t.Fatal("stopped at first page")
			case <-time.After(3 * time.Second):
				t.Fatal("no second poll")
			}
		}
		r := <-ch
		if bad && (r.OK || !r.Truncated) || !bad && (!r.OK || r.Truncated || r.Stdout != "a" || r.Stderr != "b") {
			t.Fatal(r)
		}
	}
}
func TestFieldAuditDownloadFallback(t *testing.T) {
	old := p2pGetRangeHook
	defer func() { p2pGetRangeHook = old }()
	for _, late := range []bool{true, false} {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		p2pGetRangeHook = func(*ctl, string, string, string, int64, int64, bool, time.Duration, *progressPrinter) (p2pRes, error) {
			if late {
				clk.Advance(2 * time.Second)
				return p2pRes{}, newP2PErrorKind("get", p2pStateFailed, "", "", failureNetwork, errTimeout)
			}
			return p2pRes{}, newP2PErrorKind("get", p2pStateFailed, "", "", failureIntegrity, errP2PFallback)
		}
		path := filepath.Join(t.TempDir(), "dst")
		done := make(chan int, 1)
		go func() { _, code := h.Ctl.getJSON("a", "src", path, 0, 0, time.Second, xferOpts{}); done <- code }()
		select {
		case code := <-done:
			if code == exitOK || late && code != exitTimeout {
				t.Errorf("late=%t code=%d", late, code)
			}
		case m := <-h.Sent:
			h.Route(wa.Msg{T: "err", ID: m.ID, Agent: "a", Msg: "rejected"})
			<-done
			t.Errorf("unexpected %s late=%t", m.T, late)
		case <-time.After(3 * time.Second):
			t.Fatal("stalled")
		}
	}
}

func TestFieldAuditDispatch(t *testing.T) {
	for _, mode := range []string{"source", "switch"} {
		h := newN11TestHub(t)
		c := h.Ctl
		c.setCurrentAgent("a")
		src := filepath.Join(t.TempDir(), "src")
		if e := os.WriteFile(src, []byte("bravo"), 0600); e != nil {
			t.Fatal(e)
		}
		ap, e := newApproval(c, &replState{c: c}, "a", "put", "dst", src, xferOpts{})
		if e != nil {
			t.Fatal(e)
		}
		op, e := c.newPutOperation("a", src, "dst", 0, 300*time.Millisecond, xferOpts{}, withPutApproval(ap))
		if e != nil {
			t.Fatal(e)
		}
		plan := putPlan{sourceSize: 5, sourceSHA: n1SHA("alpha")}
		if mode == "switch" {
			plan.sourceSHA = n1SHA("bravo")
			c.writeAcquireCheck = func() { c.setCurrentAgent("b") }
			c.runWSSPutAttempt(op, plan, &fileOut{}, nil)
			if h.Count("put") != 0 {
				t.Error("dispatched after target switch")
			}
		} else {
			op.runP2PPutAttempt(plan, 0, false)
			if h.Count("p2p") != 0 {
				t.Error("dispatched modified source")
			}
		}
		h.AssertNoExtraFrames(t)
	}
}

func TestFieldAuditStaleList(t *testing.T) {
	h := newN11TestHub(t)
	c := h.Ctl
	first := wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "a", Since: 1}}}
	c.routeMsg(first)
	c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "a", Since: 2}}})
	c.dispatch(first)
	if a := c.agentByID("a"); a == nil || a.Since != 2 {
		t.Fatal("queued notification rolled back newer session")
	}
	ap, err := newApproval(c, nil, "a", "put", "dst", "local", xferOpts{})
	if err != nil {
		t.Fatal(err)
	}
	c.setAgents(nil)
	c.setAgents([]wa.AgentInfo{{ID: "a", Since: 2}})
	if ap.validate(xferOpts{}) == nil {
		t.Fatal("offline/online must invalidate prior approval")
	}
}
func TestFieldAuditUnknownAndTransient(t *testing.T) {
	for _, code := range []string{"rename-fail", wa.CommitUnknownCode} {
		facts := p2pPutAttemptFacts(newP2PError("put", p2pStateFailed, "direct", code, errTimeout))
		if facts.writer == writerStopped || facts.receipt == receiptRejected {
			t.Fatal(code, facts)
		}
	}
	for _, code := range []string{"rx:permission denied", "handshake", "handshake-confirm", "unclassified", "sha-mismatch", "relay-wait-timeout"} {
		err := newP2PError("get", p2pStateFailed, "direct", code, errTimeout)
		if downloadCanFallback(err) != (code == "relay-wait-timeout") {
			t.Fatal(code)
		}
	}
}
func TestFieldAuditPollReceipt(t *testing.T) {
	h := newN11TestHub(t)
	ch := make(chan *jobStartOut, 1)
	go func() { r, _ := h.Ctl.jobKill("a", "one", time.Second); ch <- r }()
	req := h.Next(t, "cancel")
	h.Route(wa.Msg{T: "job", Job: req.Job, Agent: "a", ID: req.ID, OK: true, State: "running"})
	q := h.Next(t, "poll")
	h.Route(wa.Msg{T: "job_data", Job: "other", Agent: "a", ID: q.ID, OK: true, State: "exited"})
	if r := <-ch; r.OK || r.Terminal || !r.ResultUnknown || r.Cancel == cancelConfirmed {
		t.Fatal(r)
	}
}
