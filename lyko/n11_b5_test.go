package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ============================================================================
// N1.1 B5 回归：唯一 put 决策/编排、真实预算/取消/连接代次/批准绑定、回执丢失
// 零重放。所有“实际业务帧次数”来自真实写出的 put/fchunk/fend 帧或服务端读取
// 计数（newN11TestHub / n1RunWSSPut），不使用 sleep 猜时序。
// ============================================================================

// ---------- TestN11PutDecision：纯决策表 ----------

func TestN11PutDecision(t *testing.T) {
	old := n1OldSnapshot("old!!")
	basePlan := putPlan{
		sourceSize: 5, sourceSHA: n1SHA("hello"), baseline: old,
		nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true},
	}
	fullBudget := retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true}
	committedFacts := attemptFacts{delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped}
	notSentNetwork := attemptFacts{
		delivery: deliveryNotSent, receipt: receiptNone, writer: writerNotStarted,
		failure: failureNetwork, observation: targetSameBaseline,
	}
	rejectedNetwork := attemptFacts{
		delivery: deliverySent, receipt: receiptRejected, writer: writerStopped,
		failure: failureNetwork, observation: targetSameBaseline,
	}
	unknownNoReceipt := attemptFacts{
		delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive,
		failure: failureNetwork, observation: targetSameBaseline,
	}
	withRetry := func(base retryBudget, mutate func(*retryBudget)) retryBudget {
		b := base
		mutate(&b)
		return b
	}
	withPlan := func(mutate func(*putPlan)) putPlan {
		p := basePlan
		p.tried = map[writePath]bool{writePathP2P: true}
		mutate(&p)
		return p
	}
	withFacts := func(base attemptFacts, mutate func(*attemptFacts)) attemptFacts {
		f := base
		mutate(&f)
		return f
	}

	for _, tc := range []struct {
		name       string
		plan       putPlan
		facts      attemptFacts
		budget     retryBudget
		wantResult putResult
		wantNext   writePath
	}{
		{"matched-positive-receipt-commits", basePlan, committedFacts, retryBudget{}, putResultCommitted, ""},
		{"positive-receipt-without-dispatched-write", basePlan,
			withFacts(committedFacts, func(f *attemptFacts) { f.delivery = deliveryUncertain }), retryBudget{}, putResultUnknown, ""},
		{"positive-receipt-with-integrity-failure", basePlan,
			withFacts(committedFacts, func(f *attemptFacts) { f.failure = failureIntegrity }), retryBudget{}, putResultUnknown, ""},
		{"positive-receipt-plus-explicit-conflict-is-contradictory", basePlan,
			withFacts(committedFacts, func(f *attemptFacts) { f.explicitConflict = true }), fullBudget, putResultUnknown, ""},
		{"explicit-conflict-beats-expected-content", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: failureConflict, explicitConflict: true, observation: targetExpected},
			fullBudget, putResultConflict, ""},
		{"contradictory-receipt-is-unknown", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity, observation: targetExpected},
			fullBudget, putResultUnknown, ""},
		{"disappeared-target-is-conflict", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork, observation: targetChanged},
			fullBudget, putResultConflict, ""},
		{"lost-receipt-not-retried-even-if-baseline-unchanged", basePlan, unknownNoReceipt, fullBudget, putResultUnknown, ""},
		{"lost-receipt-not-retried-if-target-now-expected", basePlan,
			withFacts(unknownNoReceipt, func(f *attemptFacts) { f.observation = targetExpected }), fullBudget, putResultUnknown, ""},
		{"lost-receipt-not-retried-if-target-missing", basePlan,
			withFacts(unknownNoReceipt, func(f *attemptFacts) { f.observation = targetUnknown }), fullBudget, putResultUnknown, ""},
		{"rejected-but-writer-may-be-active-is-unknown", basePlan,
			withFacts(rejectedNetwork, func(f *attemptFacts) { f.writer = writerMaybeActive }), fullBudget, putResultUnknown, ""},
		{"not-sent-transient-network-allows-one-switch", basePlan, notSentNetwork, fullBudget, putResultNotCommitted, writePathWSS},
		{"rejected-stopped-transient-network-allows-one-switch", basePlan, rejectedNetwork, fullBudget, putResultNotCommitted, writePathWSS},
		{"retry-budget-exhausted", basePlan, rejectedNetwork,
			withRetry(fullBudget, func(b *retryBudget) { b.Remaining = 0 }), putResultNotCommitted, ""},
		{"source-changed", basePlan, rejectedNetwork,
			withRetry(fullBudget, func(b *retryBudget) { b.SourceUnchanged = false }), putResultNotCommitted, ""},
		{"link-changed", basePlan, rejectedNetwork,
			withRetry(fullBudget, func(b *retryBudget) { b.LinkUnchanged = false }), putResultNotCommitted, ""},
		{"approval-invalid", basePlan, rejectedNetwork,
			withRetry(fullBudget, func(b *retryBudget) { b.ApprovalOK = false }), putResultNotCommitted, ""},
		{"alternate-path-already-tried", withPlan(func(p *putPlan) { p.tried[writePathWSS] = true }),
			rejectedNetwork, fullBudget, putResultNotCommitted, ""},
		{"no-alternate-path", withPlan(func(p *putPlan) { p.nextPath = "" }),
			rejectedNetwork, fullBudget, putResultNotCommitted, ""},
		{"precondition-unconfirmed", basePlan,
			withFacts(rejectedNetwork, func(f *attemptFacts) { f.observation = targetUnknown }), fullBudget, putResultNotCommitted, ""},
		{"uncommitted-but-target-now-expected-by-other-is-conflict", basePlan,
			withFacts(rejectedNetwork, func(f *attemptFacts) { f.observation = targetExpected }), fullBudget, putResultConflict, ""},
		{"failure-not-transient-network", basePlan,
			withFacts(rejectedNetwork, func(f *attemptFacts) { f.failure = failureNone }), fullBudget, putResultNotCommitted, ""},
		{"integrity-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureIntegrity }), fullBudget, putResultNotCommitted, ""},
		{"permission-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failurePermission }), fullBudget, putResultNotCommitted, ""},
		{"identity-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureIdentity }), fullBudget, putResultNotCommitted, ""},
		{"certificate-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureCertificate }), fullBudget, putResultNotCommitted, ""},
		{"protocol-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureProtocol }), fullBudget, putResultNotCommitted, ""},
		{"local-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureLocal }), fullBudget, putResultNotCommitted, ""},
		{"cancelled-failure-never-retries", basePlan,
			withFacts(notSentNetwork, func(f *attemptFacts) { f.failure = failureCancel }), fullBudget, putResultNotCommitted, ""},
		{"commit-impossible-local-stops", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureLocal, commitImpossible: true},
			fullBudget, putResultNotCommitted, ""},
		{"commit-impossible-integrity-stops", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureIntegrity, commitImpossible: true},
			fullBudget, putResultNotCommitted, ""},
		{"cancelled-with-active-writer-is-unknown", basePlan,
			attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureCancel, observation: targetSameBaseline},
			fullBudget, putResultUnknown, ""},
		{"tried-map-nil-is-safe", putPlan{sourceSize: 5, sourceSHA: n1SHA("hello"), baseline: old, nextPath: writePathWSS},
			rejectedNetwork, fullBudget, putResultNotCommitted, writePathWSS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decidePut(tc.plan, tc.facts, tc.budget)
			if got.conclusion != tc.wantResult || got.nextPath != tc.wantNext {
				t.Fatalf("decidePut = {%s next=%q reason=%q}, want {%s next=%q}",
					got.conclusion, got.nextPath, got.reason, tc.wantResult, tc.wantNext)
			}
			if tc.wantResult != putResultCommitted && tc.wantResult != putResultConflict && got.reason == "" {
				t.Fatal("non-committed decision must carry a reason")
			}
		})
	}
}

// ---------- TestN11PutDecision（编排/绑定）：真实预算、取消、连接代次、批准 ----------

func n11B5OverrideSnapshot(t *testing.T, fn func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot) {
	t.Helper()
	old := putSnapshotRemoteHook
	putSnapshotRemoteHook = fn
	t.Cleanup(func() { putSnapshotRemoteHook = old })
}

func n11B5OverrideP2P(t *testing.T, fn func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error)) {
	t.Helper()
	old := putP2PFileHook
	putP2PFileHook = fn
	t.Cleanup(func() { putP2PFileHook = old })
}

func n11B5OverrideWSS(t *testing.T, fn func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int)) {
	t.Helper()
	old := putWSSHook
	putWSSHook = fn
	t.Cleanup(func() { putWSSHook = old })
}

func n11B5Input(t *testing.T, content string) (local, sum string, size int64) {
	t.Helper()
	return n1LocalInput(t, content)
}

func n11B5AwaitFend(t *testing.T, h *n11TestHub) wa.Msg {
	t.Helper()
	for {
		m := h.Next(t, "chunk/fend frame")
		switch m.T {
		case "fchunk":
			continue
		case "fend":
			return m
		default:
			t.Fatalf("unexpected frame while uploading: %+v", m)
		}
	}
}

func TestN11PutDecisionBindings(t *testing.T) {
	const content = "n11 binding payload"
	oldSnap := n1OldSnapshot("old-remote-content")

	t.Run("budget-exhausted-after-p2p-failure-starts-nothing", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		local, _, _ := n11B5Input(t, content)
		var snapCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		var p2pCalls atomic.Int64
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			clk.Advance(100 * time.Millisecond) // exhaust the shared budget
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 100*time.Millisecond, xferOpts{})
		if code != exitTimeout || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("expired budget after P2P failure: code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "wait budget exhausted") {
			t.Fatalf("error should explain exhausted budget and zero new attempt: %q", res.Error)
		}
		if snapCalls.Load() != 1 || p2pCalls.Load() != 1 {
			t.Fatalf("snapshot/p2p calls = %d/%d, want baseline only 1/1 (no new observe)", snapCalls.Load(), p2pCalls.Load())
		}
		if h.Total() != 0 || h.Count("put") != 0 || h.Count("stat") != 0 {
			t.Fatalf("expired budget wrote business/stat frames: total=%d put=%d stat=%d", h.Total(), h.Count("put"), h.Count("stat"))
		}
	})

	t.Run("context-cancelled-before-dispatch-starts-nothing", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		local, _, _ := n11B5Input(t, content)
		var snapCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, time.Second, xferOpts{}, withPutContext(ctx))
		if code == exitOK || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("cancelled operation must not succeed: code=%d res=%+v", code, res)
		}
		if !strings.Contains(strings.ToLower(res.Error), "cancel") || !strings.Contains(res.Error, "not sent") {
			t.Fatalf("error should explain cancelled/not-sent: %q", res.Error)
		}
		if snapCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("cancelled operation started work: snapCalls=%d frames=%d", snapCalls.Load(), h.Total())
		}
	})

	t.Run("budget-expired-by-baseline-stops-before-p2p-and-wss", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		local, _, _ := n11B5Input(t, content)
		var snapCalls, p2pCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			clk.Advance(100 * time.Millisecond) // the baseline read consumes the whole budget
			return oldSnap
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("p2p must not be dispatched after budget expiry")
		})
		res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 100*time.Millisecond, xferOpts{})
		if code != exitTimeout || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("budget expired by baseline: code=%d res=%+v", code, res)
		}
		if snapCalls.Load() != 1 || p2pCalls.Load() != 0 {
			t.Fatalf("snapshot/p2p calls = %d/%d, want baseline only 1/0", snapCalls.Load(), p2pCalls.Load())
		}
		if h.Total() != 0 {
			t.Fatalf("expired budget by baseline wrote %d frame(s)", h.Total())
		}
	})

	t.Run("context-cancelled-during-fend-wait-no-stat-no-success", func(t *testing.T) {
		local, sum, size := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1OldSnapshot("remote-old")
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 2*time.Second,
				xferOpts{Path: pathPolicy{RelayOnly: true}}, withPutContext(ctx))
			done <- result{res, code}
		}()
		put := h.Next(t, "put request")
		if put.T != "put" {
			t.Fatalf("unexpected first frame: %+v", put)
		}
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
		fend := n11B5AwaitFend(t, h)
		cancel()
		select {
		case r := <-done:
			if r.code == exitOK || r.res == nil || r.res.OK || r.res.Result != putResultUnknown {
				t.Fatalf("cancelled fend wait must stay unknown/failure: code=%d res=%+v", r.code, r.res)
			}
			if !strings.Contains(strings.ToLower(r.res.Error), "cancel") {
				t.Fatalf("error should explain cancellation: %q", r.res.Error)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("putJSON did not return after cancellation")
		}
		if h.Count("put") != 1 || h.Count("fend") != 1 || h.Count("stat") != 0 {
			t.Fatalf("cancelled fend wait frames: put=%d fend=%d stat=%d, want 1/1/0", h.Count("put"), h.Count("fend"), h.Count("stat"))
		}
		if fend.Size != size || fend.SHA256 != sum {
			t.Fatalf("fend frame did not carry full size/sha: %+v", fend)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("approval-invalid-at-start-zero-frames", func(t *testing.T) {
		c := &ctl{cur: "agent-1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r := &replState{c: c}
		local, _, _ := n11B5Input(t, content)
		opts := xferOpts{Path: pathPolicy{RelayOnly: true}}
		ap, aerr := newApproval(c, r, "agent-1", "put", "remote/x", local, opts)
		if aerr != nil {
			t.Fatal(aerr)
		}
		c.setCurrentAgent("agent-2") // target changed after approval
		var snapCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap))
		if code != exitDenied || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("invalid approval must be denied before dispatch: code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "approval invalid") || !strings.Contains(res.Error, "nothing was sent") {
			t.Fatalf("error should explain approval denial: %q", res.Error)
		}
		if snapCalls.Load() != 0 {
			t.Fatalf("invalid approval started %d snapshot(s)", snapCalls.Load())
		}
	})

	t.Run("approval-invalidated-during-p2p-attempt-blocks-fallback", func(t *testing.T) {
		c := &ctl{cur: "agent-1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r := &replState{c: c}
		local, _, _ := n11B5Input(t, content)
		opts := xferOpts{}
		ap, aerr := newApproval(c, r, "agent-1", "put", "remote/x", local, opts)
		if aerr != nil {
			t.Fatal(aerr)
		}
		var snapCalls, wssCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			r.setC(&ctl{cur: "agent-1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}) // reconnect = new generation
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK = true
			res.Result = putResultCommitted
			return res, exitOK
		})
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, opts, withPutApproval(ap))
		if code == exitOK || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("approval invalidation must block fallback: code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "approval or visibility policy no longer allows") {
			t.Fatalf("error should explain approval-blocked fallback: %q", res.Error)
		}
		if wssCalls.Load() != 0 {
			t.Fatalf("WSS attempt was started after approval invalidation: %d", wssCalls.Load())
		}
		// L3：批准失效后不得再发起只读观察/stat；baseline 是批准有效时取得的唯一一次。
		if snapCalls.Load() != 1 {
			t.Fatalf("approval-invalidated attempt must not start a read-only observation: snapCalls=%d, want 1 (baseline only)", snapCalls.Load())
		}
	})

	t.Run("connection-generation-replaced-during-p2p-attempt-blocks-fallback", func(t *testing.T) {
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		local, _, _ := n11B5Input(t, content)
		var snapCalls, wssCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			c.mu.Lock()
			c.doneCh = make(chan struct{}) // new generation channel
			c.mu.Unlock()
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK = true
			res.Result = putResultCommitted
			return res, exitOK
		})
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, xferOpts{})
		if code == exitOK || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("connection generation change must block fallback: code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "connection changed or closed") {
			t.Fatalf("error should explain connection generation refusal: %q", res.Error)
		}
		if wssCalls.Load() != 0 {
			t.Fatalf("WSS attempt was started after connection generation change: %d", wssCalls.Load())
		}
		if snapCalls.Load() != 2 {
			t.Fatalf("snapshot calls = %d, want 2", snapCalls.Load())
		}
	})

	t.Run("source-changed-during-p2p-attempt-blocks-fallback", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		var snapCalls, wssCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return oldSnap
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			if err := os.WriteFile(localPath, []byte("N11 binding payload"), 0o644); err != nil { // same size, different bytes
				t.Errorf("rewrite source: %v", err)
			}
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			return res, exitFailed
		})
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, xferOpts{})
		if code == exitOK || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("source version change must block fallback: code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "source version changed") {
			t.Fatalf("error should explain source-version refusal: %q", res.Error)
		}
		if wssCalls.Load() != 0 || snapCalls.Load() != 2 {
			t.Fatalf("wss/snapshot calls = %d/%d, want 0/2", wssCalls.Load(), snapCalls.Load())
		}
	})

	t.Run("p2p-not-sent-failure-falls-back-to-real-wss-once", func(t *testing.T) {
		local, sum, size := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		var snapCalls atomic.Int64
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return n1OldSnapshot("remote-old")
		})
		var p2pCalls atomic.Int64
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 2*time.Second, xferOpts{})
			done <- result{res, code}
		}()
		put := h.Next(t, "WSS put after safe switch")
		if put.T != "put" || put.Path != "remote/x.bin" {
			t.Fatalf("unexpected WSS put frame: %+v", put)
		}
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
		fend := n11B5AwaitFend(t, h)
		h.Route(wa.Msg{T: "fend", ID: fend.ID, Agent: "agent-1", OK: true, Size: size, SHA256: sum})
		var got result
		select {
		case got = <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("putJSON did not return after WSS receipt")
		}
		if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Result != putResultCommitted || got.res.Mode != "wss-relay" {
			t.Fatalf("safe fallback result code=%d res=%+v", got.code, got.res)
		}
		if p2pCalls.Load() != 1 || h.Count("put") != 1 || h.Count("fend") != 1 || h.Count("stat") != 0 {
			t.Fatalf("business frames p2p=%d put=%d fend=%d stat=%d, want 1/1/1/0",
				p2pCalls.Load(), h.Count("put"), h.Count("fend"), h.Count("stat"))
		}
		if snapCalls.Load() != 2 {
			t.Fatalf("snapshot calls = %d, want baseline + pre-retry observation (2)", snapCalls.Load())
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("p2p-success-needs-no-wss-frames", func(t *testing.T) {
		local, sum, size := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1OldSnapshot("remote-old")
		})
		var p2pCalls atomic.Int64
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{SHA256: sum, Size: size, Mode: "direct"}, nil
		})
		res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 2*time.Second, xferOpts{})
		if code != exitOK || !res.OK || res.Result != putResultCommitted || res.Mode != "direct" || !res.Direct {
			t.Fatalf("matched P2P receipt must commit: code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 1 || h.Total() != 0 {
			t.Fatalf("p2p calls=%d hub frames=%d, want 1/0", p2pCalls.Load(), h.Total())
		}
	})

	t.Run("wss-last-path-failure-has-no-third-attempt", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1OldSnapshot("remote-old")
		})
		var p2pCalls atomic.Int64
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 2*time.Second, xferOpts{})
			done <- result{res, code}
		}()
		put := h.Next(t, "only WSS put attempt")
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: false})
		var got result
		select {
		case got = <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("putJSON did not return after fack rejection")
		}
		if got.code == exitOK || got.res == nil || got.res.OK || got.res.Result != putResultNotCommitted {
			t.Fatalf("fack rejection must fail not-committed: code=%d res=%+v", got.code, got.res)
		}
		if p2pCalls.Load() != 1 || h.Count("put") != 1 || h.Total() != 1 {
			t.Fatalf("attempt counts p2p=%d put=%d total=%d, want 1/1/1", p2pCalls.Load(), h.Count("put"), h.Total())
		}
		h.AssertNoExtraFrames(t)
	})
}

// ---------- TestN11ReceiptLost：WSS/P2P 回执丢失与校验失败零重放 ----------

func TestN11ReceiptLost(t *testing.T) {
	const content = "n11 receipt lost payload"
	sum := n1SHA(content)
	size := int64(len(content))
	old := n1OldSnapshot("old-content")
	expected := remoteSnapshot{Known: true, Exists: true, Size: size, SHA256: sum}

	// --- WSS（真实写出 put/fchunk/fend 帧，假节点脚本化回执/沉默） ---
	for _, tc := range []struct {
		name       string
		content    string
		snaps      []remoteSnapshot
		script     n1WSSPutScript
		wantResult putResult
		wantErrSub string
		wantPut    int
		wantChunks int
		wantFend   int
		wantSnaps  int
		timeout    time.Duration // 0 => 250ms (receipt-lost cases need a short real timeout)
	}{
		{
			// 第三方已写入与期望完全相同的内容 + fend 回执丢失：绝不能靠 stat 报成功，
			// 也不得再次派发 put。预算在 fend 等待中耗尽 → 连只读 stat 也不发。
			name: "wss-same-content-third-party-receipt-lost", content: content,
			snaps:      []remoteSnapshot{n1AbsentSnapshot(), expected, expected},
			script:     n1WSSPutScript{silentFend: true},
			wantResult: putResultUnknown, wantErrSub: "unknown",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
		},
		{
			name: "wss-fend-ok-wrong-digest-never-commits", content: content,
			snaps:      []remoteSnapshot{n1AbsentSnapshot(), expected, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size, SHA256: n1SHA("other-content")}},
			wantResult: putResultUnknown, wantErrSub: "sha256 mismatch",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
			timeout: 2 * time.Second,
		},
		{
			name: "wss-fend-ok-false-with-correct-digest", content: content,
			snaps:      []remoteSnapshot{n1AbsentSnapshot(), expected, expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: false, Size: size, SHA256: sum}},
			wantResult: putResultNotCommitted, wantErrSub: "OK=false",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 1,
			timeout: 2 * time.Second,
		},
		{
			// 预算仍有余量时，fend 阶段的 hub 路由错误 + 只读观察发现目标消失 → conflict，
			// 仍不得重发 put 或依赖线上 stat 生成结论。
			name: "wss-hub-route-error-target-disappeared-conflict", content: content,
			snaps:      []remoteSnapshot{old, n1AbsentSnapshot(), expected},
			script:     n1WSSPutScript{fendErr: "no active session for request id"},
			wantResult: putResultConflict, wantErrSub: "target changed",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
			timeout: 2 * time.Second,
		},
		{
			// 唯一兼容分支：肯定 fend 回执 + 长度正确 + 旧端缺摘要，且预算内一次只读核对
			// 确认同目标 size+sha 才可兼容 committed；否则 unknown。
			name: "wss-legacy-positive-receipt-missing-digest-verified", content: content,
			snaps:      []remoteSnapshot{n1AbsentSnapshot(), expected},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size}},
			wantResult: putResultCommitted,
			wantPut:    1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
			timeout: 2 * time.Second,
		},
		{
			name: "wss-legacy-positive-receipt-missing-digest-unverified", content: content,
			snaps:      []remoteSnapshot{n1AbsentSnapshot(), old},
			script:     n1WSSPutScript{fend: &wa.Msg{T: "fend", OK: true, Size: size}},
			wantResult: putResultUnknown, wantErrSub: "legacy",
			wantPut: 1, wantChunks: 1, wantFend: 1, wantSnaps: 2,
			timeout: 2 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := filepath.Join(t.TempDir(), "input.bin")
			if err := os.WriteFile(local, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			wantOK := tc.wantResult == putResultCommitted
			timeout := tc.timeout
			if timeout == 0 {
				timeout = 250 * time.Millisecond
			}
			res, code, stats := n1RunWSSPut(t, local, xferOpts{}, timeout, tc.snaps, tc.script, true)
			if (code == exitOK) != wantOK || res.OK != wantOK {
				t.Fatalf("code=%d ok=%v, want ok=%v: %+v", code, res.OK, wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if tc.wantErrSub != "" && !strings.Contains(strings.ToLower(res.Error), strings.ToLower(tc.wantErrSub)) {
				t.Fatalf("error %q should contain %q", res.Error, tc.wantErrSub)
			}
			if stats.putCalls != tc.wantPut || stats.chunkCalls != tc.wantChunks || stats.fendCalls != tc.wantFend {
				t.Fatalf("business dispatches put/chunk/fend = %d/%d/%d, want %d/%d/%d",
					stats.putCalls, stats.chunkCalls, stats.fendCalls, tc.wantPut, tc.wantChunks, tc.wantFend)
			}
			if stats.statCalls != 0 {
				t.Fatalf("WSS put must not use wire stat to verify/override receipts: stat frames=%d", stats.statCalls)
			}
			if stats.snapCalls != tc.wantSnaps {
				t.Fatalf("snapshot hook calls = %d, want %d", stats.snapCalls, tc.wantSnaps)
			}
		})
	}

	// --- P2P（经 putJSON 真实编排；WSS hook 计数器证明无第二次写入） ---
	for _, tc := range []struct {
		name       string
		snaps      []remoteSnapshot
		p2pRes     p2pRes
		p2pErr     error
		wantResult putResult
		wantWSS    int
		wantSnaps  int
		wantErrSub string
	}{
		{
			// A 的迟到提交与 B 写入同内容对 stat 不可区分：post=expected 仍必须 unknown。
			name: "p2p-same-content-third-party-or-late-commit", snaps: []remoteSnapshot{n1AbsentSnapshot(), expected},
			p2pErr:     &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")},
			wantResult: putResultUnknown, wantWSS: 0, wantSnaps: 2, wantErrSub: "unknown",
		},
		{
			// 旧写者迟到：快照仍是旧基线也不能证明写者停止，不得回退/重放。
			name: "p2p-late-old-writer-baseline-unchanged", snaps: []remoteSnapshot{old, old},
			p2pErr:     &p2pError{Op: "put", State: p2pStateUnknown, Mode: "udp-relay", Err: errors.New("stream timeout")},
			wantResult: putResultUnknown, wantWSS: 0, wantSnaps: 2, wantErrSub: "unknown",
		},
		{
			// 原来存在、事后消失：明确冲突，零重放。
			name: "p2p-target-disappeared", snaps: []remoteSnapshot{old, n1AbsentSnapshot()},
			p2pErr:     &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")},
			wantResult: putResultConflict, wantWSS: 0, wantSnaps: 2, wantErrSub: "target changed",
		},
		{
			// 节点明确 sha-mismatch：明确未提交但完整性失败，绝不换路。
			name: "p2p-node-sha-mismatch", snaps: []remoteSnapshot{n1AbsentSnapshot()},
			p2pErr:     &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "sha-mismatch", Err: errors.New("sha-mismatch")},
			wantResult: putResultNotCommitted, wantWSS: 0, wantSnaps: 1, wantErrSub: "integrity",
		},
		{
			// 节点报告 target-changed 且事后内容等于期望：冲突不得被抹掉。
			name: "p2p-explicit-conflict-with-expected-content", snaps: []remoteSnapshot{old, expected},
			p2pErr:     &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "target-changed", Err: errors.New("target-changed")},
			wantResult: putResultConflict, wantWSS: 0, wantSnaps: 1, wantErrSub: "receiver reported target conflict",
		},
		{
			// 适配器错误地以错误大小/摘要返回成功：矛盾完成证据 → unknown，零重放。
			name: "p2p-adapter-success-wrong-digest", snaps: []remoteSnapshot{n1AbsentSnapshot()},
			p2pRes:     p2pRes{SHA256: n1SHA("other"), Size: size, Mode: "direct"},
			wantResult: putResultUnknown, wantWSS: 0, wantSnaps: 1, wantErrSub: "contradictory",
		},
		{
			// 节点经信令明确拒绝且属于瞬时网络原因、目标仍同基线：唯一一次 WSS 换路。
			name: "p2p-transient-rejection-safe-switch", snaps: []remoteSnapshot{old, old},
			p2pErr:     &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "cand-wait-timeout", Err: errors.New("cand-wait-timeout")},
			wantResult: putResultCommitted, wantWSS: 1, wantSnaps: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, _, _ := n11B5Input(t, content)
			rec := &n1PutHookRecorder{snaps: tc.snaps, p2pRes: tc.p2pRes, p2pErr: tc.p2pErr}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, time.Second, xferOpts{})
			wantOK := tc.wantResult == putResultCommitted
			if (code == exitOK) != wantOK || res.OK != wantOK {
				t.Fatalf("code=%d ok=%v, want ok=%v: %+v", code, res.OK, wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if tc.wantErrSub != "" && !strings.Contains(strings.ToLower(res.Error), strings.ToLower(tc.wantErrSub)) {
				t.Fatalf("error %q should contain %q", res.Error, tc.wantErrSub)
			}
			if rec.p2pCalls != 1 {
				t.Fatalf("p2p attempts = %d, want exactly 1", rec.p2pCalls)
			}
			if rec.wssCalls != tc.wantWSS {
				t.Fatalf("WSS attempts = %d, want %d", rec.wssCalls, tc.wantWSS)
			}
			if rec.snapCalls != tc.wantSnaps {
				t.Fatalf("snapshot calls = %d, want %d", rec.snapCalls, tc.wantSnaps)
			}
		})
	}
}

// ---------- TestN11PutOperationBudgetBindings：op 级预算/取消/代次/批准绑定 ----------

func TestN11PutOperationBudgetBindings(t *testing.T) {
	const content = "n11 op bindings payload"
	clk := newFakeBudgetClock()
	local, sum, size := n11B5Input(t, content)
	var snapCalls atomic.Int64
	n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		snapCalls.Add(1)
		return n1OldSnapshot("old-remote")
	})
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}, budgetClk: clk, cur: "agent-1"}
	op, oerr := c.newPutOperation("agent-1", local, "remote/x", 0, time.Second, xferOpts{})
	if oerr != nil {
		t.Fatalf("newPutOperation: %v", oerr)
	}
	op.budget = newDeadlineBudget(clk, 100*time.Millisecond)
	op.start = clk.Now()
	plan := putPlan{sourceSize: size, sourceSHA: sum, baseline: n1OldSnapshot("old-remote"), nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true}}

	// 全部条件成立：Remaining=1 且四项字段均来自真实核对。
	rb := op.retryBudget(plan)
	if rb.Remaining != 1 || !rb.SourceUnchanged || !rb.LinkUnchanged || !rb.ApprovalOK {
		t.Fatalf("fresh retry budget = %+v, want Remaining=1 and all conditions true", rb)
	}
	if putWaitCancelled(op.ctx, nil) {
		t.Fatal("nil error must not be treated as cancellation")
	}

	// 源变化（同大小不同字节）→ SourceUnchanged=false。
	if err := os.WriteFile(local, []byte("N11 op bindings payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rb := op.retryBudget(plan); rb.SourceUnchanged {
		t.Fatalf("same-size source rewrite was not detected: %+v", rb)
	}
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// B1 approval 失效（动作/目标切换）→ ApprovalOK=false。
	ap := op.approval
	op.approval = &approval{conn: c, agent: "agent-1", action: "get", remote: "remote/x", local: local, opts: op.opts}
	if rb := op.retryBudget(plan); rb.ApprovalOK {
		t.Fatalf("invalid approval still allowed retry: %+v", rb)
	}
	op.approval = ap

	// 连接代次替换 → LinkUnchanged=false。
	oldDone := c.doneCh
	c.mu.Lock()
	c.doneCh = make(chan struct{})
	c.mu.Unlock()
	if rb := op.retryBudget(plan); rb.LinkUnchanged {
		t.Fatalf("replaced doneCh generation still reported link unchanged: %+v", rb)
	}
	c.mu.Lock()
	c.doneCh = oldDone
	c.mu.Unlock()

	// 预算耗尽：不得再发起只读观察/快照，Remaining 归零。
	clk.Advance(100 * time.Millisecond)
	before := snapCalls.Load()
	if _, ok := op.snapshotWithin(10 * time.Second); ok {
		t.Fatal("expired operation budget must not start a new snapshot request")
	}
	if snapCalls.Load() != before {
		t.Fatalf("expired budget called snapshot hook %d time(s)", snapCalls.Load()-before)
	}
	if rb := op.retryBudget(plan); rb.Remaining != 0 {
		t.Fatalf("expired budget still allowed retry: %+v", rb)
	}
	if op.canStartNewRequest() {
		t.Fatal("expired budget reported canStartNewRequest=true")
	}

	// ctx 取消：即使预算未耗尽也不得再发新请求。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	op2, oerr := c.newPutOperation("agent-1", local, "remote/x", 0, time.Second, xferOpts{}, withPutContext(ctx))
	if oerr != nil {
		t.Fatal(oerr)
	}
	op2.budget = newDeadlineBudget(clk, time.Second)
	before = snapCalls.Load()
	if _, ok := op2.snapshotWithin(time.Second); ok {
		t.Fatal("cancelled operation started a snapshot request")
	}
	if snapCalls.Load() != before || op2.canStartNewRequest() {
		t.Fatal("cancelled operation was allowed to start a new request")
	}
	if rb := op2.retryBudget(plan); rb.Remaining != 0 {
		t.Fatalf("cancelled operation still had retry budget: %+v", rb)
	}
}

// TestN11PutLegacyStatWithinBudget：legacy 肯定 fend 缺摘要的一次只读核对也受同一
// 预算约束（timeout 参数 <= 剩余预算），不是固定 10s 新请求。
func TestN11PutLegacyStatWithinBudget(t *testing.T) {
	const content = "legacy stat within budget"
	local, _, _ := n11B5Input(t, content)
	clk := newFakeBudgetClock()
	var muTimeout []time.Duration
	n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		muTimeout = append(muTimeout, timeout)
		if len(muTimeout) == 1 {
			return n1AbsentSnapshot()
		}
		return remoteSnapshot{Known: true, Exists: true, Size: int64(len(content)), SHA256: n1SHA(content)}
	})
	h := newN11TestHub(t)
	c := h.Ctl
	c.budgetClk = clk
	type result struct {
		res  *fileOut
		code int
	}
	done := make(chan result, 1)
	go func() {
		res, code := c.putJSON("agent-1", local, "remote/x.bin", 0, 100*time.Millisecond,
			xferOpts{Path: pathPolicy{RelayOnly: true}})
		done <- result{res, code}
	}()
	put := h.Next(t, "put request")
	h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
	fend := n11B5AwaitFend(t, h)
	// Positive fend receipt with matching length but legacy node omitted SHA256.
	h.Route(wa.Msg{T: "fend", ID: fend.ID, Agent: "agent-1", OK: true, Size: int64(len(content))})
	var got result
	select {
	case got = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("putJSON did not complete legacy verification")
	}
	if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Result != putResultCommitted {
		t.Fatalf("legacy positive receipt with verified stat should commit: code=%d res=%+v", got.code, got.res)
	}
	if len(muTimeout) != 2 {
		t.Fatalf("snapshot calls = %v, want baseline + legacy verification (2)", muTimeout)
	}
	for i, d := range muTimeout {
		if d <= 0 || d > 100*time.Millisecond {
			t.Fatalf("snapshot[%d] timeout=%v, want bounded by remaining budget (0,100ms]", i, d)
		}
	}
	if h.Count("put") != 1 || h.Count("fend") != 1 || h.Count("stat") != 0 {
		t.Fatalf("frames put/fend/stat = %d/%d/%d, want 1/1/0", h.Count("put"), h.Count("fend"), h.Count("stat"))
	}
	h.AssertNoExtraFrames(t)
}

// TestN11PutP2PWithinHonorsOperation 验证生产默认 P2P 入口直接接收编排器的
// 取消/预算（不因测试 hook 签名而丢失）：取消或过期都在发任何帧之前失败。
func TestN11PutP2PWithinHonorsOperation(t *testing.T) {
	local, _, _ := n11B5Input(t, "p2p within payload")

	t.Run("cancelled-context", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.p2pPutFilePolicyWithin(ctx, c.deadlineBudget(time.Second), "agent-1", "remote/x", local, 0, false, time.Second, nil, pathPolicy{})
		if err == nil {
			t.Fatal("cancelled P2P operation must fail")
		}
		state, _, _ := p2pErrorDetails(err)
		if state != p2pStateNotStarted {
			t.Fatalf("cancelled pre-dispatch P2P state=%s, want not-started (%v)", state, err)
		}
		if facts := p2pPutAttemptFacts(err); facts.failure != failureCancel || facts.delivery != deliveryNotSent {
			t.Fatalf("cancelled P2P facts = %+v, want not-sent + cancel", facts)
		}
		if h.Total() != 0 {
			t.Fatalf("cancelled P2P operation wrote %d frame(s)", h.Total())
		}
	})

	t.Run("expired-budget", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		budget := newDeadlineBudget(clk, 10*time.Millisecond)
		clk.Advance(20 * time.Millisecond)
		_, err := c.p2pPutFilePolicyWithin(context.Background(), budget, "agent-1", "remote/x", local, 0, false, time.Second, nil, pathPolicy{})
		if err == nil {
			t.Fatal("expired-budget P2P operation must fail")
		}
		state, _, _ := p2pErrorDetails(err)
		if state != p2pStateNotStarted {
			t.Fatalf("expired-budget P2P state=%s, want not-started (%v)", state, err)
		}
		if h.Total() != 0 {
			t.Fatalf("expired-budget P2P operation wrote %d frame(s)", h.Total())
		}
	})

	t.Run("cancelled-after-init-is-unknown-and-never-falls-back", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type result struct {
			res p2pRes
			err error
		}
		done := make(chan result, 1)
		go func() {
			r, e := c.p2pPutFilePolicyWithin(ctx, c.deadlineBudget(2*time.Second), "agent-1", "remote/x", local, 0, false, 2*time.Second, nil, pathPolicy{})
			done <- result{r, e}
		}()
		init := h.Next(t, "p2p init")
		if init.T != "p2p" || init.Cmd != "init" || init.Msg != "put" {
			t.Fatalf("expected put init frame, got %+v", init)
		}
		cancel()
		var got result
		select {
		case got = <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("p2p put did not return after cancellation")
		}
		if got.err == nil {
			t.Fatalf("cancelled post-init P2P put must fail, got %+v", got.res)
		}
		state, _, _ := p2pErrorDetails(got.err)
		if state != p2pStateUnknown {
			t.Fatalf("post-init cancellation state=%s, want unknown (%v)", state, got.err)
		}
		// Even with a pristine baseline and full retry budget, the orchestrator's
		// pure decision must not authorize a second write: writer may be active.
		facts := p2pPutAttemptFacts(got.err)
		facts.observation = targetSameBaseline
		plan := putPlan{
			sourceSize: 1, sourceSHA: n1SHA("x"), baseline: n1OldSnapshot("old"),
			nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true},
		}
		dec := decidePut(plan, facts, retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true})
		if dec.conclusion != putResultUnknown || dec.nextPath != "" {
			t.Fatalf("post-init cancel must decide unknown/no next attempt, got %+v", dec)
		}
		if h.Count("put") != 0 {
			t.Fatalf("post-init cancel wrote WSS put frames: %d", h.Count("put"))
		}
	})

	t.Run("budget-expiry-during-handshake-is-unknown", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		budget := newDeadlineBudget(clk, 100*time.Millisecond)
		type result struct {
			res p2pRes
			err error
		}
		done := make(chan result, 1)
		go func() {
			r, e := c.p2pPutFilePolicyWithin(context.Background(), budget, "agent-1", "remote/x", local, 0, false, 2*time.Second, nil, pathPolicy{})
			done <- result{r, e}
		}()
		init := h.Next(t, "p2p init")
		if init.T != "p2p" || init.Cmd != "init" {
			t.Fatalf("expected put init frame, got %+v", init)
		}
		clk.waitTimerOf(t, 100*time.Millisecond, "p2p handshake capped by operation budget")
		clk.Advance(100 * time.Millisecond)
		var got result
		select {
		case got = <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("p2p put did not return after budget expiry")
		}
		if got.err == nil {
			t.Fatalf("budget-expired post-init P2P put must fail, got %+v", got.res)
		}
		state, _, _ := p2pErrorDetails(got.err)
		if state != p2pStateUnknown {
			t.Fatalf("budget expiry after init state=%s, want unknown (%v)", state, got.err)
		}
		if h.Count("put") != 0 {
			t.Fatalf("budget expiry after init wrote WSS put frames: %d", h.Count("put"))
		}
	})
}
