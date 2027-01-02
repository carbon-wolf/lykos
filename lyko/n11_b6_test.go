package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ============================================================================
// N1.1 B6 回归：P2P 数据流/信令/池所有权与代次隔离 + B5 审计交界修复
// (M1 wait/stream 过期不启动, L1 显式超时分类, L2 限速等待可取消,
//  L3 批准失效后不发只读观察)。
// 所有同步使用通道/屏障/fake clock；真实 UDP 握手/打洞不在本机测试范围
// (Windows loopback 候选 e40)，脚本化 p2pSession 仅验证控制流与所有权。
// ============================================================================

type b6EventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *b6EventLog) add(ev string) {
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.mu.Unlock()
}

func (l *b6EventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.events))
	copy(out, l.events)
	return out
}

func (l *b6EventLog) indexOf(ev string) int {
	for i, e := range l.snapshot() {
		if e == ev {
			return i
		}
	}
	return -1
}

type b6StreamTask struct {
	log       *b6EventLog
	started   chan struct{}
	release   chan struct{}
	abortDone chan struct{}
	runErr    error
	logExit   bool

	startOnce sync.Once
	abortOnce sync.Once
	runCalls  atomic.Int32
	abortCall atomic.Int32
}

func newB6StreamTask(log *b6EventLog) *b6StreamTask {
	return &b6StreamTask{
		log: log, started: make(chan struct{}), release: make(chan struct{}), abortDone: make(chan struct{}),
		logExit: true,
	}
}

func (t *b6StreamTask) Run() error {
	t.runCalls.Add(1)
	t.startOnce.Do(func() { close(t.started) })
	<-t.release
	if t.log != nil && t.logExit {
		t.log.add("worker-exit")
	}
	return t.runErr
}

func (t *b6StreamTask) Abort() {
	t.abortCall.Add(1)
	t.abortOnce.Do(func() {
		if t.log != nil {
			t.log.add("abort")
		}
		close(t.abortDone)
	})
}

func b6OpenCtl(agents ...wa.AgentInfo) *ctl {
	c := &ctl{
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		paths:  map[string]string{},
		agents: agents,
	}
	return c
}

func b6AttemptWithRelease(log *b6EventLog, releases *atomic.Int32) *p2pAttempt {
	a := &p2pAttempt{c: b6OpenCtl()}
	a.bindRelease(func(healthy bool) {
		releases.Add(1)
		if log != nil {
			if healthy {
				log.add("release-healthy")
			} else {
				log.add("release-failed")
			}
		}
	})
	return a
}

func b6WaitOutcome(t *testing.T, done <-chan struct{}, errCh <-chan error) error {
	t.Helper()
	select {
	case <-done:
		select {
		case err := <-errCh:
			return err
		default:
			return nil
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream wait did not return")
		return nil
	}
}

// TestN11StreamOwnership 覆盖同一持有者收尾顺序与到期未收尾的所有权移交。
func TestN11StreamOwnership(t *testing.T) {
	t.Run("worker-error-before-done-fails-cleans-and-releases-after", func(t *testing.T) {
		log := &b6EventLog{}
		a := b6AttemptWithRelease(log, new(atomic.Int32))
		task := newB6StreamTask(log)
		task.runErr = errors.New("worker finished first")
		close(task.release) // worker exits first
		sig := make(chan wa.Msg, 1)
		cleanupCalled := false
		doneMsg, err := a.runOwnedStream(context.Background(), newUnlimitedBudget(), sig, task, func(ok bool) {
			cleanupCalled = true
			log.add("cleanup-failed")
			if ok {
				t.Errorf("failure cleanup got ok=true")
			}
		})
		if err == nil || doneMsg != nil {
			t.Fatalf("worker stream error must fail before any done: done=%v err=%v", doneMsg, err)
		}
		if !strings.Contains(err.Error(), "worker finished first") {
			t.Fatalf("worker error text lost: %v", err)
		}
		if !cleanupCalled {
			t.Fatal("cleanup must run on failure")
		}
		if a.handedOffToStream() {
			t.Fatal("normal failure teardown completed synchronously; must not hand off")
		}
		if ev := log.snapshot(); len(ev) != 3 || ev[0] != "worker-exit" || ev[1] != "abort" || ev[2] != "cleanup-failed" {
			t.Fatalf("events=%v, want worker-exit, abort, cleanup-failed", ev)
		}
		// simulate p2pRun releasing after runOwnedStream returned (worker already exited)
		a.releaseOnce(false)
		if ev := log.snapshot(); len(ev) < 2 || ev[len(ev)-1] != "release-failed" {
			t.Fatalf("release must happen after cleanup, events=%v", ev)
		}

		// Success path: done can arrive before the worker finishes; the owner
		// must keep waiting for both, then cleanup before returning the done msg.
		log2 := &b6EventLog{}
		a2 := b6AttemptWithRelease(log2, new(atomic.Int32))
		task2 := newB6StreamTask(log2)
		sig2 := make(chan wa.Msg) // unbuffered: send returns after owner receives done
		result := make(chan error, 1)
		var gotDone *wa.Msg
		go func() {
			done, e := a2.runOwnedStream(context.Background(), newUnlimitedBudget(), sig2, task2, func(ok bool) {
				if !ok {
					t.Errorf("success cleanup got ok=false")
				}
				log2.add("cleanup-success")
			})
			gotDone = done
			result <- e
		}()
		<-task2.started
		sent := wa.Msg{T: "p2p", Cmd: "done", Size: 3, SHA256: strings.Repeat("a", 64)}
		sig2 <- sent // blocks until consumed; worker is still blocked
		select {
		case err := <-result:
			t.Fatalf("done-before-data must not finish before data stream ends: err=%v", err)
		default:
		}
		if a2.handedOffToStream() {
			t.Fatal("success must not hand off ownership")
		}
		close(task2.release)
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("success wait returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("success wait did not return after worker release")
		}
		if gotDone == nil || gotDone.Size != 3 || gotDone.SHA256 != sent.SHA256 {
			t.Fatalf("done msg = %+v, want %+v", gotDone, sent)
		}
		ev := log2.snapshot()
		wi, ci := log2.indexOf("worker-exit"), log2.indexOf("cleanup-success")
		if wi < 0 || ci < 0 || wi > ci {
			t.Fatalf("success cleanup must run after worker exit: events=%v", ev)
		}
		if task2.abortCall.Load() != 0 {
			t.Fatalf("success path must not Abort the stream (abort calls=%d)", task2.abortCall.Load())
		}
	})

	t.Run("err-before-data-aborts-then-waits-worker-before-cleanup", func(t *testing.T) {
		log := &b6EventLog{}
		a := b6AttemptWithRelease(log, new(atomic.Int32))
		task := newB6StreamTask(log)
		sig := make(chan wa.Msg)
		result := make(chan error, 1)
		cleanupDone := make(chan struct{})
		go func() {
			_, e := a.runOwnedStream(context.Background(), newUnlimitedBudget(), sig, task, func(ok bool) {
				if ok {
					t.Errorf("failure cleanup got ok=true")
				}
				log.add("cleanup-failed")
				close(cleanupDone)
			})
			result <- e
		}()
		<-task.started
		sig <- wa.Msg{T: "p2p", Cmd: "err", Msg: "sha-mismatch"} // consumed by owner
		select {
		case <-task.abortDone:
		case <-time.After(5 * time.Second):
			t.Fatal("Abort was not called after stream err")
		}
		select {
		case err := <-result:
			t.Fatalf("wait returned before blocked worker exited: err=%v", err)
		case <-cleanupDone:
			t.Fatal("cleanup ran before worker exited")
		default:
		}
		close(task.release)
		select {
		case err := <-result:
			var ne *p2pNodeError
			if !errors.As(err, &ne) || ne.msg != "sha-mismatch" {
				t.Fatalf("error = %T %v, want p2pNodeError sha-mismatch", err, err)
			}
			if streamPending(err) != nil {
				t.Fatal("completed teardown must not return pending error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("wait did not return after worker exit")
		}
		ev := log.snapshot()
		ai, wi, ci := log.indexOf("abort"), log.indexOf("worker-exit"), log.indexOf("cleanup-failed")
		if ai < 0 || wi < 0 || ci < 0 || !(ai < wi && wi < ci) {
			t.Fatalf("teardown order must be abort < worker-exit < cleanup: events=%v", ev)
		}
		if a.handedOffToStream() {
			t.Fatal("synchronously completed teardown must not hand off ownership")
		}
		if task.abortCall.Load() != 1 {
			t.Fatalf("Abort calls = %d, want 1", task.abortCall.Load())
		}
		a.releaseOnce(false)
		if ev := log.snapshot(); ev[len(ev)-1] != "release-failed" {
			t.Fatalf("release must follow cleanup: events=%v", ev)
		}
	})

	t.Run("cancel-while-worker-blocked-defers-release-until-worker-exits", func(t *testing.T) {
		log := &b6EventLog{}
		var releases atomic.Int32
		released := make(chan struct{})
		a := &p2pAttempt{c: b6OpenCtl()}
		a.bindRelease(func(healthy bool) {
			releases.Add(1)
			if !healthy {
				log.add("release-failed")
			}
			close(released)
		})
		task := newB6StreamTask(log)
		// Abort succeeds but the worker stays blocked (stuck I/O) until the test releases it.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sig := make(chan wa.Msg)
		result := make(chan error, 1)
		go func() {
			_, e := a.runOwnedStream(ctx, newUnlimitedBudget(), sig, task, func(ok bool) {
				if ok {
					t.Errorf("cancel cleanup got ok=true")
				}
				log.add("cleanup-failed")
			})
			result <- e
		}()
		<-task.started
		cancel()
		var err error
		select {
		case err = <-result:
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled stream wait did not return unconfirmed")
		}
		pe := streamPending(err)
		if pe == nil {
			t.Fatalf("cancel with blocked worker must return pending/unconfirmed error, got %T %v", err, err)
		}
		if releases.Load() != 0 {
			t.Fatalf("connection resources released before worker exit (releases=%d)", releases.Load())
		}
		if log.indexOf("cleanup-failed") >= 0 {
			t.Fatalf("cleanup ran while worker still blocked: %v", log.snapshot())
		}
		close(task.release)
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("background owner did not release resources after worker exit")
		}
		ev := log.snapshot()
		wi, ci, ri := log.indexOf("worker-exit"), log.indexOf("cleanup-failed"), log.indexOf("release-failed")
		if wi < 0 || ci < 0 || ri < 0 || !(wi < ci && ci < ri) {
			t.Fatalf("order must be worker-exit < cleanup < release, events=%v", ev)
		}
		// Release must stay exactly once even after another releaseOnce call.
		a.releaseOnce(false)
		if releases.Load() != 1 {
			t.Fatalf("release called %d times, want exactly 1", releases.Load())
		}
	})

	t.Run("deadline-while-teardown-pending-returns-unconfirmed-then-owner-finishes", func(t *testing.T) {
		log := &b6EventLog{}
		var releases atomic.Int32
		released := make(chan struct{})
		a := &p2pAttempt{c: b6OpenCtl()}
		a.bindRelease(func(healthy bool) {
			releases.Add(1)
			if !healthy {
				log.add("release-failed")
			}
			close(released)
		})
		clk := newFakeBudgetClock()
		budget := newDeadlineBudget(clk, 100*time.Millisecond)
		task := newB6StreamTask(log)
		// Make Abort itself block so teardown is provably unfinished at the deadline.
		abortGate := make(chan struct{})
		blockingAbort := &b6BlockingAbortTask{b6StreamTask: task, abortGate: abortGate}
		sig := make(chan wa.Msg)
		result := make(chan error, 1)
		go func() {
			_, e := a.runOwnedStream(context.Background(), budget, sig, blockingAbort, func(ok bool) {
				if ok {
					t.Errorf("timeout cleanup got ok=true")
				}
				log.add("cleanup-failed")
			})
			result <- e
		}()
		<-task.started
		clk.waitTimerOf(t, 100*time.Millisecond, "stream wait timer")
		clk.Advance(100 * time.Millisecond)
		var err error
		select {
		case err = <-result:
		case <-time.After(5 * time.Second):
			t.Fatal("timed-out stream wait did not return unconfirmed")
		}
		if streamPending(err) == nil {
			t.Fatalf("deadline with unfinished teardown must return pending error, got %T %v", err, err)
		}
		if releases.Load() != 0 {
			t.Fatal("resources released while teardown/worker unfinished")
		}
		close(abortGate)
		close(task.release)
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("background owner did not finish teardown after release")
		}
		ev := log.snapshot()
		wi, ci, ri := log.indexOf("worker-exit"), log.indexOf("cleanup-failed"), log.indexOf("release-failed")
		if wi < 0 || ci < 0 || ri < 0 || !(wi < ci && ci < ri) {
			t.Fatalf("order must be worker-exit < cleanup < release, events=%v", ev)
		}
	})

	t.Run("pre-expired-budget-never-starts-worker", func(t *testing.T) {
		clk := newFakeBudgetClock()
		budget := newDeadlineBudget(clk, 10*time.Millisecond)
		clk.Advance(20 * time.Millisecond)
		a := &p2pAttempt{c: b6OpenCtl()}
		task := newB6StreamTask(nil)
		cleanupCalls := 0
		_, err := a.runOwnedStream(context.Background(), budget, make(chan wa.Msg), task, func(ok bool) {
			if ok {
				t.Errorf("pre-expired cleanup got ok=true")
			}
			cleanupCalls++
		})
		if err == nil {
			t.Fatal("pre-expired budget must fail")
		}
		if task.runCalls.Load() != 0 || task.abortCall.Load() != 0 {
			t.Fatalf("pre-expired budget started worker: run=%d abort=%d", task.runCalls.Load(), task.abortCall.Load())
		}
		if cleanupCalls != 1 {
			t.Fatalf("pre-expired cleanup calls = %d, want 1", cleanupCalls)
		}
		if a.handedOffToStream() {
			t.Fatal("pre-expired no-worker path must not hand off ownership")
		}
	})

	t.Run("pre-cancelled-context-never-starts-worker", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		a := &p2pAttempt{c: b6OpenCtl()}
		task := newB6StreamTask(nil)
		cleanupCalls := 0
		_, err := a.runOwnedStream(ctx, newUnlimitedBudget(), make(chan wa.Msg), task, func(ok bool) {
			if ok {
				t.Errorf("pre-cancelled cleanup got ok=true")
			}
			cleanupCalls++
		})
		if err == nil {
			t.Fatal("pre-cancelled ctx must fail")
		}
		if task.runCalls.Load() != 0 || task.abortCall.Load() != 0 {
			t.Fatalf("pre-cancelled ctx started worker: run=%d abort=%d", task.runCalls.Load(), task.abortCall.Load())
		}
		if cleanupCalls != 1 {
			t.Fatalf("pre-cancelled cleanup calls = %d, want 1", cleanupCalls)
		}
	})

	t.Run("pending-error-always-maps-to-unknown", func(t *testing.T) {
		pe := &streamPendingError{err: &p2pNodeError{msg: "sha-mismatch"}, td: newStreamTeardown()}
		var err error = pe
		mapped := p2pTransferError("put", "direct", err)
		state, _, _ := p2pErrorDetails(mapped)
		if state != p2pStateUnknown {
			t.Fatalf("pending error state = %s, want unknown (must not become definite failed)", state)
		}
		facts := p2pPutAttemptFacts(mapped)
		if facts.delivery != deliveryUncertain || facts.writer != writerMaybeActive {
			t.Fatalf("pending facts = %+v, want uncertain/maybe-active", facts)
		}
	})
}

// b6BlockingAbortTask keeps Run/Exit semantics but blocks Abort until abortGate.
type b6BlockingAbortTask struct {
	*b6StreamTask
	abortGate chan struct{}
}

func (t *b6BlockingAbortTask) Abort() {
	t.abortCall.Add(1)
	<-t.abortGate
	t.abortOnce.Do(func() {
		if t.log != nil {
			t.log.add("abort")
		}
		close(t.abortDone)
	})
}

// ---------- fastPool ownership / generation / policy ----------

func b6PoolFixture(t *testing.T, reuse bool, now time.Time) (*ctl, *fastPool) {
	t.Helper()
	c := b6OpenCtl(wa.AgentInfo{ID: "agent-1", Since: 100})
	c.conn = nil
	p := &fastPool{
		c: c, links: map[string][]*fastLink{}, reuseEnabled: reuse,
		nowFn: func() time.Time { return now },
	}
	return c, p
}

func b6PoolLink(c *ctl, closeCount *atomic.Int32, mode string, reusable bool) *fastLink {
	return &fastLink{
		agentID: "agent-1", id: "pp-test", mode: mode,
		gen: c.currentGeneration(), agentSince: 100, reusable: reusable,
		closeFn: func() { closeCount.Add(1) },
	}
}

func TestN11LinkPoolOwnership(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

	t.Run("adopt-transfers-ownership-and-lease-is-single-consumer", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var closes atomic.Int32
		link := b6PoolLink(c, &closes, "direct", true)
		link.ch = make(chan wa.Msg, 4)
		if !p.adopt(link) {
			t.Fatal("adopt should take ownership of a fresh reusable link")
		}
		// adopter must not still own it: a second adopt cannot take it again.
		if p.adopt(link) {
			t.Fatal("second adopt of an owned link must be rejected")
		}
		gen := c.currentGeneration()
		lease1 := p.leaseFor("agent-1", pathPolicy{}, gen, 100)
		if lease1 == nil {
			t.Fatal("valid reusable link was not leased")
		}
		if lease2 := p.leaseFor("agent-1", pathPolicy{}, gen, 100); lease2 != nil {
			t.Fatal("busy link handed to a second consumer")
		}
		if closes.Load() != 0 {
			t.Fatalf("closed while leased: %d", closes.Load())
		}
		lease1.release(true)
		if closes.Load() != 0 {
			t.Fatalf("healthy release closed a reusable valid link: %d", closes.Load())
		}
		// stale handle can only release/drop once and must not affect a later lease.
		lease1.drop()
		lease2 := p.leaseFor("agent-1", pathPolicy{}, gen, 100)
		if lease2 == nil {
			t.Fatal("released link was not leaseable again")
		}
		lease1.drop() // stale handle: must be a no-op
		if closes.Load() != 0 {
			t.Fatalf("stale lease handle dropped a newer lease: closes=%d", closes.Load())
		}
		lease2.release(false)
		if closes.Load() != 1 {
			t.Fatalf("unhealthy release should close exactly once, closes=%d", closes.Load())
		}
		lease2.drop() // second release/drop on same lease: no-op
		if closes.Load() != 1 {
			t.Fatalf("duplicate release/drop closed link again: closes=%d", closes.Load())
		}
		if lease := p.leaseFor("agent-1", pathPolicy{}, gen, 100); lease != nil {
			t.Fatal("dropped link was leased again")
		}
	})

	t.Run("policy-mode-restrictions", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var c1, c2 atomic.Int32
		direct := b6PoolLink(c, &c1, "direct", true)
		relay := b6PoolLink(c, &c2, "udp-relay", true)
		p.adopt(direct)
		p.adopt(relay)
		gen := c.currentGeneration()
		if lease := p.leaseFor("agent-1", pathPolicy{RelayOnly: true}, gen, 100); lease != nil {
			t.Fatal("--relay leased a UDP link")
		}
		if lease := p.leaseFor("agent-1", pathPolicy{URelayOnly: true}, gen, 100); lease == nil || lease.link != relay {
			t.Fatalf("--urelay lease = %+v, want only udp-relay link", lease)
		} else {
			lease.release(true)
		}
		if lease := p.leaseFor("agent-1", pathPolicy{}, gen, 100); lease == nil || lease.link != direct {
			t.Fatalf("default lease = %+v, want direct link first", lease)
		} else {
			lease.release(true)
		}
	})

	t.Run("unrelated-queued-frame-quarantines-before-lease", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var closes atomic.Int32
		link := b6PoolLink(c, &closes, "direct", true)
		link.ch = make(chan wa.Msg, 2)
		p.adopt(link)
		// A late done/err from a previous operation is already queued: the pool
		// must never hand this link to a new consumer (draining is not proof).
		link.ch <- wa.Msg{T: "p2p", Cmd: "done", Size: 1, SHA256: strings.Repeat("0", 64)}
		if lease := p.leaseFor("agent-1", pathPolicy{}, c.currentGeneration(), 100); lease != nil {
			t.Fatal("link with queued residual signaling was leased to a new consumer")
		}
		if closes.Load() != 1 {
			t.Fatalf("quarantined link close count = %d, want 1", closes.Load())
		}
	})

	t.Run("adopt-non-reusable-or-invalid-consumes-ownership-and-closes", func(t *testing.T) {
		c, p := b6PoolFixture(t, false, now) // production default: reuse disabled
		var closes atomic.Int32
		link := b6PoolLink(c, &closes, "direct", false)
		if !p.adopt(link) {
			t.Fatal("adopt should consume ownership even when closing")
		}
		if closes.Load() != 1 {
			t.Fatalf("non-reusable adopt close count = %d, want 1", closes.Load())
		}
		if p.leaseFor("agent-1", pathPolicy{}, c.currentGeneration(), 100) != nil {
			t.Fatal("closed non-reusable link was leased")
		}
		// Production default pool must not reuse anything.
		pc := b6OpenCtl(wa.AgentInfo{ID: "agent-1", Since: 100})
		pool := pc.getPool()
		if pool.reuseEnabled {
			t.Fatal("production default pool must have reuse disabled (no receipt sequence)")
		}
		var closes2 atomic.Int32
		l2 := b6PoolLink(pc, &closes2, "udp-relay", true)
		if !pool.reuseAdoptForTest(l2) {
			t.Fatal("adopt failed for test link")
		}
		if closes2.Load() != 1 {
			t.Fatalf("default pool kept a link instead of closing: closes=%d", closes2.Load())
		}
	})
}

// TestN11LinkPoolGenerationAndPolicy covers generation/identity binding, same-name
// reconnect boundaries and sweep isolation.
func TestN11LinkPoolGenerationAndPolicy(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	t.Run("connection-generation-change-quarantines-old-links", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var closes atomic.Int32
		link := b6PoolLink(c, &closes, "direct", true)
		p.adopt(link)
		oldGen := c.currentGeneration()
		// reconnect/generation replacement on the same ctl object
		c.mu.Lock()
		c.doneCh = make(chan struct{})
		c.mu.Unlock()
		if lease := p.leaseFor("agent-1", pathPolicy{}, oldGen, 100); lease != nil {
			t.Fatal("link from old connection generation was leased")
		}
		if closes.Load() != 1 {
			t.Fatalf("old-generation link should be closed/quarantined once, closes=%d", closes.Load())
		}
		if lease := p.leaseFor("agent-1", pathPolicy{}, c.currentGeneration(), 100); lease != nil {
			t.Fatal("link was leased after generation replacement")
		}
	})

	t.Run("same-name-agent-reonline-with-new-epoch-is-not-reused", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var closes atomic.Int32
		link := b6PoolLink(c, &closes, "direct", true)
		p.adopt(link)
		gen := c.currentGeneration()
		// Hub advertises the same agent ID with a new online epoch (reconnect).
		c.agMu.Lock()
		c.agents = []wa.AgentInfo{{ID: "agent-1", Since: 200}}
		c.agMu.Unlock()
		if lease := p.leaseFor("agent-1", pathPolicy{}, gen, 200); lease != nil {
			t.Fatal("same-name agent on a new identity epoch reused the old link")
		}
		if closes.Load() != 1 {
			t.Fatalf("old-epoch link should be quarantined once, closes=%d", closes.Load())
		}
		// Unknown identity (agent list missing) fails closed.
		c2, p2 := b6PoolFixture(t, true, now)
		c2.agMu.Lock()
		c2.agents = nil
		c2.agMu.Unlock()
		var closes2 atomic.Int32
		link2 := b6PoolLink(c2, &closes2, "direct", true)
		link2.agentSince = 100
		p2.adopt(link2)
		// adopt with unknown identity closes; even if forcibly seeded, leaseFor must fail.
		if closes2.Load() != 1 {
			t.Fatalf("adopt with unknown agent identity should close link, closes=%d", closes2.Load())
		}
		if lease := p2.leaseFor("agent-1", pathPolicy{}, c2.currentGeneration(), 100); lease != nil {
			t.Fatal("link leased without stable agent identity")
		}
	})

	t.Run("new-ctl-reconnect-has-separate-pool-no-reuse", func(t *testing.T) {
		oldCtl, oldPool := b6PoolFixture(t, true, now)
		var closes atomic.Int32
		p := oldPool
		link := b6PoolLink(oldCtl, &closes, "direct", true)
		p.adopt(link)
		// reconnect creates a new *ctl (new generation); its pool must be distinct
		// and can never see/lease the old ctl's links.
		newCtl := b6OpenCtl(wa.AgentInfo{ID: "agent-1", Since: 100})
		newPool := newCtl.getPool()
		if newPool == p {
			t.Fatal("reconnected ctl reused the old fastPool instance")
		}
		newPool.reuseEnabled = true
		if lease := newPool.leaseFor("agent-1", pathPolicy{}, newCtl.currentGeneration(), 100); lease != nil {
			t.Fatal("new generation leased a link from the old pool")
		}
		if closes.Load() != 0 {
			t.Fatalf("old pool link unexpectedly touched by new ctl: closes=%d", closes.Load())
		}
	})

	t.Run("sweep-keeps-busy-and-quarantines-idle-expired-or-stale", func(t *testing.T) {
		c, p := b6PoolFixture(t, true, now)
		var busyClose, idleClose, staleClose atomic.Int32
		busy := b6PoolLink(c, &busyClose, "direct", true)
		idle := b6PoolLink(c, &idleClose, "direct", true)
		stale := b6PoolLink(c, &staleClose, "direct", true)
		p.mu.Lock()
		p.links["agent-1"] = []*fastLink{busy, idle, stale}
		for _, l := range []*fastLink{busy, idle, stale} {
			l.inPool = true
			l.lastUse = now
		}
		busy.busy = true
		idle.lastUse = now.Add(-2 * linkIdleTTL)
		stale.gen.ctl = &ctl{} // no longer valid for this ctl
		p.mu.Unlock()
		p.sweep(now)
		if busyClose.Load() != 0 {
			t.Fatal("busy (leased) link was swept while a holder owns it")
		}
		if idleClose.Load() != 1 || staleClose.Load() != 1 {
			t.Fatalf("sweep closes idle/stale = %d/%d, want 1/1", idleClose.Load(), staleClose.Load())
		}
		if lease := p.leaseFor("agent-1", pathPolicy{}, c.currentGeneration(), 100); lease != nil {
			t.Fatal("swept/quarantined links were leased")
		}
	})
}

// reuseAdoptForTest is a tiny test helper: adopt on a pool even when the pool's
// reuse flag was toggled, keeping the production entry semantics.
func (p *fastPool) reuseAdoptForTest(l *fastLink) bool {
	return p.adopt(l)
}

// ---------- 脚本化 P2P 会话（实例 seam）：无真实 UDP/打洞，只验证控制流与闸门 ----------

type b6FakeSession struct {
	punchStarted chan struct{}
	punchCancel  chan struct{}
	punchOnce    sync.Once
	cancelOnce   sync.Once

	joinStarted chan struct{}
	joinRelease chan struct{}
	joinFn      func() error
	joinOnce    sync.Once

	startCalls atomic.Int32
	setupCalls atomic.Int32
	joinCalls  atomic.Int32
	closeCalls atomic.Int32
}

func newB6FakeSession() *b6FakeSession {
	return &b6FakeSession{punchStarted: make(chan struct{}), punchCancel: make(chan struct{})}
}

func (s *b6FakeSession) StartHandshake() ([]byte, error) {
	s.startCalls.Add(1)
	return []byte("m1"), nil
}

func (s *b6FakeSession) HandshakeStep(in []byte) ([]byte, error) { return []byte("m3"), nil }
func (s *b6FakeSession) Cands(string) []wa.P2PCand {
	return []wa.P2PCand{{Kind: 1, Addr: "127.0.0.1:9"}}
}
func (s *b6FakeSession) Punch(cands []wa.P2PCand, d time.Duration) (*net.UDPAddr, error) {
	s.punchOnce.Do(func() { close(s.punchStarted) })
	<-s.punchCancel
	return nil, errors.New("punch cancelled")
}
func (s *b6FakeSession) CancelPunch() {
	s.cancelOnce.Do(func() { close(s.punchCancel) })
}
func (s *b6FakeSession) SetupRelay(string, []byte, byte, string) error {
	s.setupCalls.Add(1)
	return nil
}
func (s *b6FakeSession) UpdateRelayTicket(string) error { return nil }
func (s *b6FakeSession) JoinRelay(d time.Duration) error {
	s.joinCalls.Add(1)
	if s.joinStarted != nil {
		s.joinOnce.Do(func() { close(s.joinStarted) })
	}
	if s.joinRelease != nil {
		<-s.joinRelease
	}
	if s.joinFn != nil {
		return s.joinFn()
	}
	return nil
}
func (s *b6FakeSession) Close() { s.closeCalls.Add(1) }

type b6CallResult struct {
	res  *fileOut
	code int
}

func b6RouteHandshake(h *n11TestHub, m wa.Msg) {
	if m.T == "ping" && m.State == wa.P2PRelayOnlyProbe {
		h.Route(wa.Msg{T: "pong", ID: m.ID, State: wa.P2PRelayOnlyCapability})
		return
	}
	if m.T == "p2p" && m.Cmd == "init" {
		h.Route(wa.Msg{T: "p2p", ID: m.ID, Cmd: "ack", D: "ack"})
		h.Route(wa.Msg{T: "p2p", ID: m.ID, Cmd: "cand", D: string(wa.EncodeCands([]wa.P2PCand{{Kind: 1, Addr: "127.0.0.1:9"}}))})
	}
}

func b6RouteRelayTicket(h *n11TestHub, m wa.Msg) {
	if m.T == "p2p" && m.Cmd == "relay" {
		h.Route(wa.Msg{T: "p2p", ID: m.ID, Cmd: "relay_ticket", D: strings.Repeat("T", wa.RelayTicketSize)})
	}
}

func n11B5OverrideP2PPolicy(t *testing.T, fn func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error)) {
	t.Helper()
	old := putP2PPolicyFileHook
	putP2PPolicyFileHook = fn
	t.Cleanup(func() { putP2PPolicyFileHook = old })
}

// TestN11P2PTransferGateWithinBudget 把 B5 M1 审计探针转正式回归：
// 预过期/预取消与打洞/JoinRelay 期间耗尽的 put 不启动数据流、不 WSS 回退、
// 返回 post-init unknown（P2P 已经携带操作发出）。
func TestN11P2PTransferGateWithinBudget(t *testing.T) {
	const content = "b6 p2p gate payload"

	t.Run("p2pRun-preflight-expired-or-cancelled-zero-frames", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			cancel  bool
			expired bool
		}{
			{"preexpired", false, true},
			{"precancelled", true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newN11TestHub(t)
				c := h.Ctl
				ctx := context.Background()
				budget := c.deadlineBudget(2 * time.Second)
				if tc.cancel {
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(context.Background())
					cancel()
				}
				if tc.expired {
					clk := newFakeBudgetClock()
					c.budgetClk = clk
					budget = newDeadlineBudget(clk, 10*time.Millisecond)
					clk.Advance(20 * time.Millisecond)
				}
				sess := newB6FakeSession()
				var transferCalls atomic.Int32
				_, err := c.p2pRun("agent-1", p2pOp{
					op: "put", policy: pathPolicy{}, budget: budget, ctx: ctx,
					session: sess, attempt: &p2pAttempt{c: c, agentID: "agent-1"},
				}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
					transferCalls.Add(1)
					return p2pRes{}, nil
				})
				if err == nil {
					t.Fatal("preflight expired/cancelled p2pRun must fail")
				}
				state, _, _ := p2pErrorDetails(err)
				if state != p2pStateNotStarted {
					t.Fatalf("preflight failure state=%s, want not-started (no init sent)", state)
				}
				if transferCalls.Load() != 0 || sess.startCalls.Load() != 0 {
					t.Fatalf("preflight failure started work: transfer=%d handshake=%d", transferCalls.Load(), sess.startCalls.Load())
				}
				if h.Total() != 0 {
					t.Fatalf("preflight failure wrote %d frame(s)", h.Total())
				}
			})
		}
	})

	t.Run("put-budget-expired-during-punch-no-data-no-fallback", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		var snapCalls, p2pCalls, wssCalls, transferCalls atomic.Int32
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return n1OldSnapshot("old")
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Result = true, putResultCommitted
			return res, exitOK
		})
		sess := newB6FakeSession()
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			op := p2pOp{
				op: "put", path: remote, policy: pathPolicy{}, budget: c.budgetFrom(timeout, true),
				ctx: context.Background(), session: sess, attempt: &p2pAttempt{c: c, agentID: agentID},
			}
			return c.p2pRun(agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
				transferCalls.Add(1)
				return p2pRes{}, errors.New("transfer must not start after punch budget expiry")
			})
		})
		done := make(chan b6CallResult, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x", 0, 100*time.Millisecond, xferOpts{})
			done <- b6CallResult{res, code}
		}()
		waiting := true
		for waiting {
			select {
			case m := <-h.Sent:
				b6RouteHandshake(h, m)
			case <-sess.punchStarted:
				waiting = false
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for punch to start")
			}
		}
		clk.Advance(100 * time.Millisecond) // expire the shared budget while Punch is running
		var r b6CallResult
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("putJSON did not return after punch budget expiry")
		}
		if r.res == nil || r.code != exitTimeout || r.res.OK || r.res.Result != putResultUnknown {
			t.Fatalf("punch-time budget expiry: code=%d res=%+v, want exitTimeout/unknown", r.code, r.res)
		}
		if !strings.Contains(r.res.Error, "wait budget exhausted") {
			t.Fatalf("error should carry explicit budget-timeout detail: %q", r.res.Error)
		}
		if p2pCalls.Load() != 1 || transferCalls.Load() != 0 || wssCalls.Load() != 0 || snapCalls.Load() != 1 {
			t.Fatalf("calls p2p/transfer/wss/snap = %d/%d/%d/%d, want 1/0/0/1",
				p2pCalls.Load(), transferCalls.Load(), wssCalls.Load(), snapCalls.Load())
		}
		if h.Count("put") != 0 {
			t.Fatalf("WSS fallback put frame was sent after punch budget expiry: %d", h.Count("put"))
		}
	})

	t.Run("put-budget-expired-after-JoinRelay-no-data-no-fallback", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		var snapCalls, p2pCalls, wssCalls, transferCalls atomic.Int32
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return n1OldSnapshot("old")
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Result = true, putResultCommitted
			return res, exitOK
		})
		sess := newB6FakeSession()
		sess.joinFn = func() error {
			clk.Advance(100 * time.Millisecond) // JoinRelay outlives the operation budget
			return nil
		}
		hook := func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			p2pCalls.Add(1)
			op := p2pOp{
				op: "put", path: remote, policy: pathPolicy{URelayOnly: true}, budget: c.budgetFrom(timeout, true),
				ctx: context.Background(), session: sess, attempt: &p2pAttempt{c: c, agentID: agentID},
			}
			return c.p2pRun(agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
				transferCalls.Add(1)
				return p2pRes{}, errors.New("transfer must not start after JoinRelay budget expiry")
			})
		}
		n11B5OverrideP2PPolicy(t, hook)
		done := make(chan b6CallResult, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x", 0, 100*time.Millisecond,
				xferOpts{Path: pathPolicy{URelayOnly: true}})
			done <- b6CallResult{res, code}
		}()
		var r b6CallResult
	waiting:
		for {
			select {
			case m := <-h.Sent:
				b6RouteHandshake(h, m)
				b6RouteRelayTicket(h, m)
			case r = <-done:
				break waiting
			case <-time.After(5 * time.Second):
				t.Fatal("putJSON did not return after JoinRelay budget expiry")
			}
		}
		if r.res == nil || r.code != exitTimeout || r.res.OK || r.res.Result != putResultUnknown {
			t.Fatalf("JoinRelay budget expiry: code=%d res=%+v, want exitTimeout/unknown", r.code, r.res)
		}
		if !strings.Contains(r.res.Error, "wait budget exhausted") {
			t.Fatalf("error should carry explicit budget-timeout detail: %q", r.res.Error)
		}
		if p2pCalls.Load() != 1 || transferCalls.Load() != 0 || wssCalls.Load() != 0 || snapCalls.Load() != 1 {
			t.Fatalf("calls p2p/transfer/wss/snap = %d/%d/%d/%d, want 1/0/0/1",
				p2pCalls.Load(), transferCalls.Load(), wssCalls.Load(), snapCalls.Load())
		}
		if h.Count("put") != 0 || sess.joinCalls.Load() != 1 {
			t.Fatalf("WSS put frames=%d joinRelay=%d, want 0/1", h.Count("put"), sess.joinCalls.Load())
		}
	})

	t.Run("p2pRun-cancel-during-punch-no-transfer", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sess := newB6FakeSession()
		var transferCalls atomic.Int32
		done := make(chan error, 1)
		go func() {
			_, err := c.p2pRun("agent-1", p2pOp{
				op: "put", policy: pathPolicy{}, budget: c.deadlineBudget(2 * time.Second), ctx: ctx,
				session: sess, attempt: &p2pAttempt{c: c, agentID: "agent-1"},
			}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
				transferCalls.Add(1)
				return p2pRes{}, nil
			})
			done <- err
		}()
		waiting := true
		for waiting {
			select {
			case m := <-h.Sent:
				b6RouteHandshake(h, m)
			case <-sess.punchStarted:
				waiting = false
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for punch to start")
			}
		}
		cancel()
		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("p2pRun did not return after cancel during punch")
		}
		if err == nil {
			t.Fatal("cancelled p2pRun must fail")
		}
		state, _, _ := p2pErrorDetails(err)
		if state != p2pStateUnknown {
			t.Fatalf("post-init cancel state=%s, want unknown (init already carried op)", state)
		}
		if transferCalls.Load() != 0 {
			t.Fatalf("transfer started after cancel during punch: %d", transferCalls.Load())
		}
	})

	t.Run("p2pRun-cancel-during-JoinRelay-no-transfer", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sess := newB6FakeSession()
		sess.joinStarted = make(chan struct{})
		sess.joinRelease = make(chan struct{})
		var transferCalls atomic.Int32
		done := make(chan error, 1)
		go func() {
			_, err := c.p2pRun("agent-1", p2pOp{
				op: "put", policy: pathPolicy{URelayOnly: true}, budget: c.deadlineBudget(2 * time.Second),
				ctx: ctx, session: sess, attempt: &p2pAttempt{c: c, agentID: "agent-1"},
			}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
				transferCalls.Add(1)
				return p2pRes{}, nil
			})
			done <- err
		}()
		waiting := true
		for waiting {
			select {
			case m := <-h.Sent:
				b6RouteHandshake(h, m)
				b6RouteRelayTicket(h, m)
			case <-sess.joinStarted:
				waiting = false
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for JoinRelay to start")
			}
		}
		cancel()
		close(sess.joinRelease)
		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("p2pRun did not return after cancel during JoinRelay")
		}
		if err == nil {
			t.Fatal("cancelled JoinRelay p2pRun must fail")
		}
		state, _, _ := p2pErrorDetails(err)
		if state != p2pStateUnknown {
			t.Fatalf("post-init JoinRelay cancel state=%s, want unknown", state)
		}
		if transferCalls.Load() != 0 {
			t.Fatalf("transfer started after cancel during JoinRelay: %d", transferCalls.Load())
		}
	})
}

// TestN11PutDecisionTimeoutClassification 验证 L1：超时/取消退出码由显式
// decision 字段（Timeout/Cancelled）决定，不解析 reason 文案。
func TestN11PutDecisionTimeoutClassification(t *testing.T) {
	old := n1OldSnapshot("old")
	plan := putPlan{
		sourceSize: 5, sourceSHA: n1SHA("hello"), baseline: old,
		nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true},
	}
	full := retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true}

	// P2P 已派发（结果未知）后预算耗尽：结论保持 unknown，显式 Timeout=true。
	dispatched := attemptFacts{delivery: deliveryUncertain, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork}
	expired := full
	expired.Remaining = 0
	expired.BudgetExpired = true
	dec := decidePut(plan, dispatched, expired)
	if dec.conclusion != putResultUnknown || dec.nextPath != "" || !dec.Timeout || dec.Cancelled {
		t.Fatalf("dispatched+budget-expired decision = %+v, want unknown/no-next/Timeout", dec)
	}

	// 确定未派发网络失败 + 目标同基线 + 预算耗尽：not-committed + Timeout=true。
	notSent := attemptFacts{delivery: deliveryNotSent, receipt: receiptNone, writer: writerNotStarted, failure: failureNetwork, observation: targetSameBaseline}
	dec = decidePut(plan, notSent, expired)
	if dec.conclusion != putResultNotCommitted || dec.nextPath != "" || !dec.Timeout || dec.Cancelled {
		t.Fatalf("not-sent+budget-expired decision = %+v, want not-committed/Timeout", dec)
	}

	// ctx 取消（非 DeadlineExceeded）：Cancelled=true、Timeout=false。
	cancelled := full
	cancelled.Remaining = 0
	cancelled.Cancelled = true
	dec = decidePut(plan, attemptFacts{delivery: deliveryNotSent, writer: writerNotStarted, failure: failureCancel, observation: targetSameBaseline}, cancelled)
	if dec.conclusion != putResultNotCommitted || dec.nextPath != "" || dec.Timeout || !dec.Cancelled {
		t.Fatalf("cancelled decision = %+v, want not-committed/Cancelled", dec)
	}

	// committed / conflict 绝不带超时/取消标记。
	dec = decidePut(plan, attemptFacts{delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped}, retryBudget{BudgetExpired: true, Cancelled: true})
	if dec.conclusion != putResultCommitted || dec.Timeout || dec.Cancelled {
		t.Fatalf("committed decision = %+v, must not carry stop flags", dec)
	}
	dec = decidePut(plan, attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: failureConflict, explicitConflict: true}, retryBudget{BudgetExpired: true, Cancelled: true})
	if dec.conclusion != putResultConflict || dec.Timeout || dec.Cancelled {
		t.Fatalf("conflict decision = %+v, must not carry stop flags", dec)
	}
}

func TestN11PutTimeoutExitCodeFromExplicitDecision(t *testing.T) {
	const content = "b6 timeout classification payload"
	old := n1OldSnapshot("old")

	t.Run("dispatched-p2p-then-budget-expiry-is-unknown-exit3", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		clk := newFakeBudgetClock()
		var snapCalls, wssCalls, p2pCalls atomic.Int32
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return old
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Result = true, putResultCommitted
			return res, exitOK
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			clk.Advance(100 * time.Millisecond) // budget expires after the write was dispatched
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")}
		})
		c := b6OpenCtl()
		c.budgetClk = clk
		res, code := c.putJSON("agent-1", local, "remote/x", 0, 100*time.Millisecond, xferOpts{})
		if res == nil || code != exitTimeout || res.OK || res.Result != putResultUnknown {
			t.Fatalf("dispatched P2P + budget expiry: code=%d res=%+v, want exitTimeout(3)/unknown", code, res)
		}
		if !strings.Contains(res.Error, "wait budget exhausted") {
			t.Fatalf("error should carry explicit budget-timeout detail: %q", res.Error)
		}
		if p2pCalls.Load() != 1 || wssCalls.Load() != 0 || snapCalls.Load() != 1 {
			t.Fatalf("calls p2p/wss/snap = %d/%d/%d, want 1/0/1", p2pCalls.Load(), wssCalls.Load(), snapCalls.Load())
		}
	})

	t.Run("not-sent-p2p-then-budget-expiry-is-not-committed-exit3", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		clk := newFakeBudgetClock()
		var wssCalls, snapCalls, p2pCalls atomic.Int32
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return old
		})
		n11B5OverrideWSS(t, func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Result = true, putResultCommitted
			return res, exitOK
		})
		n11B5OverrideP2P(t, func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			clk.Advance(100 * time.Millisecond)
			return p2pRes{}, &p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")}
		})
		c := b6OpenCtl()
		c.budgetClk = clk
		res, code := c.putJSON("agent-1", local, "remote/x", 0, 100*time.Millisecond, xferOpts{})
		if res == nil || code != exitTimeout || res.OK || res.Result != putResultNotCommitted {
			t.Fatalf("not-sent P2P + budget expiry: code=%d res=%+v, want exitTimeout(3)/not-committed", code, res)
		}
		if !strings.Contains(res.Error, "wait budget exhausted") {
			t.Fatalf("error should carry explicit budget-timeout detail: %q", res.Error)
		}
		if p2pCalls.Load() != 1 || wssCalls.Load() != 0 || snapCalls.Load() != 1 {
			t.Fatalf("calls p2p/wss/snap = %d/%d/%d, want 1/0/1", p2pCalls.Load(), wssCalls.Load(), snapCalls.Load())
		}
	})
}

// TestN11RateLimitedWSSPacingCancellable 验证 L2：限速等待可取消/受预算约束，
// 取消/到期不拖完整个分块间隔且不再发送后续分块或 fend。
func TestN11RateLimitedWSSPacingCancellable(t *testing.T) {
	content := strings.Repeat("rate-payload-", 4096) // > one 36KiB chunk
	sum := n1SHA(content)
	size := int64(len(content))

	t.Run("context-cancel-during-pacing-stops-next-chunk", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan b6CallResult, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x", 1 /* 1 byte/s */, 5*time.Second,
				xferOpts{Path: pathPolicy{RelayOnly: true}}, withPutContext(ctx))
			done <- b6CallResult{res, code}
		}()
		var puts, chunks, fends int
		var r b6CallResult
		gotResult := false
		for !gotResult {
			select {
			case m := <-h.Sent:
				switch m.T {
				case "put":
					puts++
					h.Route(wa.Msg{T: "fack", ID: m.ID, Agent: "agent-1", OK: true, Offset: 0})
				case "fchunk":
					chunks++
					if chunks == 1 {
						// The adapter is now in the rate-limit wait for chunk 2.
						cancel()
					}
				case "fend":
					fends++
				}
			case r = <-done:
				gotResult = true
			case <-time.After(5 * time.Second):
				t.Fatal("rate-limited put did not return after cancellation")
			}
		}
		if r.res == nil || r.res.OK || r.res.Result == putResultCommitted || r.code == exitOK {
			t.Fatalf("cancelled pacing must not succeed: code=%d res=%+v", r.code, r.res)
		}
		if !strings.Contains(strings.ToLower(r.res.Error), "cancel") {
			t.Fatalf("error should explain pacing cancellation: %q", r.res.Error)
		}
		if puts != 1 || chunks != 1 || fends != 0 {
			t.Fatalf("frames put/fchunk/fend = %d/%d/%d, want 1/1/0 (no chunk/fend after cancel)", puts, chunks, fends)
		}
	})

	t.Run("budget-expiry-during-pacing-stops-next-chunk", func(t *testing.T) {
		local, _, _ := n11B5Input(t, content)
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		})
		done := make(chan b6CallResult, 1)
		go func() {
			res, code := c.putJSON("agent-1", local, "remote/x", 1 /* 1 byte/s */, 100*time.Millisecond,
				xferOpts{Path: pathPolicy{RelayOnly: true}})
			done <- b6CallResult{res, code}
		}()
		put := h.Next(t, "put request")
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
		first := h.Next(t, "first chunk")
		if first.T != "fchunk" {
			t.Fatalf("expected first fchunk, got %+v", first)
		}
		// The adapter is now waiting for the paced next chunk with the remaining budget.
		clk.waitTimerOf(t, 100*time.Millisecond, "rate-limit pacing wait bounded by budget")
		clk.Advance(100 * time.Millisecond)
		var r b6CallResult
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("rate-limited put did not return after budget expiry")
		}
		if r.res == nil || r.code != exitTimeout || r.res.OK || r.res.Result != putResultNotCommitted {
			t.Fatalf("pacing budget expiry: code=%d res=%+v, want exitTimeout/not-committed", r.code, r.res)
		}
		if !strings.Contains(r.res.Error, "rate-limiting chunks") {
			t.Fatalf("error should explain rate-limit timeout: %q", r.res.Error)
		}
		if h.Count("put") != 1 || h.Count("fchunk") != 1 || h.Count("fend") != 0 {
			t.Fatalf("frames put/fchunk/fend = %d/%d/%d, want 1/1/0", h.Count("put"), h.Count("fchunk"), h.Count("fend"))
		}
		_ = sum
		_ = size
		h.AssertNoExtraFrames(t)
	})
}

// TestN11WSSCancelDoesNotAffectOtherOperation 验证 B6 第 3 点：普通 WSS 取消
// 不关闭共享健康连接，A 取消时 B 正常完成。
func TestN11WSSCancelDoesNotAffectOtherOperation(t *testing.T) {
	contentA := "wss cancel A payload"
	contentB := "wss cancel B payload"
	sumB := n1SHA(contentB)
	localA, _, _ := n11B5Input(t, contentA)
	localB, _, _ := n11B5Input(t, contentB)
	h := newN11TestHub(t)
	c := h.Ctl
	n11B5OverrideSnapshot(t, func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		return n1AbsentSnapshot()
	})
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	done := make(chan b6CallResult, 2)
	go func() {
		res, code := c.putJSON("agent-1", localA, "remote/a.bin", 0, 5*time.Second,
			xferOpts{Path: pathPolicy{RelayOnly: true}}, withPutContext(ctxA))
		done <- b6CallResult{res, code}
	}()
	go func() {
		res, code := c.putJSON("agent-1", localB, "remote/b.bin", 0, 5*time.Second,
			xferOpts{Path: pathPolicy{RelayOnly: true}})
		done <- b6CallResult{res, code}
	}()
	kindByID := map[string]string{}
	cancelledA := false
	results := 0
	var resA, resB *fileOut
	var codeA, codeB int
	deadline := time.After(5 * time.Second)
	for results < 2 {
		select {
		case m := <-h.Sent:
			switch m.T {
			case "put":
				kind := "A"
				if strings.HasSuffix(m.Path, "b.bin") {
					kind = "B"
				}
				kindByID[m.ID] = kind
				h.Route(wa.Msg{T: "fack", ID: m.ID, Agent: "agent-1", OK: true, Offset: 0})
			case "fchunk":
				// data received; nothing to reply
			case "fend":
				kind := kindByID[m.ID]
				if kind == "A" {
					if !cancelledA {
						cancelledA = true
						cancelA()
					}
				} else {
					h.Route(wa.Msg{T: "fend", ID: m.ID, Agent: "agent-1", OK: true, Size: int64(len(contentB)), SHA256: sumB})
				}
			}
		case r := <-done:
			results++
			// Match results to A/B by Local path.
			if r.res != nil && r.res.Local == localA {
				resA, codeA = r.res, r.code
			} else {
				resB, codeB = r.res, r.code
			}
		case <-deadline:
			t.Fatal("timed out waiting for concurrent WSS put operations")
		}
	}
	if resB == nil || codeB != exitOK || !resB.OK || resB.Result != putResultCommitted {
		t.Fatalf("operation B must succeed while A is cancelled: code=%d res=%+v", codeB, resB)
	}
	if resA == nil || codeA == exitOK || resA.OK || resA.Result != putResultUnknown {
		t.Fatalf("operation A cancel must stay unknown/failure: code=%d res=%+v", codeA, resA)
	}
	if !strings.Contains(strings.ToLower(resA.Error), "cancel") {
		t.Fatalf("A error should explain cancellation: %q", resA.Error)
	}
	if c.doneClosed() {
		t.Fatal("ordinary WSS cancellation closed the shared healthy connection")
	}
	if h.Count("put") != 2 || h.Count("fend") != 2 {
		t.Fatalf("frames put/fend = %d/%d, want 2/2", h.Count("put"), h.Count("fend"))
	}
	// The shared connection is still usable after A's cancellation.
	if err := c.send(&wa.Msg{T: "ctrl"}); err != nil {
		t.Fatalf("shared connection unusable after A cancellation: %v", err)
	}
	if m := h.Next(t, "post-cancel sentinel"); m.T != "ctrl" {
		t.Fatalf("unexpected frame before sentinel: %+v", m)
	}
}
