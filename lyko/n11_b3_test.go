package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B3：统一请求订阅生命周期。
//
// 覆盖：秒回、连续 fack→fend 同一订阅、队列条数/字节上界满队列显式失败、
// 重复释放幂等、断线（先交付已排队帧再报连接关闭）、迟到帧丢弃计数且不进
// REPL msgCh、活动订阅归零、重复活动 ID 拒绝、来源/类型/agents 校验、
// 旧注册表 routeEnt 兼容接管。

func n11B3RequireDelivered(t *testing.T, sub *request, what string) *wa.Msg {
	t.Helper()
	m, ok, err := sub.tryRecv()
	if err != nil || !ok {
		t.Fatalf("%s was not delivered to the registered request (ok=%v err=%v)", what, ok, err)
	}
	return m
}

func n11B3NoQueued(sub *request) bool {
	m, ok, err := sub.tryRecv()
	return m == nil && !ok && err == nil
}

func TestN11SubscriptionLifetime(t *testing.T) {
	t.Run("immediate reply and active count returns to zero", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("n")
		if !isTrackedRequestID(id) || !strings.HasPrefix(id, trackedRequestPrefix) || len(id) > 128 {
			t.Fatalf("request id %q lacks the identifiable prefix or exceeds hub limits", id)
		}
		sub, err := c.openRequest(id, "agent-1", "pong", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("active requests after open = %d, want 1", got)
		}
		h.Route(wa.Msg{T: "pong", ID: id, Agent: "agent-1", OK: true})
		m := n11B3RequireDelivered(t, sub, "immediate pong reply")
		if m.T != "pong" || m.ID != id {
			t.Fatalf("delivered frame = %+v", m)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("active requests before release = %d, want 1", got)
		}
		sub.release()
		sub.release() // duplicate release must be safe/idempotent
		if got := c.activeRequestCount(); got != 0 {
			t.Fatalf("active requests after duplicate release = %d, want 0", got)
		}
		if _, err := sub.next(c.deadlineBudget(time.Second)); !errors.Is(err, errRequestReleased) {
			t.Fatalf("next after release err=%v, want errRequestReleased", err)
		}
	})

	t.Run("continuous fack and fend keep one subscription", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("p")
		sub, err := c.openRequest(id, "agent-1", "fack", "fend", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		h.Route(wa.Msg{T: "fack", ID: id, Agent: "agent-1", OK: true, Offset: 0})
		fack, err := sub.wait(c.deadlineBudget(time.Second), "fack", "err")
		if err != nil || fack.T != "fack" || fack.ID != id {
			t.Fatalf("fack wait: m=%+v err=%v", fack, err)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("fack→fend re-subscribed: active=%d, want 1", got)
		}
		h.Route(wa.Msg{T: "fend", ID: id, Agent: "agent-1", OK: true, Size: 4, SHA256: n1SHA("abcd")})
		fend, err := sub.wait(c.deadlineBudget(time.Second), "fend", "err")
		if err != nil || fend.T != "fend" || fend.ID != id {
			t.Fatalf("fend wait: m=%+v err=%v", fend, err)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("active after fend before release = %d, want 1", got)
		}
	})

	t.Run("full queue fails explicitly and wakes the waiter", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		c.subMaxMsgs = 2
		id := c.nextRequestID("q")
		sub, err := c.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		for i := 0; i < 3; i++ {
			h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running", D: "data"})
		}
		m, ok, rerr := sub.tryRecv()
		if m != nil || ok || !errors.Is(rerr, errSubscriptionFull) {
			t.Fatalf("overflowed queue must fail explicitly: m=%+v ok=%v err=%v", m, ok, rerr)
		}
		if _, err := sub.next(c.deadlineBudget(time.Second)); !errors.Is(err, errSubscriptionFull) {
			t.Fatalf("next after overflow err=%v, want errSubscriptionFull", err)
		}
		if c.droppedFrameCount() < 1 {
			t.Fatalf("overflow drop was not counted")
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("overflow must not silently drop subscription registration: active=%d", got)
		}
	})

	t.Run("byte budget fails explicitly on oversized/full queue", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		c.subMaxMsgs = 64
		c.subMaxBytes = 256
		id := c.nextRequestID("q")
		sub, err := c.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		big := strings.Repeat("x", 600)
		h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running", D: big})
		if _, ok, rerr := sub.tryRecv(); ok || !errors.Is(rerr, errSubscriptionFull) {
			t.Fatalf("oversized frame must fail the subscription explicitly: ok=%v err=%v", ok, rerr)
		}
	})

	t.Run("disconnect drains queued frames then reports closed generation", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("q")
		sub, err := c.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running"})
		h.Disconnect()
		m := n11B3RequireDelivered(t, sub, "queued frame before disconnect")
		if m.T != "job_data" {
			t.Fatalf("unexpected queued frame: %+v", m)
		}
		_, err = sub.next(c.deadlineBudget(5 * time.Second))
		if !errors.Is(err, errConnClosed) {
			t.Fatalf("next after disconnect err=%v, want errConnClosed", err)
		}
	})

	t.Run("budget timeout on empty queue is explicit", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		id := c.nextRequestID("q")
		sub, err := c.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		done := make(chan error, 1)
		go func() {
			_, werr := sub.next(c.deadlineBudget(20 * time.Millisecond))
			done <- werr
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "registered request wait")
		clk.Advance(20 * time.Millisecond)
		if werr := waitResult(t, done, "request timeout"); !errors.Is(werr, errTimeout) {
			t.Fatalf("empty queue timeout err=%v, want errTimeout", werr)
		}
		_ = n11B3NoQueued
	})

	t.Run("duplicate active id is rejected and release allows reuse", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("k")
		first, err := c.openRequest(id, "agent-1", "keys", "err")
		if err != nil {
			t.Fatalf("first openRequest: %v", err)
		}
		if _, err := c.openRequest(id, "agent-1", "keys", "err"); !errors.Is(err, errDuplicateRequest) {
			t.Fatalf("duplicate active id err=%v, want errDuplicateRequest", err)
		}
		first.release()
		second, err := c.openRequest(id, "agent-1", "keys", "err")
		if err != nil {
			t.Fatalf("reopen after release: %v", err)
		}
		second.release()
		if got := c.activeRequestCount(); got != 0 {
			t.Fatalf("active after release = %d, want 0", got)
		}
	})

	t.Run("late frames are dropped and counted without msgCh mirror or new route", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("q")
		sub, err := c.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "running"})
		n11B3RequireDelivered(t, sub, "active job_data")
		sub.release()
		before := c.droppedFrameCount()
		h.Route(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "exited", Code: 0})
		h.Route(wa.Msg{T: "exit", ID: c.nextRequestID("never-opened"), Agent: "agent-1", Code: 0})
		if got := c.droppedFrameCount(); got < before+2 {
			t.Fatalf("late tracked frames dropped=%d, want at least %d", got-before, 2)
		}
		if got := c.activeRequestCount(); got != 0 {
			t.Fatalf("late frames revived active subscriptions=%d", got)
		}
		c.routeMu.Lock()
		_, hasRoute := c.routes[id]
		_, hasReq := c.requests[id]
		c.routeMu.Unlock()
		if hasRoute || hasReq {
			t.Fatalf("late frames created route/request entry: route=%v req=%v", hasRoute, hasReq)
		}
		select {
		case m := <-c.msgCh:
			t.Fatalf("late tracked frame mirrored into msgCh: %+v", m)
		default:
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("source type and agents broadcast are not terminal evidence", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		id := c.nextRequestID("e")
		sub, err := c.openRequest(id, "agent-1", "exit", "err", "out")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		before := c.droppedFrameCount()
		h.Route(wa.Msg{T: "exit", ID: id, Agent: "agent-2", Code: 0})          // wrong source
		h.Route(wa.Msg{T: "msg", ID: id, Agent: "agent-1", Msg: "unexpected"}) // wrong type
		if got := c.droppedFrameCount(); got < before+2 {
			t.Fatalf("wrong source/type drops=%d, want >=2", got-before)
		}
		if !n11B3NoQueued(sub) {
			t.Fatal("wrong-source/type frames reached the request queue")
		}
		// agents broadcast must not enter the request terminal judgement.
		h.Route(wa.Msg{T: "agents", ID: id, List: []wa.AgentInfo{{ID: "agent-1"}}})
		if !n11B3NoQueued(sub) {
			t.Fatal("agents broadcast entered the request queue")
		}
		h.Route(wa.Msg{T: "exit", ID: id, Agent: "agent-1", Code: 7})
		m := n11B3RequireDelivered(t, sub, "valid exit from expected source")
		if m.T != "exit" || m.Code != 7 {
			t.Fatalf("valid exit not delivered: %+v", m)
		}
	})

	t.Run("pre-registered legacy route is adopted once", func(t *testing.T) {
		c := &ctl{
			routes: map[string]*routeEnt{},
			tag:    "",
			msgCh:  make(chan wa.Msg, 4),
		}
		reply := wa.Msg{T: "err", ID: "k--1", Msg: "legacy preloaded"}
		e := &routeEnt{ch: make(chan wa.Msg, 1)}
		e.ch <- reply
		c.routes["k--1"] = e
		id := c.nextRequestID("k") // "rq-k--1"; legacy route keyed by unprefixed id
		sub, err := c.openRequest(id, "", "keys", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		if _, still := c.routes["k--1"]; still {
			t.Fatal("legacy route entry was not adopted/removed")
		}
		m := n11B3RequireDelivered(t, sub, "adopted legacy reply")
		if m.T != "err" || m.ID != id || m.Msg != "legacy preloaded" {
			t.Fatalf("adopted reply=%+v, want err with rewritten request id %q", m, id)
		}
	})

	t.Run("old generation request does not follow a new ctl", func(t *testing.T) {
		old := &ctl{msgCh: make(chan wa.Msg, 8), doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		newc := &ctl{msgCh: make(chan wa.Msg, 8), doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		id := old.nextRequestID("q")
		sub, err := old.openRequest(id, "agent-1", "job_data", "err")
		if err != nil {
			t.Fatalf("openRequest: %v", err)
		}
		defer sub.release()
		newc.routeMsg(wa.Msg{T: "job_data", ID: id, Agent: "agent-1", OK: true, State: "exited", Code: 0})
		if newc.droppedFrameCount() != 1 || newc.activeRequestCount() != 0 {
			t.Fatalf("new ctl must drop frames for an old generation request: dropped=%d active=%d", newc.droppedFrameCount(), newc.activeRequestCount())
		}
		if !n11B3NoQueued(sub) {
			t.Fatal("old generation request received a frame routed on the new ctl")
		}
		select {
		case m := <-newc.msgCh:
			t.Fatalf("old request frame was broadcast into the new ctl msgCh: %+v", m)
		default:
		}
		close(old.doneCh)
		if _, err := sub.next(old.deadlineBudget(5 * time.Second)); !errors.Is(err, errConnClosed) {
			t.Fatalf("old generation request must follow its own doneCh, err=%v", err)
		}
	})
}

// TestN11OperationSubscriptions 验证已迁移调用点在发送前登记订阅、跨多帧保持
// 同一订阅，并在返回后释放（活动订阅归零、回复不镜像进 msgCh）。
func TestN11OperationSubscriptions(t *testing.T) {
	t.Run("listDir registers before send and releases", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		type result struct {
			res  *lsOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.listDir("agent-1", ".", false, 2*time.Second)
			done <- result{res, code}
		}()
		frame := h.Next(t, "ls request")
		if frame.T != "ls" || !strings.HasPrefix(frame.ID, trackedRequestPrefix) || len(frame.ID) > 128 {
			t.Fatalf("ls request id/type unexpected: %+v", frame)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("active requests after ls send = %d, want 1", got)
		}
		h.Route(wa.Msg{T: "ls", ID: frame.ID, Agent: "agent-1", OK: true, Path: ".", Entries: []wa.Entry{{Name: "a.txt"}}})
		got := waitResult(t, done, "listDir result")
		if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Count != 1 {
			t.Fatalf("listDir result=%+v code=%d", got.res, got.code)
		}
		if n := c.activeRequestCount(); n != 0 {
			t.Fatalf("active requests after listDir returned = %d, want 0", n)
		}
		select {
		case m := <-c.msgCh:
			t.Fatalf("subscription reply was mirrored into msgCh: %+v", m)
		default:
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("putWSS keeps one subscription across fack and fend", func(t *testing.T) {
		dir := t.TempDir()
		local := filepath.Join(dir, "input.bin")
		content := "hello wss put"
		if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := n1SHA(content)
		size := int64(len(content))
		h := newN11TestHub(t)
		c := h.Ctl
		opts := xferOpts{Path: pathPolicy{RelayOnly: true}}
		plan := putPlan{
			sourceSize: size, sourceSHA: sum,
			baseline: remoteSnapshot{Known: true, Exists: false},
			nextPath: "", tried: map[writePath]bool{},
		}
		pres := &fileOut{Agent: "agent-1", Remote: "C:\\remote\\x.bin", Local: local, Size: size, SHA256: sum}
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			r, code := c.putWSS("agent-1", local, "C:\\remote\\x.bin", size, sum, 0, 2*time.Second, opts, pres, plan)
			done <- result{r, code}
		}()
		put := h.Next(t, "put request")
		if put.T != "put" || !strings.HasPrefix(put.ID, trackedRequestPrefix) || len(put.ID) > 128 {
			t.Fatalf("put request id/type unexpected: %+v", put)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("active requests after put send = %d, want 1", got)
		}
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
		var fend wa.Msg
		for {
			m := h.Next(t, "fchunk/fend frame")
			if m.T == "fchunk" {
				continue
			}
			if m.T == "fend" {
				fend = m
				break
			}
			t.Fatalf("unexpected frame while uploading: %+v", m)
		}
		if got := c.activeRequestCount(); got != 1 {
			t.Fatalf("putWSS re-subscribed between fack and fend: active=%d, want 1", got)
		}
		h.Route(wa.Msg{T: "fend", ID: fend.ID, Agent: "agent-1", OK: true, Size: size, SHA256: sum})
		got := waitResult(t, done, "putWSS result")
		if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Result != putResultCommitted {
			t.Fatalf("putWSS result=%+v code=%d", got.res, got.code)
		}
		if n := c.activeRequestCount(); n != 0 {
			t.Fatalf("active requests after putWSS returned = %d, want 0", n)
		}
		select {
		case m := <-c.msgCh:
			t.Fatalf("WSS put reply was mirrored into msgCh: %+v", m)
		default:
		}
		h.AssertNoExtraFrames(t)
	})
}

// TestN11ReplExecSubscription 验证 REPL exec 只在发送前登记的订阅上处理事件
// 与终态：msgCh 不再承载第二套终态处理；迟到 exit 计数丢弃且不改写审计。
func TestN11ReplExecSubscription(t *testing.T) {
	h := newN11TestHub(t)
	c := h.Ctl
	harness := n1NewReplHarness(t, c, nil)
	done := make(chan struct{})
	go func() {
		harness.r.handleLine("exec -y --timeout 5s echo hi")
		close(done)
	}()
	req := h.Next(t, "exec request")
	if req.T != "exec" || !strings.HasPrefix(req.ID, trackedRequestPrefix) || len(req.ID) > 128 {
		t.Fatalf("exec request id/type unexpected: %+v", req)
	}
	if got := c.activeRequestCount(); got != 1 {
		t.Fatalf("active requests after exec send = %d, want 1", got)
	}
	c.routeMsg(wa.Msg{T: "out", ID: req.ID, Agent: "node1", D: "hello-sub "})
	c.routeMsg(wa.Msg{T: "eout", ID: req.ID, Agent: "node1", E: "warn-sub"})
	select {
	case m := <-c.msgCh:
		t.Fatalf("exec subscription frame leaked into msgCh: %+v", m)
	default:
	}
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 0})
	n1WaitDone(t, done, "repl exec subscription", 5*time.Second)

	out := harness.out.String()
	for _, want := range []string{"hello-sub ", "warn-sub", "[exit 0]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("REPL exec subscription output missing %q: %q", want, out)
		}
	}
	if got := c.activeRequestCount(); got != 0 {
		t.Fatalf("active requests after REPL exec = %d, want 0", got)
	}
	select {
	case m := <-c.msgCh:
		t.Fatalf("REPL exec terminal frame was retained in msgCh after return: %+v", m)
	default:
	}
	entries := harness.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 REPL exec audit entry, got %d: %+v", len(entries), entries)
	}
	if e := entries[0]; e.Source != "repl" || e.Action != "exec" || !e.OK || e.ExitCode != exitOK {
		t.Fatalf("unexpected REPL exec audit entry: %+v", e)
	}

	// Late terminal after return: dropped/counted, not mirrored into msgCh, not
	// able to touch the final result or audit.
	beforeDrop := c.droppedFrameCount()
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "node1", Code: 0})
	if c.droppedFrameCount() <= beforeDrop {
		t.Fatal("late REPL exec terminal was not counted as dropped")
	}
	select {
	case m := <-c.msgCh:
		t.Fatalf("late REPL exec terminal mirrored into msgCh: %+v", m)
	default:
	}
	if after := len(harness.auditEntries(t)); after != 1 {
		t.Fatalf("late terminal changed audit entries: %d", after)
	}
	if got := c.activeRequestCount(); got != 0 {
		t.Fatalf("late terminal revived REPL exec subscription: active=%d", got)
	}
	h.AssertNoExtraFrames(t)
}
