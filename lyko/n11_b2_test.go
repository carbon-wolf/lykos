package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B2：统一连接写入、发送事实与截止时间。
//
// 覆盖：
//   - 写出路径唯一（writeTrackedContext）：排队/取得写权/WriteMessage 期间分别取消或过期；
//   - 过期零新增帧；写失败事实准确（not_sent / uncertain / sent）；
//   - 写截止 = min(剩余预算, context 截止, 10s 上限)；
//   - c.send 走显式有限预算、sendTracked 接收显式 budget/context；
//   - generate addkey 共用同一写者；
//   - 写超时/写失败损坏连接：停止该代新操作并通知同代等待者；普通取消不关健康连接；
//   - 等待者（listDir/doPingJSON/tarPut 等）接入显式预算，发前过期零新增发。
//
// 所有顺序由假时钟、通道与 n11GateConn 屏障决定，不依赖 sleep。

type n11B2ListDirResult struct {
	res  *lsOut
	code int
}

type n11B2WriteResult struct {
	d   writeDelivery
	err error
}

func n11B2WaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("n11 b2: timed out waiting for %s", what)
	}
}

func TestN11WriteBudget(t *testing.T) {
	t.Run("legacy send is bounded by an explicit budget while queued", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)

		done := make(chan error, 1)
		go func() {
			done <- h.Ctl.send(&wa.Msg{T: "put", ID: "b2-send-1", Agent: "agent-1"})
		}()
		clk.waitTimerOf(t, 10*time.Second, "c.send queued on the shared write token")
		if got := h.Total(); got != 0 {
			t.Fatalf("queued c.send wrote %d frame(s) before acquiring the write token", got)
		}
		clk.Advance(10 * time.Second)
		err := waitResult(t, done, "c.send after its budget expired")
		if !errors.Is(err, errBudgetExpired) {
			t.Fatalf("queued c.send error=%v, want errBudgetExpired", err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("expired c.send wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("generate addkey uses the same writer and waits for the token", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)

		type genResult struct {
			state genSendState
			err   error
		}
		done := make(chan genResult, 1)
		go func() {
			st, err := generateSendAddKey(h.Ctl, &wa.Msg{
				T: "addkey", ID: "gk-b2-1", D: strings.Repeat("ab", 32), Msg: "b2-label",
			})
			done <- genResult{st, err}
		}()
		clk.waitTimerOf(t, 10*time.Second, "generate addkey queued on the shared write token")
		if got := h.Total(); got != 0 {
			t.Fatalf("generate addkey bypassed the shared write token and wrote %d frame(s)", got)
		}
		release()
		r := waitResult(t, done, "generate addkey result")
		if r.err != nil || r.state != genSendOK {
			t.Fatalf("generate addkey state=%v err=%v, want genSendOK", r.state, r.err)
		}
		frame := h.Next(t, "addkey frame")
		if frame.T != "addkey" || frame.ID != "gk-b2-1" || frame.Msg != "b2-label" || frame.D != strings.Repeat("ab", 32) {
			t.Fatalf("unexpected addkey frame: %+v", frame)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("listDir queue wait is charged to its timeout budget", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)

		done := make(chan n11B2ListDirResult, 1)
		go func() {
			res, code := h.Ctl.listDir("agent-1", ".", false, 20*time.Millisecond)
			done <- n11B2ListDirResult{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "listDir queued on the shared write token")
		if got := h.Total(); got != 0 {
			t.Fatalf("queued listDir wrote %d frame(s)", got)
		}
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "listDir after its budget expired")
		if r.code != exitTimeout {
			t.Fatalf("expired listDir code=%d want exitTimeout(%d): %+v", r.code, exitTimeout, r.res)
		}
		if r.res == nil || !strings.Contains(r.res.Error, "before the request could be sent") {
			t.Fatalf("expired listDir must explain the request was not sent: %+v", r.res)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("expired listDir wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("cancel while queued for the write token is not sent", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan n11B2WriteResult, 1)
		go func() {
			d, err := h.Ctl.sendTracked(ctx, h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-queued-cancel", Agent: "agent-1"})
			done <- n11B2WriteResult{d, err}
		}()
		clk.waitTimerOf(t, 5*time.Second, "sendTracked queued on the shared write token")
		cancel()
		r := waitResult(t, done, "sendTracked after queued cancellation")
		if r.d != writeNotSent || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("queued cancellation delivery=%q err=%v, want not_sent/context.Canceled", r.d, r.err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("queued cancellation wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("cancel after acquiring the write token releases it without writing", func(t *testing.T) {
		h := newN11TestHub(t)
		acquired := make(chan struct{})
		proceed := make(chan struct{})
		h.Ctl.writeAcquireCheck = func() {
			close(acquired)
			<-proceed
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan n11B2WriteResult, 1)
		go func() {
			d, err := h.Ctl.sendTracked(ctx, h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-after-acquire"})
			done <- n11B2WriteResult{d, err}
		}()
		n11B2WaitSignal(t, acquired, "post-acquire check")
		cancel()
		close(proceed)
		r := waitResult(t, done, "sendTracked after post-acquire cancellation")
		if r.d != writeNotSent || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("post-acquire cancellation delivery=%q err=%v, want not_sent/context.Canceled", r.d, r.err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("post-acquire cancellation wrote %d frame(s)", got)
		}
		h.Ctl.writeAcquireCheck = nil
		// The token must have been released and the healthy connection must still work.
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-after-cancel-ok"})
		if d != writeSent || err != nil {
			t.Fatalf("connection unusable after ordinary cancellation: delivery=%q err=%v", d, err)
		}
		if frame := h.Next(t, "follow-up put"); frame.ID != "b2-after-cancel-ok" {
			t.Fatalf("unexpected follow-up frame: %+v", frame)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("budget expiry after acquiring the write token sends zero frames", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		acquired := make(chan struct{})
		proceed := make(chan struct{})
		h.Ctl.writeAcquireCheck = func() {
			close(acquired)
			<-proceed
		}
		done := make(chan n11B2WriteResult, 1)
		go func() {
			d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(20*time.Millisecond), &wa.Msg{T: "put", ID: "b2-expire-after-acquire"})
			done <- n11B2WriteResult{d, err}
		}()
		n11B2WaitSignal(t, acquired, "post-acquire check")
		clk.Advance(20 * time.Millisecond)
		close(proceed)
		r := waitResult(t, done, "writeTracked after post-acquire expiry")
		if r.d != writeNotSent || !errors.Is(r.err, errBudgetExpired) {
			t.Fatalf("post-acquire expiry delivery=%q err=%v, want not_sent/errBudgetExpired", r.d, r.err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("post-acquire expiry wrote %d frame(s)", got)
		}
		h.Ctl.writeAcquireCheck = nil
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-after-expiry-ok"})
		if d != writeSent || err != nil {
			t.Fatalf("healthy connection damaged by pre-write expiry: delivery=%q err=%v", d, err)
		}
		if frame := h.Next(t, "follow-up put"); frame.ID != "b2-after-expiry-ok" {
			t.Fatalf("unexpected follow-up frame: %+v", frame)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("cancel during WriteMessage does not close a healthy connection", func(t *testing.T) {
		h := newN11GatedTestHub(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h.Gate.ArmBlock()
		done := make(chan n11B2WriteResult, 1)
		go func() {
			d, err := h.Ctl.sendTracked(ctx, h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-inflight-cancel", Agent: "agent-1"})
			done <- n11B2WriteResult{d, err}
		}()
		h.Gate.WaitBlocked(t, "in-flight write")
		cancel()
		h.Gate.Release()
		r := waitResult(t, done, "writeTracked after in-flight cancellation")
		if r.d != writeSent || r.err != nil {
			t.Fatalf("in-flight write that completed must be reported sent: delivery=%q err=%v", r.d, r.err)
		}
		if frame := h.Next(t, "in-flight put"); frame.T != "put" || frame.ID != "b2-inflight-cancel" {
			t.Fatalf("unexpected in-flight frame: %+v", frame)
		}
		select {
		case <-h.Ctl.doneCh:
			t.Fatal("ordinary request cancellation closed the shared healthy connection")
		default:
		}
		// The connection must remain usable for the next request.
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-after-inflight-cancel"})
		if d != writeSent || err != nil {
			t.Fatalf("connection unusable after in-flight cancellation: delivery=%q err=%v", d, err)
		}
		if frame := h.Next(t, "subsequent put"); frame.ID != "b2-after-inflight-cancel" {
			t.Fatalf("unexpected subsequent frame: %+v", frame)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("write failure reports uncertain, stops the generation and wakes waiters", func(t *testing.T) {
		h := newN11GatedTestHub(t)
		h.Gate.ArmBlock()
		waitErr := make(chan error, 1)
		go func() {
			_, err := h.Ctl.waitMsgUntil("agent-1", "b2-waiter", []string{"exit"}, h.Ctl.deadlineBudget(5*time.Second))
			waitErr <- err
		}()
		done := make(chan n11B2WriteResult, 1)
		go func() {
			d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-write-fail", Agent: "agent-1"})
			done <- n11B2WriteResult{d, err}
		}()
		h.Gate.WaitBlocked(t, "failing write")
		h.Gate.ReleaseWithError(os.ErrDeadlineExceeded)
		r := waitResult(t, done, "failed write")
		if r.d != writeUncertain || r.err == nil {
			t.Fatalf("failed WriteMessage delivery=%q err=%v, want uncertain + error", r.d, r.err)
		}
		if got := h.Count("put"); got != 0 {
			t.Fatalf("failed write reached the hub: put frames=%d", got)
		}
		select {
		case <-h.Ctl.doneCh:
		default:
			t.Fatal("write failure did not notify the same-generation doneCh")
		}
		if err := waitResult(t, waitErr, "same-generation waiter"); !errors.Is(err, errConnClosed) {
			t.Fatalf("same-generation waiter err=%v, want errConnClosed", err)
		}
		// The damaged generation must refuse new operations without writing any frame.
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-after-fail"})
		if d != writeNotSent || !errors.Is(err, errConnClosed) {
			t.Fatalf("write after failed generation: delivery=%q err=%v, want not_sent/errConnClosed", d, err)
		}
		if got := h.Count("put"); got != 0 {
			t.Fatalf("new operation on broken generation wrote %d frame(s)", got)
		}
	})

	t.Run("write deadline is min(remaining budget, 10s cap)", func(t *testing.T) {
		h := newN11GatedTestHub(t)
		for i, tc := range []struct {
			budget           time.Duration
			wantMin, wantMax time.Duration
		}{
			{budget: 30 * time.Second, wantMin: 9 * time.Second, wantMax: 11 * time.Second},
			{budget: 2 * time.Second, wantMin: 2 * time.Second, wantMax: 3 * time.Second},
		} {
			h.Gate.ArmBlock()
			before := time.Now()
			done := make(chan n11B2WriteResult, 1)
			id := fmt.Sprintf("b2-deadline-%d", i)
			go func() {
				d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(tc.budget), &wa.Msg{T: "put", ID: id, Agent: "agent-1"})
				done <- n11B2WriteResult{d, err}
			}()
			h.Gate.WaitBlocked(t, "deadline write")
			dl := h.Gate.LastWriteDeadline()
			if dl.Before(before.Add(tc.wantMin)) || dl.After(before.Add(tc.wantMax)) {
				t.Fatalf("budget %v: write deadline %v not within [%v, %v] after start", tc.budget, dl, before.Add(tc.wantMin), before.Add(tc.wantMax))
			}
			h.Gate.Release()
			r := waitResult(t, done, "deadline write result")
			if r.d != writeSent || r.err != nil {
				t.Fatalf("budget %v write: delivery=%q err=%v, want sent", tc.budget, r.d, r.err)
			}
			if frame := h.Next(t, "deadline put"); frame.ID != id {
				t.Fatalf("unexpected deadline frame: %+v", frame)
			}
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("closed generation refuses new writes without sending", func(t *testing.T) {
		h := newN11TestHub(t)
		h.Disconnect()
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-closed"})
		if d != writeNotSent || !errors.Is(err, errConnClosed) {
			t.Fatalf("closed generation write: delivery=%q err=%v, want not_sent/errConnClosed", d, err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("closed generation wrote %d frame(s)", got)
		}
	})

	t.Run("pre-cancelled context is not sent", func(t *testing.T) {
		h := newN11TestHub(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		d, err := h.Ctl.sendTracked(ctx, h.Ctl.deadlineBudget(5*time.Second), &wa.Msg{T: "put", ID: "b2-pre-cancel"})
		if d != writeNotSent || !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-cancelled send: delivery=%q err=%v, want not_sent/context.Canceled", d, err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("pre-cancelled send wrote %d frame(s)", got)
		}
		h.AssertNoExtraFrames(t)
	})
}

// TestN11WaitBudgetSharedDeadline 验证剩余等待者已迁到显式预算：
// 发送排队、写调用与回执等待共享同一截止；发前过期零新增帧；到期后不再发新请求。
func TestN11WaitBudgetSharedDeadline(t *testing.T) {
	t.Run("listDir send and reply wait share one deadline", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		done := make(chan n11B2ListDirResult, 1)
		go func() {
			res, code := h.Ctl.listDir("agent-1", ".", false, 30*time.Millisecond)
			done <- n11B2ListDirResult{res, code}
		}()
		frame := h.Next(t, "ls request")
		if frame.T != "ls" || frame.ID == "" {
			t.Fatalf("unexpected ls frame: %+v", frame)
		}
		clk.waitTimerOf(t, 30*time.Millisecond, "listDir reply wait")
		clk.Advance(30 * time.Millisecond)
		r := waitResult(t, done, "listDir reply timeout")
		if r.code != exitTimeout {
			t.Fatalf("listDir reply timeout code=%d want exitTimeout: %+v", r.code, r.res)
		}
		if r.res == nil || !strings.Contains(r.res.Error, "timeout") {
			t.Fatalf("listDir timeout error unexpected: %+v", r.res)
		}
		if got := h.Total(); got != 1 {
			t.Fatalf("listDir timeout wrote extra frames: total=%d, want 1 (only ls)", got)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("doPingJSON send queue is bounded and expired request writes zero frames", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)
		done := make(chan struct {
			res  *msgOut
			code int
		}, 1)
		go func() {
			res, code := h.Ctl.doPingJSON("agent-1", 20*time.Millisecond)
			done <- struct {
				res  *msgOut
				code int
			}{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "doPingJSON queued on the shared write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "doPingJSON after budget expiry")
		if r.code != exitTimeout || r.res == nil || !strings.Contains(r.res.Error, "send ping") || !strings.Contains(r.res.Error, "before the request could be sent") {
			t.Fatalf("expired doPingJSON result unexpected: code=%d res=%+v", r.code, r.res)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("expired doPingJSON wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("tarPut send queue is bounded by its timeout budget", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(dir+string(os.PathSeparator)+"payload.txt", []byte("tar payload"), 0o644); err != nil {
			t.Fatal(err)
		}
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		release := occupyWriteToken(h.Ctl)
		done := make(chan struct {
			res  *treeOut
			code int
		}, 1)
		go func() {
			res, code := h.Ctl.tarPut("agent-1", dir, "C:\\remote\\tree", xferOpts{}, 20*time.Millisecond)
			done <- struct {
				res  *treeOut
				code int
			}{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "tarPut queued on the shared write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "tarPut after budget expiry")
		if r.code != exitTimeout || r.res == nil || !strings.Contains(r.res.Error, "before the request could be sent") {
			t.Fatalf("expired tarPut result unexpected: code=%d res=%+v", r.code, r.res)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("expired tarPut wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})
}
