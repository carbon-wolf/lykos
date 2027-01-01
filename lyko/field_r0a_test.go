package main

import (
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// R0a（ROADMAP §5.2 / N1.5）：一条控制连接、两个节点、只读请求。
//
// 本文件只补充受控回环夹具上的验收对照，不改生产逻辑。夹具：
//   - newN11TestHub / newN11GatedTestHub：真实本地回环 WebSocket，测试经 Route 按顺序注入回执；
//   - fakeBudgetClock：c.budgetClk 注入假时钟，预算到期由 Advance 精确驱动；
//   - n11GateConn：ArmBlock/Release 阻塞或放行底层 Write，区分“等待 A 回执”和“尚未取得写权”。

// r0aStatResult 是 statWithin 的 goroutine 返回形状。
type r0aStatResult struct {
	res  *statOut
	code int
}

// r0aStartStat 用同一 ctl 的本地预算启动一次只读 stat。测试直接调用 statWithin，
// 让“同一连接、不同节点、独立预算”这一契约成为观察对象。
func r0aStartStat(c *ctl, agentID, path string, budget waitBudget) <-chan r0aStatResult {
	done := make(chan r0aStatResult, 1)
	go func() {
		res, code := c.statWithin(agentID, path, true, budget)
		done <- r0aStatResult{res: res, code: code}
	}()
	return done
}

// r0aRouteStat 按生产回包形状投递一条 stat 成功回执，检验 ID/来源/内容归属。
func r0aRouteStat(t *testing.T, h *n11TestHub, req wa.Msg, agentID, path string, size int64, mtime int64, sha string) {
	t.Helper()
	if req.T != "stat" {
		t.Fatalf("expected stat request, got %+v", req)
	}
	if req.Agent != agentID || req.Path != path {
		t.Fatalf("request routed to wrong node or path: %+v", req)
	}
	h.Route(wa.Msg{
		T: "stat", ID: req.ID, Agent: agentID, OK: true,
		Dir: false, Size: size, ModTime: mtime, SHA256: sha,
	})
}

// TestFieldR0aSameConnTwoNodesReadOnly 覆盖任务卡的四个对照。整个场景共享 h.Ctl
// 与同一条本地回环 WebSocket；只有 node ID 与请求预算不同。
func TestFieldR0aSameConnTwoNodesReadOnly(t *testing.T) {
	t.Run("A and B both succeed on one connection", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		startFrames := h.Total()

		aDone := r0aStartStat(c, "node-a", "a.txt", c.deadlineBudget(2*time.Second))
		reqA := h.Next(t, "goroutine stat for node A")
		clk.waitTimerOf(t, 2*time.Second, "node A stat wait")
		if c.activeRequestCount() != 1 {
			t.Fatalf("active subscriptions after A send = %d, want 1", c.activeRequestCount())
		}

		bDone := r0aStartStat(c, "node-b", "b.txt", c.deadlineBudget(2*time.Second))
		reqB := h.Next(t, "goroutine stat for node B")
		if c.activeRequestCount() != 2 {
			t.Fatalf("active subscriptions after B send = %d, want 2", c.activeRequestCount())
		}
		if reqA.ID == reqB.ID || reqA.Agent == reqB.Agent {
			t.Fatalf("requests must carry distinct IDs and node IDs: A=%+v B=%+v", reqA, reqB)
		}

		r0aRouteStat(t, h, reqA, "node-a", "a.txt", 11, 1001, n1SHA("a-content"))
		gotA := waitResult(t, aDone, "node A stat result")
		if gotA.code != exitOK || gotA.res == nil || !gotA.res.OK || gotA.res.Agent != "node-a" || gotA.res.Path != "a.txt" || gotA.res.Size != 11 || gotA.res.SHA256 != n1SHA("a-content") {
			t.Fatalf("node A stat result mismatch: %+v code=%d", gotA.res, gotA.code)
		}
		if c.activeRequestCount() != 1 {
			t.Fatalf("active subscriptions after A reply = %d, want 1 (B still active)", c.activeRequestCount())
		}

		r0aRouteStat(t, h, reqB, "node-b", "b.txt", 22, 2002, n1SHA("b-content"))
		gotB := waitResult(t, bDone, "node B stat result")
		if gotB.code != exitOK || gotB.res == nil || !gotB.res.OK || gotB.res.Agent != "node-b" || gotB.res.Path != "b.txt" || gotB.res.Size != 22 || gotB.res.SHA256 != n1SHA("b-content") {
			t.Fatalf("node B stat result mismatch: %+v code=%d", gotB.res, gotB.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after both replies = %d, want 0", c.activeRequestCount())
		}
		if got := h.Total() - startFrames; got != 2 {
			t.Fatalf("wire frames sent = %d, want exactly 2 stat requests", got)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("B succeeds while A reply is held; A later still succeeds", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk

		aDone := r0aStartStat(c, "node-a", "a-big.bin", c.deadlineBudget(2*time.Second))
		reqA := h.Next(t, "stat request for node A")
		clk.waitTimerOf(t, 2*time.Second, "node A stat wait")

		bDone := r0aStartStat(c, "node-b", "b-small.txt", c.deadlineBudget(2*time.Second))
		reqB := h.Next(t, "stat request for node B")

		// A 已发出但暂缓回复：B 必须在 A 回包前拿到自己的结果。
		r0aRouteStat(t, h, reqB, "node-b", "b-small.txt", 3, 202, n1SHA("bbb"))
		gotB := waitResult(t, bDone, "node B stat result before A reply")
		if gotB.code != exitOK || gotB.res == nil || !gotB.res.OK || gotB.res.Agent != "node-b" || gotB.res.Path != "b-small.txt" {
			t.Fatalf("node B result mismatch before A reply: %+v code=%d", gotB.res, gotB.code)
		}
		if c.activeRequestCount() != 1 {
			t.Fatalf("active subscriptions after B reply = %d, want 1 (A held)", c.activeRequestCount())
		}

		// A 随后按自己的预算正常完成。
		r0aRouteStat(t, h, reqA, "node-a", "a-big.bin", 7, 101, n1SHA("aaaaaaa"))
		gotA := waitResult(t, aDone, "node A stat result after B")
		if gotA.code != exitOK || gotA.res == nil || !gotA.res.OK || gotA.res.Agent != "node-a" || gotA.res.Path != "a-big.bin" || gotA.res.Size != 7 || gotA.res.SHA256 != n1SHA("aaaaaaa") {
			t.Fatalf("node A result mismatch after B: %+v code=%d", gotA.res, gotA.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after both replies = %d, want 0", c.activeRequestCount())
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("A reply held, B budget expires before A releases, then new request works", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk

		// A 先发出并登记等待（暂缓回包，后续可继续完成）。
		aDone := r0aStartStat(c, "node-a", "a-held.txt", c.deadlineBudget(30*time.Second))
		reqA := h.Next(t, "stat request for node A")
		clk.waitTimerOf(t, 30*time.Second, "node A stat wait")

		// B 拿到自己的独立预算，在 A 尚未释放前进入等待并到期。
		bDone := r0aStartStat(c, "node-b", "b-expiring.txt", c.deadlineBudget(25*time.Millisecond))
		reqB := h.Next(t, "stat request for node B")
		clk.waitTimerOf(t, 25*time.Millisecond, "node B stat wait")
		clk.Advance(25 * time.Millisecond)
		gotB := waitResult(t, bDone, "node B timeout result")
		if gotB.code != exitTimeout || gotB.res == nil || gotB.res.OK || gotB.res.Error == "" {
			t.Fatalf("node B must return exitTimeout before A release: %+v code=%d", gotB.res, gotB.code)
		}
		if c.activeRequestCount() != 1 {
			t.Fatalf("active subscriptions after B timeout = %d, want 1 (only A)", c.activeRequestCount())
		}

		// 释放 A：A 仍按自己的预算完成；不产生新帧。
		r0aRouteStat(t, h, reqA, "node-a", "a-held.txt", 9, 109, n1SHA("held"))
		gotA := waitResult(t, aDone, "node A result after B timeout")
		if gotA.code != exitOK || gotA.res == nil || !gotA.res.OK || gotA.res.Agent != "node-a" || gotA.res.Path != "a-held.txt" {
			t.Fatalf("node A result mismatch after B timeout: %+v code=%d", gotA.res, gotA.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after A release = %d, want 0", c.activeRequestCount())
		}

		// 释放 A 之后，新只读请求可完成且不串入旧结果。
		cDone := r0aStartStat(c, "node-a", "c-new.txt", c.deadlineBudget(2*time.Second))
		reqC := h.Next(t, "new stat request after release")
		if reqC.ID == reqA.ID || reqC.ID == reqB.ID {
			t.Fatalf("new request reused an old ID: %+v", reqC)
		}
		r0aRouteStat(t, h, reqC, "node-a", "c-new.txt", 5, 305, n1SHA("c-new"))
		gotC := waitResult(t, cDone, "new stat result after A release")
		if gotC.code != exitOK || gotC.res == nil || !gotC.res.OK || gotC.res.Path != "c-new.txt" || gotC.res.SHA256 != n1SHA("c-new") {
			t.Fatalf("new request result mismatch: %+v code=%d", gotC.res, gotC.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after new request = %d, want 0", c.activeRequestCount())
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("A holds underlying write token, B expires before write and peer sees zero B frames", func(t *testing.T) {
		h := newN11GatedTestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk

		// A 进入底层 Write 并被闸门挡住：A 持有连接写权、尚未写出字节。
		h.Gate.ArmBlock()
		aDone := r0aStartStat(c, "node-a", "a-held.txt", c.deadlineBudget(30*time.Second))
		h.Gate.WaitBlocked(t, "node A stat write holding the token")

		bDone := r0aStartStat(c, "node-b", "b-blocked.txt", c.deadlineBudget(25*time.Millisecond))
		clk.waitTimerOf(t, 25*time.Millisecond, "node B blocked write budget")
		clk.Advance(25 * time.Millisecond)
		gotB := waitResult(t, bDone, "node B blocked-write timeout")
		if gotB.code != exitTimeout || gotB.res == nil || gotB.res.OK || gotB.res.Error == "" {
			t.Fatalf("B must time out waiting for write token: %+v code=%d", gotB.res, gotB.code)
		}
		if c.activeRequestCount() != 1 {
			t.Fatalf("active subscriptions after B blocked-write timeout = %d, want 1 (only A)", c.activeRequestCount())
		}
		// A 仍被闸门阻塞，对端尚未收到任何帧；B 的过期请求不得写出字节。
		if got := h.Total(); got != 0 {
			t.Fatalf("peer saw %d frames while A was blocked and B expired, want 0", got)
		}

		// 放行 A 的写：只有 A 的 stat 到达对端，随后 A 按自己的预算完成。
		h.Gate.Release()
		reqA := h.Next(t, "stat request for node A after unblock")
		if reqA.Agent != "node-a" || reqA.Path != "a-held.txt" {
			t.Fatalf("unexpected frame after releasing A: %+v", reqA)
		}
		if got := h.Total(); got != 1 {
			t.Fatalf("peer saw %d frames after releasing A, want 1 (B must not be sent)", got)
		}
		r0aRouteStat(t, h, reqA, "node-a", "a-held.txt", 4, 104, n1SHA("held"))
		gotA := waitResult(t, aDone, "node A result after B blocked-write timeout")
		if gotA.code != exitOK || gotA.res == nil || !gotA.res.OK || gotA.res.Path != "a-held.txt" {
			t.Fatalf("A result mismatch: %+v code=%d", gotA.res, gotA.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after A result = %d, want 0", c.activeRequestCount())
		}

		cDone := r0aStartStat(c, "node-b", "c-after-token.txt", c.deadlineBudget(2*time.Second))
		reqC := h.Next(t, "new stat request after token release")
		if reqC.ID == reqA.ID {
			t.Fatalf("new request reused an old ID: %+v", reqC)
		}
		r0aRouteStat(t, h, reqC, "node-b", "c-after-token.txt", 6, 206, n1SHA("after-token"))
		gotC := waitResult(t, cDone, "new stat result after token release")
		if gotC.code != exitOK || gotC.res == nil || !gotC.res.OK || gotC.res.Agent != "node-b" || gotC.res.Path != "c-after-token.txt" {
			t.Fatalf("new request result mismatch after token release: %+v code=%d", gotC.res, gotC.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after cleanup = %d, want 0", c.activeRequestCount())
		}
		// 真实线上观察：A 与 C 各一条 stat，B 始终未写出。
		if got := h.Total(); got != 2 {
			t.Fatalf("total wire frames = %d, want 2 (A + C only; B sent nothing)", got)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("A timed out; its late reply does not land in B and subscriptions return to zero", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk

		// A 发出后预算到期，按时返回 timeout。
		aDone := r0aStartStat(c, "node-a", "a-late.txt", c.deadlineBudget(25*time.Millisecond))
		reqA := h.Next(t, "stat request for node A")
		clk.waitTimerOf(t, 25*time.Millisecond, "node A stat wait")
		clk.Advance(25 * time.Millisecond)
		gotA := waitResult(t, aDone, "node A timeout result")
		if gotA.code != exitTimeout || gotA.res == nil || gotA.res.OK {
			t.Fatalf("node A must time out: %+v code=%d", gotA.res, gotA.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after A timeout = %d, want 0", c.activeRequestCount())
		}

		// A 的迟到回包：不得复活 A 订阅，也不得进入之后 B 的等待。
		dropsBefore := c.droppedFrameCount()
		h.Route(wa.Msg{T: "stat", ID: reqA.ID, Agent: "node-a", OK: true, Size: 999, SHA256: n1SHA("late-a")})
		if c.droppedFrameCount() != dropsBefore+1 {
			t.Fatalf("late A reply should be dropped once: dropped=%d want %d", c.droppedFrameCount()-dropsBefore, 1)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("late A reply revived A subscription: active=%d", c.activeRequestCount())
		}

		// B 发起只读请求，收到自己的结果；不得被 A 的迟到帧串入。
		bDone := r0aStartStat(c, "node-b", "b-ok.txt", c.deadlineBudget(2*time.Second))
		reqB := h.Next(t, "stat request for node B")
		clk.waitTimerOf(t, 2*time.Second, "node B stat wait")
		if reqB.ID == reqA.ID || reqB.Agent != "node-b" {
			t.Fatalf("B request reused A ID or wrong node: %+v", reqB)
		}
		r0aRouteStat(t, h, reqB, "node-b", "b-ok.txt", 13, 313, n1SHA("b-ok"))
		gotB := waitResult(t, bDone, "node B stat result")
		if gotB.code != exitOK || gotB.res == nil || !gotB.res.OK || gotB.res.Agent != "node-b" || gotB.res.Path != "b-ok.txt" || gotB.res.Size != 13 || gotB.res.SHA256 != n1SHA("b-ok") {
			t.Fatalf("B result mismatch or tainted by late A reply: %+v code=%d", gotB.res, gotB.code)
		}
		if c.activeRequestCount() != 0 {
			t.Fatalf("active subscriptions after B result = %d, want 0", c.activeRequestCount())
		}
		h.AssertNoExtraFrames(t)
	})
}
