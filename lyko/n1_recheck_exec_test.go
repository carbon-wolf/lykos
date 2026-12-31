package main

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- A2 补修回归（AUDIT-0.5 §9.2 A2） ----------
//
// 本文件用可手动推进的假时钟、通道与屏障确定性地覆盖：
//   - 有限预算在“等写权/发送/等回执/轮询间隔”之间共享同一绝对截止点；
//   - 发前过期零新增发（exitTimeout + 未发送）；发后过期 exitTimeout + resultUnknown，
//     且不再发新请求/轮询（同步 exec 保留一次独立短上限的取消清理）；
//   - 只认可协议定义的 running/starting/cancelling（进行中）与 exited/killed（终态）；
//     空值/pending/未知状态非终态、不得 terminal=true/cancel=confirmed/exit0；
//   - 旧节点 job_kill 弱回执（State=killed 且非 "already ..."）不能确认终止；
//     重复读到同一 killed 也不能增强证明；正常退出（exited）仍能确认。

// ---------- 假时钟 ----------

// fakeBudgetClock 是可手动推进的测试时钟：After 返回的定时器只在 Advance 推进到
// 到期时间后才触发。测试先等目标定时器注册（屏障）再推进，完全不依赖 sleep。
type fakeBudgetClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeBudgetTimer
	changed chan struct{}
}

type fakeBudgetTimer struct {
	clk     *fakeBudgetClock
	due     time.Time
	ch      chan time.Time
	fired   bool
	stopped bool
}

func newFakeBudgetClock() *fakeBudgetClock {
	return &fakeBudgetClock{
		now:     time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		changed: make(chan struct{}),
	}
}

// notifyLocked 唤醒所有等待时钟状态变化的测试（调用方需持有 c.mu）。
func (c *fakeBudgetClock) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *fakeBudgetClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeBudgetClock) After(d time.Duration) budgetTimer {
	c.mu.Lock()
	t := &fakeBudgetTimer{clk: c, due: c.now.Add(d), ch: make(chan time.Time, 1)}
	if d <= 0 {
		t.fired = true
		t.ch <- c.now
	} else {
		c.timers = append(c.timers, t)
	}
	c.notifyLocked()
	c.mu.Unlock()
	return t
}

// Advance 向前推进假时钟并触发所有到期定时器（每通道只发一次）。
func (c *fakeBudgetClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var fire []*fakeBudgetTimer
	keep := c.timers[:0]
	for _, t := range c.timers {
		if t.stopped {
			continue
		}
		if !t.due.After(now) {
			t.fired = true
			fire = append(fire, t)
			continue
		}
		keep = append(keep, t)
	}
	c.timers = keep
	c.notifyLocked()
	c.mu.Unlock()
	for _, t := range fire {
		select {
		case t.ch <- now:
		default:
		}
	}
}

// waitTimerOf 是测试屏障：等到出现一个“未停止、未触发、剩余时长恰为 want”的定时器。
// 超过 5s 仍未出现说明被测代码没有按预期进入受限等待，测试失败（不是逻辑等待）。
func (c *fakeBudgetClock) waitTimerOf(t *testing.T, want time.Duration, what string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		c.mu.Lock()
		found := false
		var active []time.Duration
		for _, tm := range c.timers {
			if tm.stopped || tm.fired {
				continue
			}
			rem := tm.due.Sub(c.now)
			active = append(active, rem)
			if rem == want {
				found = true
			}
		}
		ch := c.changed
		c.mu.Unlock()
		if found {
			return
		}
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("fake clock: %s never armed a %v timer (active=%v)", what, want, active)
			return
		}
	}
}

func (t *fakeBudgetTimer) C() <-chan time.Time { return t.ch }

func (t *fakeBudgetTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	if t.stopped || t.fired {
		return false
	}
	t.stopped = true
	t.clk.notifyLocked()
	return true
}

func newFakeClockCtl(t *testing.T) (*ctl, *fakeExecHub, *fakeBudgetClock) {
	t.Helper()
	clk := newFakeBudgetClock()
	c, h := newFakeExecCtl(t)
	c.budgetClk = clk
	return c, h, clk
}

// assertNextFrameIsSentinel 通过发送一条哨兵帧并等待它成为 hub 收到的下一条消息，
// 证明此前没有任何额外帧被写出（WebSocket 保序，无需 sleep）。
func assertNextFrameIsSentinel(t *testing.T, c *ctl, h *fakeExecHub) {
	t.Helper()
	if err := c.send(&wa.Msg{T: "ctrl"}); err != nil {
		t.Fatalf("send sentinel frame: %v", err)
	}
	m := h.next(t, "sentinel ctrl frame")
	if m.T != "ctrl" {
		t.Fatalf("unexpected frame sent before sentinel: %+v", m)
	}
}

// occupyWriteToken 占住连接写权，模拟另一写者仍在排队/写入。
func occupyWriteToken(c *ctl) (release func()) {
	c.writeToken() <- struct{}{}
	released := false
	release = func() {
		if released {
			return
		}
		released = true
		<-c.writeToken()
	}
	return release
}

// ---------- 发前/发后预算耗尽 ----------

// TestRecheckExpiredJobBudget 覆盖 AUDIT §9.2 A2 的原始复现：写锁被占用超过预算时，
// 旧实现把耗尽后的剩余预算折算成 waitMsg(..., 0)，被当作不限时，释放后仍发出请求并等待。
func TestRecheckExpiredJobBudget(t *testing.T) {
	setExecTestWaits(t, 40*time.Millisecond, 10*time.Millisecond)

	t.Run("jobKill write token occupied past budget", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		release := occupyWriteToken(c)
		defer release()
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.jobKill("agent-1", "j1", 20*time.Millisecond)
			done <- jobCall{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "jobKill waiting for write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "jobKill after expired budget")
		if r.code != exitTimeout {
			t.Fatalf("expired cancel budget code=%d want exitTimeout(%d)", r.code, exitTimeout)
		}
		if r.res.Request != reqNotSent || r.res.Cancel != cancelNotSent || r.res.Status != execStatusTimeout || r.res.OK || r.res.Terminal || r.res.ResultUnknown {
			t.Fatalf("expired cancel budget must report not-sent/exitTimeout without cancel claims: %+v", r.res)
		}
		for _, want := range []string{"timeout after 20ms", "not sent", "not signalled"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("expired cancel error missing %q: %q", want, r.res.Error)
			}
		}
		release()
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("exec write token occupied past budget", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		release := occupyWriteToken(c)
		defer release()
		done := make(chan execCall, 1)
		go func() {
			res, code := c.doExecJSON("agent-1", "echo hi", 20*time.Millisecond, 1<<20)
			done <- execCall{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "exec waiting for write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "exec after expired budget")
		if r.code != exitTimeout {
			t.Fatalf("expired exec budget code=%d want exitTimeout(%d)", r.code, exitTimeout)
		}
		if r.res.Status != execStatusTimeout || r.res.Request != reqNotSent || r.res.OK || r.res.Terminal || r.res.ResultUnknown || r.res.Cancel != "" {
			t.Fatalf("expired exec budget must be not-sent/exitTimeout: %+v", r.res)
		}
		for _, want := range []string{"timeout after 20ms", "not sent", "not executed"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("expired exec error missing %q: %q", want, r.res.Error)
			}
		}
		release()
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("execAsync write token occupied past budget", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		release := occupyWriteToken(c)
		defer release()
		total := jobStartWait
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.execAsync("agent-1", "echo hi")
			done <- jobCall{res, code}
		}()
		clk.waitTimerOf(t, total, "execAsync waiting for write token")
		clk.Advance(total)
		r := waitResult(t, done, "execAsync after expired budget")
		if r.code != exitTimeout {
			t.Fatalf("expired execAsync budget code=%d want exitTimeout(%d)", r.code, exitTimeout)
		}
		if r.res.Status != execStatusTimeout || r.res.Request != reqNotSent || r.res.OK || r.res.Terminal || r.res.ResultUnknown {
			t.Fatalf("expired execAsync budget must be not-sent/exitTimeout: %+v", r.res)
		}
		for _, want := range []string{"not sent", "not started"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("expired execAsync error missing %q: %q", want, r.res.Error)
			}
		}
		release()
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("listJobs write token occupied past budget", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		release := occupyWriteToken(c)
		defer release()
		done := make(chan jobsCall, 1)
		go func() {
			res, code := c.listJobs("agent-1", 20*time.Millisecond)
			done <- jobsCall{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "listJobs waiting for write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "listJobs after expired budget")
		if r.code != exitTimeout {
			t.Fatalf("expired listJobs budget code=%d want exitTimeout(%d)", r.code, exitTimeout)
		}
		if r.res.Status != execStatusTimeout || r.res.Request != reqNotSent || r.res.OK || r.res.ResultUnknown {
			t.Fatalf("expired listJobs budget must be not-sent/exitTimeout: %+v", r.res)
		}
		for _, want := range []string{"not sent", "not requested"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("expired listJobs error missing %q: %q", want, r.res.Error)
			}
		}
		release()
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("execAsync receipt wait expires after send", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		total := jobStartWait
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.execAsync("agent-1", "echo hi")
			done <- jobCall{res, code}
		}()
		if req := h.next(t, "exec_async request"); req.T != "exec_async" {
			t.Fatalf("unexpected request: %+v", req)
		}
		clk.waitTimerOf(t, total, "execAsync start receipt wait")
		clk.Advance(total)
		r := waitResult(t, done, "execAsync receipt timeout")
		if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.Request != reqSent || r.res.OK || r.res.Terminal || !r.res.ResultUnknown {
			t.Fatalf("execAsync receipt timeout must be exitTimeout/resultUnknown: %+v code=%d", r.res, r.code)
		}
		if !strings.Contains(r.res.Error, "waiting for job start") || !strings.Contains(r.res.Error, "may have been started") {
			t.Fatalf("unexpected execAsync timeout text: %q", r.res.Error)
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("listJobs receipt wait expires after send", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan jobsCall, 1)
		go func() {
			res, code := c.listJobs("agent-1", 20*time.Millisecond)
			done <- jobsCall{res, code}
		}()
		if req := h.next(t, "jobs request"); req.T != "jobs" {
			t.Fatalf("unexpected request: %+v", req)
		}
		clk.waitTimerOf(t, 20*time.Millisecond, "listJobs receipt wait")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "listJobs receipt timeout")
		if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.Request != reqSent || r.res.OK || !r.res.ResultUnknown {
			t.Fatalf("listJobs receipt timeout must be exitTimeout/resultUnknown: %+v code=%d", r.res, r.code)
		}
		if !strings.Contains(r.res.Error, "timeout after 20ms waiting for job list") || !strings.Contains(r.res.Error, "result unknown") {
			t.Fatalf("unexpected listJobs timeout text: %q", r.res.Error)
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("jobLog write token occupied past budget", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		release := occupyWriteToken(c)
		defer release()
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", false, 20*time.Millisecond, 1<<20)
			done <- logCall{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "jobLog waiting for write token")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "jobLog after expired budget")
		if r.code != exitTimeout {
			t.Fatalf("expired jobLog budget code=%d want exitTimeout(%d)", r.code, exitTimeout)
		}
		if r.res.Status != execStatusTimeout || r.res.Request != reqNotSent || r.res.OK || r.res.Terminal || !r.res.ResultUnknown {
			t.Fatalf("expired jobLog budget must be not-sent/exitTimeout/resultUnknown: %+v", r.res)
		}
		if !strings.Contains(r.res.Error, "not sent") {
			t.Fatalf("expired jobLog error must say not sent: %q", r.res.Error)
		}
		release()
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("jobKill expires mid-confirmation stops polling", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.jobKill("agent-1", "j1", 50*time.Millisecond)
			done <- jobCall{res, code}
		}()
		killReq := h.next(t, "job_kill request")
		c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "running", Msg: "cancel requested", OK: true})
		polls := 0
		for {
			poll := h.next(t, "job_poll while confirming")
			if poll.T != "job_poll" {
				t.Fatalf("unexpected request while confirming: %+v", poll)
			}
			polls++
			c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
			wait := 10 * time.Millisecond
			if polls == 5 {
				break
			}
			clk.waitTimerOf(t, wait, "jobKill poll interval")
			clk.Advance(wait)
		}
		// 第 5 次轮询回执后剩余预算恰好 10ms；到点后必须直接超时，不能再发第 6 次 poll。
		clk.waitTimerOf(t, 10*time.Millisecond, "jobKill final poll interval")
		clk.Advance(10 * time.Millisecond)
		r := waitResult(t, done, "jobKill budget expiry")
		if r.code != exitTimeout || r.res.OK || r.res.Terminal || !r.res.ResultUnknown || r.res.Cancel != cancelRequested || r.res.Status != execStatusTimeout || r.res.State != "running" {
			t.Fatalf("unexpected budget-expiry jobKill result (polls=%d): %+v code=%d", polls, r.res, r.code)
		}
		for _, want := range []string{"timeout after 50ms", "not confirmed", "may still be running"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("jobKill timeout error missing %q: %q", want, r.res.Error)
			}
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("jobLog follow expires between polls stops polling", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", true, 35*time.Millisecond, 1<<20)
			done <- logCall{res, code}
		}()
		polls := 0
		for polls < 3 {
			poll := h.next(t, "job_poll while following")
			if poll.T != "job_poll" {
				t.Fatalf("unexpected request while following: %+v", poll)
			}
			polls++
			c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
			clk.waitTimerOf(t, 10*time.Millisecond, "jobLog poll interval")
			if polls < 3 {
				clk.Advance(10 * time.Millisecond)
			}
		}
		// 此刻假时钟 t=20ms、总预算 35ms：推进 30ms 让轮询间隔定时器（t=30ms 到期）
		// 触发时已越过截止点。循环顶部必须先判过期，不再发第 4 次 poll。
		clk.Advance(30 * time.Millisecond)
		r := waitResult(t, done, "jobLog budget expiry")
		if r.code != exitTimeout || r.res.OK || r.res.Terminal || !r.res.ResultUnknown || r.res.Status != execStatusTimeout || r.res.State != "running" || r.res.Request != reqSent {
			t.Fatalf("unexpected budget-expiry jobLog result (polls=%d): %+v code=%d", polls, r.res, r.code)
		}
		for _, want := range []string{"timeout after 35ms", "not confirmed", "no further poll was sent"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("jobLog timeout error missing %q: %q", want, r.res.Error)
			}
		}
		assertNextFrameIsSentinel(t, c, h)
	})
}

// TestRecheckExecCleanupAfterBudgetExpiry 证明同步 exec 主预算耗尽后仍保留一次独立短上限
// （execCancelConfirmWait）的 kill 清理，且清理窗口到期后不再发任何帧。
func TestRecheckExecCleanupAfterBudgetExpiry(t *testing.T) {
	setExecTestWaits(t, 50*time.Millisecond, 10*time.Millisecond)

	t.Run("cleanup window is independent and bounded", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan execCall, 1)
		go func() {
			res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
			done <- execCall{res, code}
		}()
		if req := h.next(t, "exec request"); req.T != "exec" {
			t.Fatalf("unexpected request: %+v", req)
		}
		clk.waitTimerOf(t, 20*time.Millisecond, "exec receipt wait")
		clk.Advance(20 * time.Millisecond)
		kill := h.next(t, "kill request after timeout")
		if kill.T != "kill" {
			t.Fatalf("exec timeout must issue exactly one kill cleanup, got %+v", kill)
		}
		// 主预算已耗尽，但取消清理有独立的 50ms 上限。
		clk.waitTimerOf(t, 50*time.Millisecond, "exec cancel cleanup window")
		clk.Advance(50 * time.Millisecond)
		r := waitResult(t, done, "exec cleanup window expiry")
		if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.OK || r.res.Terminal || !r.res.ResultUnknown || r.res.Cancel != cancelUnacknowledged {
			t.Fatalf("unexpected cleanup-expiry result: %+v code=%d", r.res, r.code)
		}
		for _, want := range []string{"timeout after 20ms", "not acknowledged within 50ms", "may still be running"} {
			if !strings.Contains(r.res.Error, want) {
				t.Fatalf("cleanup-expiry error missing %q: %q", want, r.res.Error)
			}
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("trusted cancellation receipt still confirms within cleanup window", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan execCall, 1)
		go func() {
			res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
			done <- execCall{res, code}
		}()
		req := h.next(t, "exec request")
		clk.waitTimerOf(t, 20*time.Millisecond, "exec receipt wait")
		clk.Advance(20 * time.Millisecond)
		if kill := h.next(t, "kill request"); kill.T != "kill" || kill.ID != req.ID {
			t.Fatalf("unexpected kill request: %+v", kill)
		}
		c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
		c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 1})
		r := waitResult(t, done, "exec cancel confirmed")
		if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.OK || !r.res.Terminal || r.res.ResultUnknown || r.res.Cancel != cancelConfirmed {
			t.Fatalf("unexpected cancel-confirmed result: %+v code=%d", r.res, r.code)
		}
		if r.res.Exit == nil || *r.res.Exit != 1 {
			t.Fatalf("exit code from confirmed terminal should be preserved: %+v", r.res.Exit)
		}
		assertNextFrameIsSentinel(t, c, h)
	})
}

// ---------- 未知状态 ----------

// TestRecheckUnknownJobState 覆盖 AUDIT §9.2 A2 的原始复现：旧实现用“没有命中进行中状态”
// 推导终态，注入 pending 后得到 terminal=true / cancel=confirmed / exit 0。
func TestRecheckUnknownJobState(t *testing.T) {
	setExecTestWaits(t, 40*time.Millisecond, 10*time.Millisecond)

	for _, state := range []string{"pending", "", "suspended-future"} {
		state := state
		name := state
		if name == "" {
			name = "empty"
		}
		t.Run("jobKill "+name+" keeps polling until budget then unconfirmed", func(t *testing.T) {
			c, h, clk := newFakeClockCtl(t)
			done := make(chan jobCall, 1)
			go func() {
				res, code := c.jobKill("agent-1", "j1", 40*time.Millisecond)
				done <- jobCall{res, code}
			}()
			killReq := h.next(t, "job_kill request")
			c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: state, Msg: "queued", OK: true})
			poll := h.next(t, "job_poll after unknown kill receipt")
			if poll.T != "job_poll" {
				t.Fatalf("unknown state must not be treated as terminal; expected job_poll, got %+v", poll)
			}
			c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: state, OK: true, Code: 0})
			clk.waitTimerOf(t, 10*time.Millisecond, "jobKill poll interval after unknown state")
			clk.Advance(40 * time.Millisecond) // 越过 40ms 总预算
			r := waitResult(t, done, "jobKill unknown-state timeout")
			if r.code == exitOK || r.res.OK || r.res.Terminal || r.res.Cancel == cancelConfirmed || r.res.Cancel == "" {
				t.Fatalf("unknown job state must not confirm termination: code=%d res=%+v", r.code, r.res)
			}
			if r.code != exitTimeout || r.res.Status != execStatusTimeout || !r.res.ResultUnknown || r.res.State != state {
				t.Fatalf("unknown job state must end unconfirmed at exit 3: code=%d res=%+v", r.code, r.res)
			}
			if !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "may still be running") {
				t.Fatalf("unknown-state timeout error must say not confirmed: %q", r.res.Error)
			}
			assertNextFrameIsSentinel(t, c, h)
		})
	}

	t.Run("jobLog follow unknown state exits bounded unknown", func(t *testing.T) {
		for _, state := range []string{"pending", "", "suspended-future"} {
			state := state
			name := state
			if name == "" {
				name = "empty"
			}
			t.Run(name, func(t *testing.T) {
				c, h, clk := newFakeClockCtl(t)
				done := make(chan logCall, 1)
				go func() {
					// follow 且 overall=0：显式不限时跟随。未知状态仍必须有界退出。
					res, code := c.jobLog("agent-1", "j1", true, 0, 1<<20)
					done <- logCall{res, code}
				}()
				poll := h.next(t, "job_poll request")
				c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: state, OK: true, Code: 0})
				r := waitResult(t, done, "jobLog follow unknown state")
				if r.code == exitOK || r.res.OK || r.res.Terminal || !r.res.ResultUnknown || r.res.Status != execStatusUnknown || r.res.Request != reqSent {
					t.Fatalf("jobLog follow must return bounded unknown, not success/terminal: code=%d res=%+v", r.code, r.res)
				}
				wantLabel := state
				if wantLabel == "" {
					wantLabel = "unknown"
				}
				if !strings.Contains(r.res.Error, wantLabel) || !strings.Contains(r.res.Error, "not a protocol-defined job state") {
					t.Fatalf("jobLog unknown-state error must name the state: %q", r.res.Error)
				}
				// 不得继续轮询（不能无限空转）：下一条帧必须是哨兵。
				assertNextFrameIsSentinel(t, c, h)
				_ = clk
			})
		}
	})

	t.Run("jobLog snapshot unknown state is not success", func(t *testing.T) {
		c, h := newFakeExecCtl(t)
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", false, 2*time.Second, 1<<20)
			done <- logCall{res, code}
		}()
		poll := h.next(t, "job_poll request")
		c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "pending", OK: true, Code: 0})
		r := waitResult(t, done, "jobLog snapshot unknown")
		if r.code == exitOK || r.res.OK || r.res.Terminal || r.res.Exit != nil || !r.res.ResultUnknown || r.res.Status != execStatusUnknown {
			t.Fatalf("unknown snapshot state must not report success/terminal/exit: code=%d res=%+v", r.code, r.res)
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("execAsync unknown or empty state is not terminal", func(t *testing.T) {
		for _, state := range []string{"pending", "", "suspended-future"} {
			c, h := newFakeExecCtl(t)
			done := make(chan jobCall, 1)
			go func() {
				res, code := c.execAsync("agent-1", "echo hi")
				done <- jobCall{res, code}
			}()
			req := h.next(t, "exec_async request")
			c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: state, Code: 7, OK: true})
			r := waitResult(t, done, "execAsync unknown state")
			if r.res.Terminal || r.res.Exit != nil {
				t.Fatalf("execAsync state %q must not be terminal or carry exit: %+v", state, r.res)
			}
			if r.res.Status != execStatusOK || r.res.State != state || r.res.Job != "j1" {
				t.Fatalf("execAsync state %q start result mismatch: %+v", state, r.res)
			}
		}
	})

	t.Run("execAsync defined terminal states keep terminal+exit", func(t *testing.T) {
		for _, state := range []string{"exited", "killed"} {
			c, h := newFakeExecCtl(t)
			done := make(chan jobCall, 1)
			go func() {
				res, code := c.execAsync("agent-1", "echo hi")
				done <- jobCall{res, code}
			}()
			req := h.next(t, "exec_async request")
			c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: state, Code: 7, OK: true})
			r := waitResult(t, done, "execAsync terminal")
			if !r.res.Terminal || r.res.Exit == nil || *r.res.Exit != 7 {
				t.Fatalf("execAsync state %q should be terminal with exit 7: %+v", state, r.res)
			}
		}
	})
}

// ---------- 旧节点弱回执 / 迟到回执 / 正常退出对照 ----------

// TestRecheckOldNodeWeakKillReceipt 覆盖基线 3374274 节点语义：旧节点 job_kill 对运行中 job
// 先把状态写成 killed 再尝试 taskkill，并立即回执 State=killed（Msg 为空或 "ok"）。
// 新控制端不能凭这个弱回执或重复读到的同一 killed 确认终止；预算耗尽必须 exit 3 未确认。
func TestRecheckOldNodeWeakKillReceipt(t *testing.T) {
	setExecTestWaits(t, 40*time.Millisecond, 10*time.Millisecond)

	for _, tc := range []struct {
		name string
		msg  string
	}{
		{"old running reply", ""},
		{"old non-running ok reply", "ok"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			c, h, clk := newFakeClockCtl(t)
			done := make(chan jobCall, 1)
			go func() {
				res, code := c.jobKill("agent-1", "j1", 30*time.Millisecond)
				done <- jobCall{res, code}
			}()
			killReq := h.next(t, "job_kill request")
			c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "killed", Msg: tc.msg, OK: true})
			// 弱回执不能当终态：必须在预算内继续轮询。
			poll := h.next(t, "job_poll after weak killed receipt")
			if poll.T != "job_poll" {
				t.Fatalf("weak killed receipt must not confirm termination; got %+v", poll)
			}
			// 旧节点状态粘滞：再次轮询仍是 killed、exit 仍是零值。重复读取同一弱状态不能增强证明。
			c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "killed", OK: true, Code: 0})
			clk.waitTimerOf(t, 10*time.Millisecond, "jobKill poll interval after weak receipt")
			clk.Advance(30 * time.Millisecond) // 越过 30ms 预算
			r := waitResult(t, done, "jobKill weak receipt timeout")
			if r.code == exitOK || r.res.OK || r.res.Terminal || r.res.Cancel == cancelConfirmed || r.res.Cancel == "" {
				t.Fatalf("old-node weak killed receipt must not confirm termination: code=%d res=%+v", r.code, r.res)
			}
			if r.code != exitTimeout || r.res.Status != execStatusTimeout || !r.res.ResultUnknown || r.res.Cancel != cancelRequested || r.res.State != "killed" {
				t.Fatalf("weak receipt must end unconfirmed at exit 3: code=%d res=%+v", r.code, r.res)
			}
			if !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "may still be running") {
				t.Fatalf("weak-receipt timeout error must say not confirmed: %q", r.res.Error)
			}
			assertNextFrameIsSentinel(t, c, h)
		})
	}

	t.Run("new node already-killed receipt is reliable", func(t *testing.T) {
		c, h := newFakeExecCtl(t)
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.jobKill("agent-1", "j1", 2*time.Second)
			done <- jobCall{res, code}
		}()
		killReq := h.next(t, "job_kill request")
		c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "killed", Msg: "already killed", OK: true, Code: 9})
		r := waitResult(t, done, "jobKill already killed")
		if r.code != exitOK || !r.res.OK || !r.res.Terminal || r.res.Cancel != cancelConfirmed || r.res.State != "killed" || r.res.ResultUnknown {
			t.Fatalf("new-node already-killed receipt should confirm: code=%d res=%+v", r.code, r.res)
		}
		if r.res.Exit == nil || *r.res.Exit != 9 {
			t.Fatalf("already-killed exit code should be preserved: %+v", r.res.Exit)
		}
		assertNextFrameIsSentinel(t, c, h) // 已确认后不得再轮询
	})

	t.Run("normal exited ack confirms without killed claim", func(t *testing.T) {
		c, h := newFakeExecCtl(t)
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.jobKill("agent-1", "j1", 2*time.Second)
			done <- jobCall{res, code}
		}()
		killReq := h.next(t, "job_kill request")
		c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "exited", Msg: "already exited", OK: true, Code: 0})
		r := waitResult(t, done, "jobKill already exited")
		if r.code != exitOK || !r.res.OK || !r.res.Terminal || r.res.Cancel != cancelConfirmed || r.res.State != "exited" || r.res.ResultUnknown {
			t.Fatalf("exited ack should confirm normal exit: code=%d res=%+v", r.code, r.res)
		}
		if r.res.Exit == nil || *r.res.Exit != 0 || r.res.Msg != "already exited" {
			t.Fatalf("unexpected exited ack fields: %+v", r.res)
		}
		assertNextFrameIsSentinel(t, c, h)
	})

	t.Run("old node exited state after weak ack still confirms normal exit", func(t *testing.T) {
		c, h, clk := newFakeClockCtl(t)
		done := make(chan jobCall, 1)
		go func() {
			res, code := c.jobKill("agent-1", "j1", 40*time.Millisecond)
			done <- jobCall{res, code}
		}()
		killReq := h.next(t, "job_kill request")
		c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "killed", Msg: "", OK: true})
		poll := h.next(t, "job_poll after weak receipt")
		c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "exited", Code: 5, OK: true})
		r := waitResult(t, done, "jobKill exited after weak receipt")
		if r.code != exitOK || !r.res.OK || !r.res.Terminal || r.res.Cancel != cancelConfirmed || r.res.State != "exited" || r.res.ResultUnknown {
			t.Fatalf("exited poll after weak ack must confirm normal exit: code=%d res=%+v", r.code, r.res)
		}
		if r.res.Exit == nil || *r.res.Exit != 5 {
			t.Fatalf("exited exit code should be preserved: %+v", r.res.Exit)
		}
		_ = clk
		assertNextFrameIsSentinel(t, c, h)
	})
}

// TestRecheckLateTerminalDoesNotRevive 覆盖迟到回执：预算到期返回后，迟到的终态只进入
// 路由缓存，不能改写已返回结果、复活轮询或留下活跃订阅。
func TestRecheckLateTerminalDoesNotRevive(t *testing.T) {
	setExecTestWaits(t, 40*time.Millisecond, 10*time.Millisecond)
	c, h, clk := newFakeClockCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 30*time.Millisecond)
		done <- jobCall{res, code}
	}()
	killReq := h.next(t, "job_kill request")
	c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "running", Msg: "cancel requested", OK: true})
	var poll wa.Msg
	for i := 0; i < 3; i++ {
		poll = h.next(t, "job_poll")
		if poll.T != "job_poll" {
			t.Fatalf("unexpected request while confirming: %+v", poll)
		}
		c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
		clk.waitTimerOf(t, 10*time.Millisecond, "jobKill poll interval")
		clk.Advance(10 * time.Millisecond)
	}
	r := waitResult(t, done, "jobKill timeout")
	if r.code != exitTimeout || r.res.Terminal || !r.res.ResultUnknown || r.res.OK {
		t.Fatalf("expected unconfirmed timeout before late terminal: %+v code=%d", r.res, r.code)
	}
	// 迟到终态：路由层只缓存，不能改写已返回结果，也不能留下活跃订阅。
	c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "exited", Code: 0, OK: true})
	c.routeMsg(wa.Msg{T: "job", ID: killReq.ID, Agent: "agent-1", Job: "j1", State: "exited", Code: 0, OK: true})
	c.routeMu.Lock()
	refs := 0
	for _, id := range []string{poll.ID, killReq.ID} {
		if e := c.routes[id]; e != nil {
			refs += e.refs
		}
	}
	c.routeMu.Unlock()
	if refs != 0 {
		t.Fatalf("late receipts left active subscription refs=%d", refs)
	}
	if r.res.OK || r.res.Terminal || r.res.Cancel == cancelConfirmed || !r.res.ResultUnknown || r.res.Status != execStatusTimeout {
		t.Fatalf("late receipts must not mutate the returned result: %+v", r.res)
	}
	assertNextFrameIsSentinel(t, c, h)
}

// TestRecheckWaitBudgetContract 验证可复用预算类型本身：零值 fail-closed、显式无限、
// 阶段上限取较早截止、expired/invalid 不再被当作不限时。
func TestRecheckWaitBudgetContract(t *testing.T) {
	var zero waitBudget
	if zero.valid() || zero.unlimited() || !zero.expired() {
		t.Fatalf("zero waitBudget must be invalid and fail-closed expired: valid=%v unlimited=%v expired=%v", zero.valid(), zero.unlimited(), zero.expired())
	}
	if !errors.Is(errBudgetExpired, errTimeout) {
		t.Fatalf("errBudgetExpired must wrap errTimeout")
	}

	clk := newFakeBudgetClock()
	unlimited := waitBudget{kind: budgetUnlimited, clk: clk}
	if !unlimited.valid() || !unlimited.unlimited() || unlimited.expired() || unlimited.remaining() != 0 {
		t.Fatalf("unlimited budget contract broken: %+v", unlimited)
	}
	phase := unlimited.capped(10 * time.Millisecond)
	if phase.unlimited() || phase.expired() || phase.remaining() != 10*time.Millisecond {
		t.Fatalf("unlimited parent capped(10ms) must be a finite 10ms phase: expired=%v remaining=%v", phase.expired(), phase.remaining())
	}
	clk.Advance(10 * time.Millisecond)
	if !phase.expired() {
		t.Fatalf("phase budget must expire after advance")
	}

	fresh := newDeadlineBudget(clk, 30*time.Millisecond)
	capped := fresh.capped(50 * time.Millisecond)
	if capped.remaining() != 30*time.Millisecond {
		t.Fatalf("capped(50ms) under 30ms parent must keep parent deadline, remaining=%v", capped.remaining())
	}
	clk.Advance(10 * time.Millisecond)
	if fresh.remaining() != 20*time.Millisecond || capped.remaining() != 20*time.Millisecond {
		t.Fatalf("parent and phase must share the same absolute deadline: fresh=%v capped=%v", fresh.remaining(), capped.remaining())
	}

	c, h := newFakeExecCtl(t)
	c.budgetClk = clk
	if exp := c.budgetFrom(0, false); !exp.expired() {
		t.Fatalf("timeout<=0 without explicit unlimited must be expired, not unlimited")
	}
	if inf := c.budgetFrom(0, true); !inf.unlimited() || inf.expired() {
		t.Fatalf("explicit unlimited must not expire")
	}
	if _, err := c.waitMsgUntil("agent-1", "x", []string{"exit"}, zero); !errors.Is(err, errTimeout) {
		t.Fatalf("waitMsgUntil(zero budget) err=%v want errTimeout", err)
	}
	if d, err := c.writeTracked(zero, &wa.Msg{T: "exec", Agent: "agent-1", ID: "x"}); d != writeNotSent || !errors.Is(err, errBudgetExpired) {
		t.Fatalf("writeTracked(zero budget) delivery=%q err=%v want not_sent/errBudgetExpired", d, err)
	}
	assertNextFrameIsSentinel(t, c, h)
}
