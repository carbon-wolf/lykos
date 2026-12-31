package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ============================================================================
// N1.1 B6：P2P 数据流/信令/连接资源所有权
//
// 一个 P2P 业务尝试的订阅/通道/池租约由 p2pAttempt 唯一持有。数据阶段由
// runOwnedStream 的同一持有者收集“数据流结束”与“终态信令结束”：
//   - 成功：数据流与 done 都到达；等 worker 退出后关闭文件/清理暂存，再返回；
//   - 失败：立即停止接新信令，调用 Abort 解除阻塞 I/O，等待 worker 退出，再关闭
//     文件/清理暂存；随后由 p2pRun 归还/丢弃连接资源（先 worker 退出，再释放）；
//   - 到期/取消时 teardown 仍在收尾：返回未确认（unknown）错误，资源所有权移交
//     给后台 teardown 持有者；它在 worker 退出、清理完成后才释放连接/订阅。
//     调用方（p2pRun）看到 handedOff 后不得提前 drop/release/关闭共享通道。
// ============================================================================

// streamTask 是单个阻塞数据流工作的窄接口（可注入测试）。
type streamTask interface {
	Run() error // 阻塞执行数据流，直到结束或被 Abort 解除阻塞
	Abort()     // 解除 Run 的阻塞 I/O；幂等、可与 Run 并发调用
}

type funcStreamTask struct {
	run   func() error
	abort func()
}

func (t *funcStreamTask) Run() error {
	if t == nil || t.run == nil {
		return nil
	}
	return t.run()
}

func (t *funcStreamTask) Abort() {
	if t != nil && t.abort != nil {
		t.abort()
	}
}

// streamTeardown 记录一次后台收尾，并允许外层资源（共享 part/临时路径等）注册
// “内层 cleanup 之后”执行的清理回调。addAfter 在 teardown 已完成后立即执行。
type streamTeardown struct {
	done chan struct{}

	mu       sync.Mutex
	finished bool
	after    []func()
}

func newStreamTeardown() *streamTeardown {
	return &streamTeardown{done: make(chan struct{})}
}

func (td *streamTeardown) addAfter(fn func()) {
	if td == nil || fn == nil {
		return
	}
	td.mu.Lock()
	if !td.finished {
		td.after = append(td.after, fn)
		td.mu.Unlock()
		return
	}
	td.mu.Unlock()
	fn()
}

func (td *streamTeardown) runAfter() {
	for {
		td.mu.Lock()
		if len(td.after) == 0 {
			td.finished = true
			td.mu.Unlock()
			return
		}
		fns := td.after
		td.after = nil
		td.mu.Unlock()
		for _, fn := range fns {
			fn()
		}
	}
}

// streamPendingError 表示流已被判定为失败/未确认，但阻塞 worker 尚未退出，清理与
// 连接资源释放由后台持有者继续完成。任何情况下都必须按 unknown 结算，不能因为
// 内层错误（如节点 err）被误判为“未提交且已停止”。
type streamPendingError struct {
	err error
	td  *streamTeardown
}

func (e *streamPendingError) Error() string { return e.err.Error() }
func (e *streamPendingError) Unwrap() error { return e.err }

func streamPending(err error) *streamPendingError {
	var pe *streamPendingError
	if errors.As(err, &pe) {
		return pe
	}
	return nil
}

// afterCleanup 登记外层资源清理（例如共享下载 part 的删除），确保它在 worker
// 退出且内层文件句柄关闭之后执行；若 teardown 已完成则立即执行。
func (e *streamPendingError) afterCleanup(fn func()) {
	if e == nil || e.td == nil {
		if fn != nil {
			fn()
		}
		return
	}
	e.td.addAfter(fn)
}

// afterStreamTeardowns 在所有 pending teardown 的 cleanup 完成后执行 fn（若没有
// 任何 pending 立即执行）。返回是否存在 pending teardown。
func afterStreamTeardowns(errs []error, fn func()) bool {
	var pending []*streamPendingError
	for _, err := range errs {
		if pe := streamPending(err); pe != nil {
			pending = append(pending, pe)
		}
	}
	if len(pending) == 0 {
		if fn != nil {
			fn()
		}
		return false
	}
	var wg sync.WaitGroup
	wg.Add(len(pending))
	for _, pe := range pending {
		pe.afterCleanup(func() { wg.Done() })
	}
	go func() {
		wg.Wait()
		if fn != nil {
			fn()
		}
	}()
	return true
}

// p2pAttempt 持有一次 P2P 业务尝试的连接资源释放权（订阅/通道/池租约）。
// release 只执行一次，并且必须等使用这些资源的 stream worker 退出后才可调用。
type p2pAttempt struct {
	c       *ctl
	agentID string

	mu               sync.Mutex
	release          func(healthy bool)
	released         bool
	handedOff        bool
	teardownFinished bool
}

func (a *p2pAttempt) bindRelease(fn func(healthy bool)) {
	a.mu.Lock()
	a.release = fn
	a.mu.Unlock()
}

// releaseOnce 释放连接资源一次（healthy=true 仅在流成功且清理完成后使用）。
func (a *p2pAttempt) releaseOnce(healthy bool) {
	a.mu.Lock()
	if a.released {
		a.mu.Unlock()
		return
	}
	a.released = true
	fn := a.release
	a.mu.Unlock()
	if fn != nil {
		fn(healthy)
	}
}

// handedOffToStream 报告连接资源是否已移交给后台 stream teardown；p2pRun 在
// 退出时据此避免提前关闭仍在被 worker 使用的通道/订阅。
func (a *p2pAttempt) handedOffToStream() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.handedOff
}

// markHandedOff 把连接资源释放责任移交给后台 teardown。若 teardown 已在此
// 之前完成（且未移交），返回 false，由调用方按正常失败路径释放资源。
func (a *p2pAttempt) markHandedOff() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.teardownFinished {
		return false
	}
	a.handedOff = true
	return true
}

// runOwnedStream 启动并持有唯一的数据流 worker：
//   - 启动前先检查 ctx/预算；过期/取消时不启动 worker（M1），同步清理后返回；
//   - 成功条件：数据流正常结束且收到 done；worker 已退出后先 cleanup(true) 再返回；
//   - 失败/超时/取消：停止接新信令 → Abort 解除阻塞 I/O → 等 worker 退出 →
//     cleanup(false) → 外层 after 清理 → （若已移交）释放连接资源；
//   - 若在失败收尾期间预算/ctx 已到期而 teardown 尚未完成：返回
//     *streamPendingError（调用方按 unknown 结算），后台持有者继续上述收尾。
func (a *p2pAttempt) runOwnedStream(ctx context.Context, budget waitBudget, sig <-chan wa.Msg, task streamTask, cleanup func(ok bool)) (*wa.Msg, error) {
	if task == nil {
		return nil, errors.New("missing stream task")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var cleanupOnce sync.Once
	runCleanup := func(ok bool) {
		cleanupOnce.Do(func() {
			if cleanup != nil {
				cleanup(ok)
			}
		})
	}
	// M1: pre-check BEFORE starting the stream worker. An expired/cancelled
	// operation must never start data I/O.
	if cerr := ctx.Err(); cerr != nil {
		runCleanup(false)
		return nil, fmt.Errorf("p2p stream not started: %w", cerr)
	}
	if !budget.valid() || budget.expired() {
		runCleanup(false)
		return nil, fmt.Errorf("p2p stream not started: %w", errBudgetExpired)
	}

	workerRes := make(chan error, 1)
	workerDone := make(chan struct{})
	go func() {
		err := task.Run()
		workerRes <- err
		close(workerDone)
	}()

	var td *streamTeardown
	startTeardown := func() *streamTeardown {
		if td != nil {
			return td
		}
		t := newStreamTeardown()
		td = t
		go func() {
			task.Abort()
			<-workerDone
			runCleanup(false)
			t.runAfter()
			a.mu.Lock()
			needRelease := a.handedOff
			a.teardownFinished = true
			a.mu.Unlock()
			if needRelease {
				a.releaseOnce(false)
			}
			close(t.done)
		}()
		return td
	}
	finishPending := func(termErr error, t *streamTeardown) (*wa.Msg, error) {
		pe := &streamPendingError{err: termErr, td: t}
		if a.markHandedOff() {
			return nil, pe
		}
		// Teardown already finished before handoff; the caller (p2pRun) will
		// release the connection resources itself.
		return nil, termErr
	}

	var streamDone, gotDone bool
	var doneMsg *wa.Msg
	var timer budgetTimer
	var dl <-chan time.Time
	if budget.kind == budgetDeadline {
		rem := budget.remaining()
		if rem > 0 {
			timer = budget.clock().After(rem)
			dl = timer.C()
		}
	} else if budget.kind == budgetUnlimited {
		// Preserve the historical 30-minute stage cap even for an explicitly
		// unlimited operation budget (a missing done is never success).
		timer = budget.clock().After(30 * time.Minute)
		dl = timer.C()
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	var terminalErr error
loop:
	for !(streamDone && gotDone) {
		if ctx.Err() != nil {
			terminalErr = fmt.Errorf("p2p stream wait cancelled: %w", ctx.Err())
			break
		}
		if budget.kind == budgetDeadline && budget.expired() {
			terminalErr = errors.New("stream/done timeout")
			break
		}
		select {
		case werr := <-workerRes:
			if werr != nil {
				terminalErr = werr
				break loop
			}
			streamDone = true
		case m, ok := <-sig:
			if !ok {
				terminalErr = errors.New("sig closed")
				break loop
			}
			if m.T == "err" {
				// hub 路由层错误不是接收方对本次写入的回执。
				terminalErr = fmt.Errorf("hub route error: %s", m.Msg)
				break loop
			}
			if m.Cmd == "err" {
				msg := m.Msg
				if msg == "" {
					msg = "remote p2p error"
				}
				terminalErr = &p2pNodeError{msg: msg}
				break loop
			}
			if m.Cmd == "done" {
				if gotDone {
					continue // duplicate done does not change the terminal result
				}
				gotDone = true
				mm := m
				doneMsg = &mm
			}
		case <-ctx.Done():
			terminalErr = fmt.Errorf("p2p stream wait cancelled: %w", ctx.Err())
			break loop
		case <-a.c.doneCh:
			terminalErr = errors.New("connection closed")
			break loop
		case <-dl:
			terminalErr = errors.New("stream/done timeout")
			break loop
		}
	}

	if terminalErr == nil && streamDone && gotDone {
		// Worker already exited (streamDone came from workerRes); close/cleanup
		// owned files BEFORE returning so callers may verify/rename or release.
		runCleanup(true)
		return doneMsg, nil
	}
	if terminalErr == nil {
		terminalErr = errors.New("stream/done incomplete")
	}
	td = startTeardown()

	// If the operation is already expired/cancelled, do not block the caller
	// waiting for teardown: hand ownership to the background finalizer and
	// return unconfirmed immediately.
	if ctx.Err() != nil || (budget.kind == budgetDeadline && budget.expired()) {
		return finishPending(terminalErr, td)
	}
	// Otherwise wait for teardown (worker exit + cleanup) within the remaining
	// budget/context. If it still isn't finished at expiry, return pending.
	tdCh, stop := budget.after()
	defer stop()
	select {
	case <-td.done:
		return nil, terminalErr
	case <-tdCh:
		return finishPending(terminalErr, td)
	case <-ctx.Done():
		return finishPending(terminalErr, td)
	case <-a.c.doneCh:
		return finishPending(terminalErr, td)
	}
}

// waitStreamDoneWithin 兼容包装（B5 入口）：用临时 attempt 驱动同一 runOwnedStream。
func (c *ctl) waitStreamDoneWithin(ctx context.Context, budget waitBudget, p *wa.P2P, sig <-chan wa.Msg, streamFn func() error) (*wa.Msg, error) {
	a := &p2pAttempt{c: c}
	task := &funcStreamTask{run: streamFn, abort: func() {
		if p != nil {
			p.Close()
		}
	}}
	return a.runOwnedStream(ctx, budget, sig, task, nil)
}
