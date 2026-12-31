package main

import (
	"fmt"
	"time"
)

// ---------- 显式等待预算（A2；供 B2/B4 复用） ----------
//
// 旧实现用 time.Duration 传递“剩余预算”：0 既表示“不限时”，又被“剩余预算耗尽”
// 折算出来，导致过期后继续发请求或无限等待。这里把两者分开：
//
//   - 只有显式的不限时预算才表示不限时（调用方明确允许）；
//   - 有限预算持有一个绝对截止点：排队等写权、实际写入、等回执、轮询间隔都从
//     同一截止点扣除；预算耗尽后任何路径都不得再发新请求；
//   - waitBudget 零值无效并 fail-closed（视为已过期），不会被静默当作不限时。
//
// B2（写入与截止，已完成）：c.send/sendTracked/生成 addkey 适配器全部路由到唯一的
// writeTrackedContext（见 operation.go），用 c.budgetFrom(timeout, allowUnlimited) 或
// c.deadlineBudget(d) 的同一预算等待写权/写入/等回执；旧 waitMsg(0=不限时) 已删除。
// B4（命令终态判定）：等待一律用 waitMsgUntil(..., b)，轮询间隔用 b.capped(interval)，
// 任务状态只用 classifyJobState / classifyKillReceipt（operation.go）。

type budgetKind uint8

const (
	// budgetInvalid 是零值：无效预算按已过期处理，绝不等于不限时。
	budgetInvalid budgetKind = iota
	// budgetUnlimited 是调用方显式允许的不限时等待。
	budgetUnlimited
	// budgetDeadline 是带绝对截止点的有限预算。
	budgetDeadline
)

// waitBudget 是一次操作共享的等待预算。值类型、只读；构造后所有阶段共用同一截止点。
type waitBudget struct {
	kind     budgetKind
	deadline time.Time
	total    time.Duration // 原始总预算，仅用于文案；阶段预算可能被父截止截短
	clk      budgetClock
}

// budgetClock 抽象预算使用的时钟：生产为系统时钟，测试注入假时钟（不依赖 sleep）。
type budgetClock interface {
	Now() time.Time
	After(d time.Duration) budgetTimer
}

// budgetTimer 对应 time.Timer 的最小接口。
type budgetTimer interface {
	C() <-chan time.Time
	Stop() bool
}

type realBudgetClock struct{}

func (realBudgetClock) Now() time.Time { return time.Now() }

func (realBudgetClock) After(d time.Duration) budgetTimer {
	return realBudgetTimer{t: time.NewTimer(d)}
}

type realBudgetTimer struct{ t *time.Timer }

func (t realBudgetTimer) C() <-chan time.Time { return t.t.C }
func (t realBudgetTimer) Stop() bool          { return t.t.Stop() }

// errBudgetExpired 表示有限预算在真正写入 WebSocket 之前已耗尽：没有发出任何字节。
// 它包装 errTimeout，旧代码用 errors.Is(err, errTimeout) 也能识别为超时。
var errBudgetExpired = fmt.Errorf("wait budget expired before the request could be sent: %w", errTimeout)

// newUnlimitedBudget 返回显式不限时预算。只允许调用方在语义上确实要“等到结束”
// （例如 exec --timeout<=0 的既有语义、jobLog follow 无 --timeout）时调用。
func newUnlimitedBudget() waitBudget {
	return waitBudget{kind: budgetUnlimited, clk: realBudgetClock{}}
}

// newDeadlineBudget 从 now 起创建一个总长 total 的有限预算（total<=0 表示已过期）。
func newDeadlineBudget(clk budgetClock, total time.Duration) waitBudget {
	if clk == nil {
		clk = realBudgetClock{}
	}
	if total < 0 {
		total = 0
	}
	return waitBudget{
		kind:     budgetDeadline,
		deadline: clk.Now().Add(total),
		total:    total,
		clk:      clk,
	}
}

// valid 报告预算是否被显式构造（非零值）。
func (b waitBudget) valid() bool { return b.kind == budgetUnlimited || b.kind == budgetDeadline }

// unlimited 报告是否为显式不限时预算。
func (b waitBudget) unlimited() bool { return b.kind == budgetUnlimited }

func (b waitBudget) clock() budgetClock {
	if b.clk != nil {
		return b.clk
	}
	return realBudgetClock{}
}

// expired 报告有限预算是否已到期；不限时永远为 false；无效/零值 fail-closed 视为已过期。
func (b waitBudget) expired() bool {
	switch b.kind {
	case budgetUnlimited:
		return false
	case budgetDeadline:
		return !b.clock().Now().Before(b.deadline)
	default:
		return true
	}
}

// remaining 返回有限预算的剩余量（不小于 0）。不限时/无效预算返回 0；
// 调用方不得把 0 再传给旧 waitMsg 当作不限时，必须先检查 expired()/valid()。
func (b waitBudget) remaining() time.Duration {
	if b.kind != budgetDeadline {
		return 0
	}
	if rem := b.deadline.Sub(b.clock().Now()); rem > 0 {
		return rem
	}
	return 0
}

// after 返回预算到期通道与停止函数。不限时/无效预算返回 nil 通道（select 中禁用该分支）。
func (b waitBudget) after() (<-chan time.Time, func()) {
	if b.kind != budgetDeadline {
		return nil, func() {}
	}
	t := b.clock().After(b.remaining())
	return t.C(), func() { t.Stop() }
}

// capped 返回同时受父预算与阶段上限 max 约束的预算：两者取较早截止。
// 显式不限时的父预算在阶段上限内仍是有限的；无效父预算保持已过期。
func (b waitBudget) capped(max time.Duration) waitBudget {
	clk := b.clock()
	if b.kind == budgetInvalid {
		return waitBudget{kind: budgetDeadline, clk: clk, deadline: clk.Now()}
	}
	if max < 0 {
		max = 0
	}
	phase := newDeadlineBudget(clk, max)
	if b.kind == budgetDeadline && b.deadline.Before(phase.deadline) {
		phase.deadline = b.deadline
		phase.total = b.total
	}
	return phase
}

// waitForBudget 阻塞到阶段预算到期（用于轮询间隔）。调用方必须传入有限的阶段预算；
// 若传入不限时预算则立即返回（select 中 nil 通道），由调用方自己保证不会空转。
func waitForBudget(b waitBudget) {
	if b.expired() {
		return
	}
	ch, stop := b.after()
	if ch == nil {
		return
	}
	defer stop()
	<-ch
}

// ---------- ctl 预算构造 ----------

// clock 返回该连接的预算时钟（测试可在 ctl 实例上注入假时钟）。
func (c *ctl) clock() budgetClock {
	if c != nil && c.budgetClk != nil {
		return c.budgetClk
	}
	return realBudgetClock{}
}

// budgetFrom 把一个 timeout 转成显式预算。timeout<=0 是否表示不限时由调用方通过
// allowUnlimited 明确声明；不允许时得到已过期的有限预算（fail-closed），不再静默无限等待。
func (c *ctl) budgetFrom(timeout time.Duration, allowUnlimited bool) waitBudget {
	if timeout > 0 {
		return newDeadlineBudget(c.clock(), timeout)
	}
	if allowUnlimited {
		return waitBudget{kind: budgetUnlimited, clk: c.clock()}
	}
	return newDeadlineBudget(c.clock(), 0)
}

// deadlineBudget 创建总长 total 的有限预算（total<=0 立即过期）。
func (c *ctl) deadlineBudget(total time.Duration) waitBudget {
	return newDeadlineBudget(c.clock(), total)
}

func (b waitBudget) checkDownload() error {
	if b.expired() {
		return errTimeout
	}
	return nil
}
