package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- 写入投递三态（A2；B2 复用） ----------

// writeDelivery 描述一次写入尝试的交付事实；JSON 沿用 req* 字符串保持兼容。
//
//   - writeNotSent：未进入 WriteMessage（写权等待因预算/连接到期/上下文取消、连接未初始化），
//     确定没有字节写出；
//   - writeUncertain：进入写入路径后失败（含写截止无法设置/WriteMessage 失败/写超时），
//     可能已部分/全部送达，不能断言未执行；
//   - writeSent：已成功写入本地 WebSocket；不代表远端已处理或已执行。
//
// 命名与 transfer.go 的 putDelivery 常量区分：后者描述文件 put 尝试的投递事实，
// 本类型描述连接级受控写入。
type writeDelivery string

const (
	writeNotSent   writeDelivery = reqNotSent
	writeUncertain writeDelivery = reqUncertain
	writeSent      writeDelivery = reqSent
)

// defaultWriteTimeout 是写截止的既有 10s 上限，也是未显式给预算的兼容写者
// （c.send）的有限总预算：排队等写权与写入共享同一 10s 截止，不再无界排队。
const defaultWriteTimeout = 10 * time.Second

// ---------- 连接级单令牌写权 ----------

// writeToken 返回连接的写权令牌通道（容量 1，持有令牌即持有写权）。
// ctl 可能由测试直接构造字面量，因此用 sync.Once 懒初始化。
func (c *ctl) writeToken() chan struct{} {
	c.writeOnce.Do(func() {
		c.writeGate = make(chan struct{}, 1)
	})
	return c.writeGate
}

// writeContextError 保留 context 错误链，使调用方可用 errors.Is 区分取消与截止。
func writeContextError(err error) error {
	return fmt.Errorf("write cancelled before send: %w", err)
}

// acquireWrite 在上下文与显式预算内等待写权：
//   - 同时监听写权令牌、context.Done()、doneCh 与预算到期；
//   - 显式不限时只忽略预算分支；context/doneCh 仍会结束排队；
//   - 取得令牌后立即复核 context 与过期；已失效则归还令牌，不写出任何字节。
func (c *ctl) acquireWrite(ctx context.Context, b waitBudget) error {
	if !b.valid() || b.expired() {
		return errBudgetExpired
	}
	if err := ctx.Err(); err != nil {
		return writeContextError(err)
	}
	gate := c.writeToken()
	var deadline <-chan time.Time
	if b.kind == budgetDeadline {
		timer := b.clock().After(b.remaining())
		defer timer.Stop()
		deadline = timer.C()
	}
	select {
	case gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-gate
			return writeContextError(err)
		}
		if b.expired() {
			<-gate
			return errBudgetExpired
		}
		return nil
	case <-deadline:
		return errBudgetExpired
	case <-ctx.Done():
		return writeContextError(ctx.Err())
	case <-c.doneCh:
		return errConnClosed
	}
}

func (c *ctl) releaseWrite() { <-c.writeToken() }

// doneClosed 非阻塞报告该连接代的 doneCh 是否已关闭；doneCh 为 nil 视为未关闭。
func (c *ctl) doneClosed() bool {
	if c.doneCh == nil {
		return false
	}
	select {
	case <-c.doneCh:
		return true
	default:
		return false
	}
}

// usableConnLocked 必须在持有 c.mu 时调用：连接指针与关闭/损坏状态在同一把锁下同步。
// 已关闭/已损坏的连接不再接受新操作；未初始化的连接保持既有的 not-sent 语义。
func (c *ctl) usableConnLocked() (*websocket.Conn, error) {
	if c.writeBroken || c.doneClosed() {
		return nil, errConnClosed
	}
	if c.conn == nil {
		return nil, errors.New("connection is not initialized")
	}
	return c.conn, nil
}

// notifyWriteFailure 通知同代使用者并关闭已损坏的连接：只关闭一次 doneCh
// （即使测试直接关闭过 doneCh 也不会二次关闭），并关闭该连接以停止读写。
func (c *ctl) notifyWriteFailure(conn *websocket.Conn) {
	c.doneOnce.Do(func() {
		if c.doneCh == nil {
			return
		}
		select {
		case <-c.doneCh:
			return
		default:
			close(c.doneCh)
		}
	})
	if conn != nil {
		_ = conn.Close()
	}
}

// markConnBroken 标记该代连接已损坏（心跳/控制帧写失败）并通知等待方。
func (c *ctl) markConnBroken(conn *websocket.Conn) {
	c.mu.Lock()
	current := c.conn == conn
	if current {
		c.writeBroken = true
	}
	c.mu.Unlock()
	if current {
		c.notifyWriteFailure(conn)
	} else if conn != nil {
		_ = conn.Close()
	}
}

// c.send 是兼容旧调用方的唯一入口壳：不接受“无预算/不限时”，固定路由到
// writeTracked 的有限 10s 总预算（排队 + 写入共享，写截止仍不超过 10s）。
// 它不再自行取得写权、检查连接或直接调用 SetWriteDeadline/WriteMessage。
func (c *ctl) send(m *wa.Msg) error {
	_, err := c.writeTracked(c.deadlineBudget(defaultWriteTimeout), m)
	return err
}

// writeTracked 是带显式预算的唯一受控写入（ctx 为 Background）：
// 等价于 writeTrackedContext(context.Background(), b, m)。保留该签名供预算调用方
// 与既有夹具使用。
func (c *ctl) writeTracked(b waitBudget, m *wa.Msg) (writeDelivery, error) {
	return c.writeTrackedContext(context.Background(), b, m)
}

// sendTracked 显式接收 context 与预算，统一委托给 writeTrackedContext；
// 调用方据返回的三态交付事实决定 not-sent / uncertain / sent 语义。
func (c *ctl) sendTracked(ctx context.Context, b waitBudget, m *wa.Msg) (writeDelivery, error) {
	return c.writeTrackedContext(ctx, b, m)
}

// writeTrackedContext 是连接级共享写入的唯一实现：
//  1. 先复核预算/context，再以单令牌写权排队（同时监听 context、doneCh、预算）；
//  2. 取得写权后立即复核 context/预算；可选测试缝允许在此暂停后复检；
//  3. 在 c.mu 下复核连接指针、损坏/关闭状态与代次，计算写截止
//     = min(剩余预算, context 截止, 既有 10s 上限)，设置写截止；
//  4. 紧贴 WriteMessage 前复核批准、context、预算与连接状态，网络写期间仅持有写权令牌；
//  5. 未进入 WriteMessage 的失败返回 writeNotSent；进入后失败返回 writeUncertain，
//     并把该代连接标记损坏、关闭 doneCh/连接通知同代；成功返回 writeSent。
//
// 普通请求的 context 取消只释放本请求（不写字节、归还令牌、不关闭连接）；
// 只有真正的写入失败/写超时才会损坏连接并停止该代新操作。
func (c *ctl) writeTrackedContext(ctx context.Context, b waitBudget, m *wa.Msg) (writeDelivery, error) {
	return c.writeGuarded(ctx, b, m, nil)
}

// The write token, not the connection state mutex, serializes network I/O.
func (c *ctl) writeGuarded(ctx context.Context, b waitBudget, m *wa.Msg, guard func() error) (writeDelivery, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !b.valid() {
		return writeNotSent, errBudgetExpired
	}
	if err := ctx.Err(); err != nil {
		return writeNotSent, writeContextError(err)
	}
	if err := c.acquireWrite(ctx, b); err != nil {
		if errors.Is(err, errBudgetExpired) {
			return writeNotSent, errBudgetExpired
		}
		return writeNotSent, err
	}
	defer c.releaseWrite()
	if hook := c.writeAcquireCheck; hook != nil {
		hook()
	}
	if err := ctx.Err(); err != nil {
		return writeNotSent, writeContextError(err)
	}
	if b.expired() {
		return writeNotSent, errBudgetExpired
	}
	body := wa.EncodeMsg(m)
	delivery, err, poisonConn := c.writeConnLocked(body, ctx, b, guard)
	if poisonConn != nil {
		c.markConnBroken(poisonConn)
	}
	return delivery, err
}

// writeConnLocked 是连接写入的唯一临界区（调用方已持有写权令牌）。
// 返回非 nil poisonConn 表示该代连接已损坏，调用方必须在释放 c.mu 后通知同代。
func (c *ctl) writeConnLocked(body []byte, ctx context.Context, b waitBudget, guard func() error) (writeDelivery, error, *websocket.Conn) {
	c.mu.Lock()
	conn, err := c.usableConnLocked()
	c.mu.Unlock()
	if err != nil {
		return writeNotSent, err, nil
	}
	// 写截止：min(剩余预算, context 截止, 既有 10s 上限)。
	writeDeadline := defaultWriteTimeout
	if b.kind == budgetDeadline {
		rem := b.remaining()
		if rem <= 0 {
			return writeNotSent, errBudgetExpired, nil
		}
		if rem < writeDeadline {
			writeDeadline = rem
		}
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return writeNotSent, writeContextError(context.DeadlineExceeded), nil
		}
		if rem < writeDeadline {
			writeDeadline = rem
		}
	}
	if err := conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		// 连接句柄存在但写截止设置失败：连接已不可用；保守按结果不确定上报，
		// 并停止该代连接（不能让后续写入继续使用损坏的连接）。
		return writeUncertain, err, conn
	}
	// 紧贴 WriteMessage 前复核：上下文、预算、损坏/关闭状态与连接指针/代次。
	if err := ctx.Err(); err != nil {
		return writeNotSent, writeContextError(err), nil
	}
	if b.expired() {
		return writeNotSent, errBudgetExpired, nil
	}
	if guard != nil {
		if err := guard(); err != nil {
			return writeNotSent, err, nil
		}
	}
	c.mu.Lock()
	invalid := c.writeBroken || c.doneClosed() || c.conn != conn
	c.mu.Unlock()
	if invalid {
		return writeNotSent, errConnClosed, nil
	}
	if err := ctx.Err(); err != nil {
		return writeNotSent, writeContextError(err), nil
	}
	if b.expired() {
		return writeNotSent, errBudgetExpired, nil
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, body); err != nil {
		// 已进入 WriteMessage：可能已写出部分/全部字节，结果不确定；按 gorilla 写超时
		// 契约，失败后的连接已损坏，停止该代新操作并通知同代使用者。
		return writeUncertain, err, conn
	}
	return writeSent, nil, nil
}

// ---------- 任务状态分类（只认可协议定义的状态；B4 复用） ----------

// jobStateClass 是协议任务状态的三分类；零值为未知（缺少终态证据）。
type jobStateClass uint8

const (
	// jobStateUnknown：空值、pending 或任何未定义值：不是终态，也不能确认取消。
	jobStateUnknown jobStateClass = iota
	// jobStateActive：running/starting/cancelling：进行中。
	jobStateActive
	// jobStateTerminal：exited/killed：协议定义的终态。
	jobStateTerminal
)

// classifyJobState 只按协议定义分类，不再用“没有命中运行中状态”反推终态：
//   - running/starting/cancelling → 进行中（lykod/jobs.go wireStateLocked 会把内部 starting 映射为 running）；
//   - exited/killed → 终态（lykod/jobs.go jobTerminalState）；
//   - 空值、pending 及其它任何值 → 未知，非终态。
//
// 注意：killed 的语义强度取决于来源。旧节点（基线 3374274）回执 killed 前未确认
// taskkill 结果；job_kill 首回执需用 classifyKillReceipt 识别弱回执。job_poll/jobLog
// 收到的 killed 仍按协议终态处理，这是记录的旧节点混跑残余风险（B4/文档继续记录）。
func classifyJobState(state string) jobStateClass {
	switch state {
	case "running", "starting", "cancelling":
		return jobStateActive
	case "exited", "killed":
		return jobStateTerminal
	default:
		return jobStateUnknown
	}
}

// terminal 报告分类是否为协议终态。
func (s jobStateClass) terminal() bool { return s == jobStateTerminal }

// jobStateLabel 返回展示用状态名（空值显示 unknown）。
func jobStateLabel(state string) string {
	if state == "" {
		return "unknown"
	}
	return state
}

// classifyKillReceipt 判断旧节点在“运行中 job_kill”回执里给出的弱状态：
// 基线 3374274 把状态写成 killed 后立即回执 State=killed、Msg 为空/"ok"。
// 新节点对已终态 job 才回执 exited/killed 且 Msg 以 "already " 开头。
// weak=true 表示该回执不足以确认终止，只能视为“取消请求已送达（未证实）”。
func classifyKillReceipt(m *wa.Msg) (class jobStateClass, weak bool) {
	class = classifyJobState(m.State)
	if class == jobStateTerminal && m.State == "killed" && !strings.HasPrefix(m.Msg, "already ") {
		return class, true
	}
	return class, false
}
