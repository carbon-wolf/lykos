package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ============================================================================
// N1.1 B5：单文件 put 的唯一编排器与事实型适配器（REFACTOR-N1.1 §6.1）
//
// 结构：
//   - putOperation：一次 put 的绑定上下文（ctx、单一绝对 waitBudget、B1 approval、
//     精确的连接实例/代次、源/目标/选项）。
//   - runP2PPutAttempt / runWSSPutAttempt：适配器。各执行“一次”业务尝试并只回报
//     attemptFacts 与错误说明/元数据；不调用 decidePut、不建议重试、不递归选路，
//     也不把 stat 观察当作成功（仅 legacy 肯定 fend 缺摘要走显式兼容核对）。
//   - evaluatePutAttempt：生产代码里唯一调用 decidePut 的位置（先做预算内只读观察）。
//   - executePut：唯一可能创建“下一次业务尝试”（P2P → WSS 唯一一次换路）的位置。
//   - putWSS 是兼容直接调用者的 WSS-only 入口：只创建一次 WSS 尝试并结算，
//     plan.nextPath 恒为空，绝不创建第二次尝试。
// ============================================================================

type putOperation struct {
	c *ctl

	agentID string
	local   string
	remote  string
	rate    int
	timeout time.Duration
	opts    xferOpts

	start  time.Time
	ctx    context.Context
	budget waitBudget

	approval         *approval
	approvalExplicit bool

	// 固定的连接实例与代次（doneCh）。换路前必须仍相同且未关闭/损坏。
	conn   *websocket.Conn
	doneCh chan struct{}
}

// putOption 为 putJSON/putWSS/putTree 增加可由调用方（或测试）绑定的执行上下文。
// 不传时保持原有行为：context.Background + 从 timeout 构造的显式预算 + 操作内
// 新建的 B1 approval（绑定本连接实例、动作、源/目标、选项）。
type putOption func(*putOperation)

// withPutContext 绑定取消信号；它在每次“新发送/新等待/只读核对/换路”前检查。
func withPutContext(ctx context.Context) putOption {
	return func(op *putOperation) {
		if ctx != nil {
			op.ctx = ctx
		}
	}
}

// withPutApproval 绑定调用方已创建的 B1 approval（例如 REPL 的 approval）。
// 首次派发前与每次换路前都会调用 validateFor("put", remote, local, opts)。
func withPutApproval(ap *approval) putOption {
	return func(op *putOperation) {
		op.approval = ap
		op.approvalExplicit = true
	}
}

// putOptionApproval extracts a caller-supplied approval from put options without
// starting an operation. putTree uses it to validate the tree-level approval and
// to derive per-file approvals sharing the same frozen target epoch/connection.
func putOptionApproval(extra ...putOption) *approval {
	var op putOperation
	for _, o := range extra {
		if o != nil {
			o(&op)
		}
	}
	return op.approval
}

// derivePutApproval binds a recursive-put file operation to the tree approval's
// frozen connection, REPL target epoch and agent while checking the exact
// per-file source/target/options at dispatch and fallback time. It never reads
// the mutable current target.
func (a *approval) derivePutApproval(local, remote string, opts xferOpts) (*approval, error) {
	if a == nil {
		return nil, errors.New("approval is missing")
	}
	if a.action != "put" {
		return nil, fmt.Errorf("approval action %q is not valid for put", a.action)
	}
	if a.conn == nil {
		return nil, errors.New("approval connection is missing")
	}
	if err := opts.Path.validate(); err != nil {
		return nil, err
	}
	return &approval{
		conn: a.conn, repl: a.repl, agent: a.agent, action: "put",
		remote: remote, local: local, opts: freezeApprovalOpts(opts),
		targetEpoch: a.targetEpoch, nodeEpoch: a.nodeEpoch,
	}, nil
}

// withPutBudget 绑定一个已构造的预算（测试可注入假时钟预算或与上层共享）。
func withPutBudget(b waitBudget) putOption {
	return func(op *putOperation) {
		op.budget = b
	}
}

func (c *ctl) newPutOperation(agentID, local, remote string, rate int, timeout time.Duration, opts xferOpts, extra ...putOption) (*putOperation, error) {
	if c == nil {
		return nil, errors.New("put requires a connection instance")
	}
	op := &putOperation{
		c: c, agentID: agentID, local: local, remote: remote, rate: rate,
		timeout: timeout, opts: opts, start: time.Now(), ctx: context.Background(),
	}
	for _, o := range extra {
		if o != nil {
			o(op)
		}
	}
	if op.ctx == nil {
		op.ctx = context.Background()
	}
	if !op.budget.valid() {
		// timeout<=0 keeps the existing explicit-unlimited CLI semantics; finite
		// timeout becomes one absolute deadline shared by every phase.
		op.budget = c.budgetFrom(timeout, true)
	}
	c.mu.Lock()
	op.conn = c.conn
	op.doneCh = c.doneCh
	c.mu.Unlock()
	if op.approval == nil {
		ap, err := newApproval(c, nil, agentID, "put", remote, local, opts)
		if err != nil {
			return nil, err
		}
		op.approval = ap
	}
	return op, nil
}

// approvalError 用 B1 approval 核对动作、源/目标、选项、连接实例与（REPL 批准
// 的）目标 epoch/连接代次。任何一项变化都使换路失效。
func (op *putOperation) guardDispatch() error {
	if !op.linkUnchanged() {
		return errConnClosed
	}
	return op.approvalError()
}

func (op *putOperation) approvalError() error {
	if op == nil || op.approval == nil {
		return errors.New("approval is missing")
	}
	return op.approval.validateFor("put", op.remote, op.local, op.opts)
}

// approvalFailure returns a settled not-committed approval failure when the
// frozen approval no longer validates. Callers use it before every new dispatch
// or read-only observation; nil means approval is still valid. Explicit REPL
// approvals fail with exitDenied, implicit ones with exitFailed.
func (op *putOperation) approvalFailure(res *fileOut) (*fileOut, int) {
	aerr := op.approvalError()
	if aerr == nil {
		return nil, 0
	}
	if res == nil {
		res = &fileOut{Agent: op.agentID, Remote: op.remote, Local: op.local}
	}
	code := exitFailed
	if op.approvalExplicit {
		code = exitDenied
	}
	return applyPutFailure(res, op.start, putDecision{conclusion: putResultNotCommitted, reason: "approval invalid"}, aerr.Error()+"; nothing was sent", code)
}

// linkUnchanged 绑定本次操作的精确连接实例/代次：
//   - ctl 的 doneCh 指针必须仍是创建操作时的那一代且未关闭；
//   - websocket 连接指针必须仍是同一个且未因写入失败/超时被标记损坏。
func (op *putOperation) linkUnchanged() bool {
	if op == nil || op.c == nil {
		return false
	}
	c := op.c
	if c.doneCh != op.doneCh || c.doneClosed() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeBroken || c.conn != op.conn {
		return false
	}
	return true
}

// canStartNewRequest：预算未耗尽、ctx 未取消、连接代次未关闭时才允许发出任何新
// 请求（业务写、只读 stat、换路）。预算耗尽后零新发。
func (op *putOperation) canStartNewRequest() bool {
	if op == nil || op.c == nil {
		return false
	}
	if op.ctx != nil && op.ctx.Err() != nil {
		return false
	}
	if !op.budget.valid() || op.budget.expired() {
		return false
	}
	if op.c.doneClosed() {
		return false
	}
	return true
}

// readAllowance 返回一次只读/观察请求可用的超时：阶段上限与剩余预算取较小值；
// 预算已耗尽、ctx 已取消或无效预算返回 ok=false（调用方不得发起请求）。
func (op *putOperation) readAllowance(cap time.Duration) (time.Duration, bool) {
	if !op.canStartNewRequest() {
		return 0, false
	}
	if op.approvalError() != nil {
		return 0, false
	}
	if cap <= 0 {
		cap = time.Second
	}
	if op.budget.kind == budgetDeadline {
		rem := op.budget.remaining()
		if rem <= 0 {
			return 0, false
		}
		if rem < cap {
			return rem, true
		}
	}
	return cap, true
}

// snapshotWithin 在预算/ctx 允许时执行一次有界只读目标检查；不允许时不发请求。
func (op *putOperation) snapshotWithin(cap time.Duration) (remoteSnapshot, bool) {
	allowance, ok := op.readAllowance(cap)
	if !ok {
		return remoteSnapshot{}, false
	}
	return putSnapshotRemoteHook(op.c, op.agentID, op.remote, allowance), true
}

// attemptTimeout 为旧式适配器（不接受 context/budget 的 hook）计算剩余时限：
// 有限预算传剩余量，显式不限时沿用原 timeout（0 表示不限时）。
func (op *putOperation) attemptTimeout() time.Duration {
	if op.budget.kind == budgetDeadline {
		rem := op.budget.remaining()
		if rem < 0 {
			rem = 0
		}
		return rem
	}
	return op.timeout
}

// retryBudget 把“换路前必须全部成立”的外部条件映射到真实运行上下文：
//   - Remaining：唯一换路预算；预算耗尽、ctx 取消、连接代次关闭时归零；
//   - SourceUnchanged：重新核对本地源文件大小+摘要（仅当仍可能换路时计算）；
//   - LinkUnchanged：连接实例/代次/损坏状态未变；
//   - ApprovalOK：B1 approval 重新校验通过（动作/源目标/选项/连接/epoch）。
func (op *putOperation) retryBudget(plan putPlan) retryBudget {
	b := retryBudget{Remaining: 1}
	if op.ctx != nil && op.ctx.Err() != nil {
		b.Cancelled = true
		if errors.Is(op.ctx.Err(), context.DeadlineExceeded) {
			b.BudgetExpired = true
		}
	}
	if op.budget.valid() && op.budget.kind == budgetDeadline && op.budget.expired() {
		b.BudgetExpired = true
	}
	if !op.canStartNewRequest() {
		b.Remaining = 0
	} else {
		b.SourceUnchanged = putSourceMatches(op.local, plan.sourceSize, plan.sourceSHA)
		if !op.canStartNewRequest() {
			b.Remaining = 0
		}
	}
	b.LinkUnchanged = op.linkUnchanged()
	b.ApprovalOK = op.approvalError() == nil
	return b
}

// ---------- 事实型尝试结果 ----------

type putAttemptResult struct {
	facts           attemptFacts
	errText         string
	codeHint        int
	skipObservation bool

	// 成功元数据（适配器只报告，不决定是否提交）：
	mode        string // 非空表示 P2P 成功模式（direct/udp-relay…）
	note        string
	resumedFrom int64
	compressed  bool
}

func appendDetail(base, extra string) string {
	base = strings.TrimSpace(base)
	extra = strings.TrimSpace(extra)
	if base == "" {
		return extra
	}
	if extra == "" {
		return base
	}
	return base + "; " + extra
}

func putWaitCancelled(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return ctx != nil && ctx.Err() != nil
}

// putSendFailureFacts 把一次连接级受控写入（writeTracked/sendTracked）的失败映射为
// 决策事实与退出码：预算过期 → 明确未发送的 timeout；取消 → failureCancel。
func putSendFailureFacts(err error) (putFailure, int) {
	switch {
	case errors.Is(err, errBudgetExpired):
		return failureNetwork, exitTimeout
	case errors.Is(err, context.Canceled):
		return failureCancel, exitFailed
	case errors.Is(err, context.DeadlineExceeded):
		return failureNetwork, exitTimeout
	default:
		return failureNetwork, exitFailed
	}
}

func putWaitFailure(op *putOperation, err error) putFailure {
	if putWaitCancelled(op.ctx, err) {
		return failureCancel
	}
	return failureNetwork
}

// waitResponse 是带 context 的请求回执消费者：单一消费者，先检查登记失败/满队列
// 等粘性状态，再按预算计时；ctx 取消立即返回且不再消费后续帧。等待期间不会创建
// 新请求，也不会关闭健康连接。
func (op *putOperation) waitResponse(sub *request, types ...string) (*wa.Msg, error) {
	if sub == nil {
		return nil, errors.New("missing subscription")
	}
	if !op.budget.valid() {
		return nil, errBudgetExpired
	}
	allowed := func(t string) bool {
		if len(types) == 0 {
			return true
		}
		for _, want := range types {
			if t == want {
				return true
			}
		}
		return false
	}
	var timer budgetTimer
	var dl <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	c := op.c
	for {
		m, ok, err := sub.tryRecv()
		if err != nil {
			return nil, err
		}
		if ok {
			if allowed(m.T) {
				return m, nil
			}
			continue
		}
		if op.ctx != nil {
			if cerr := op.ctx.Err(); cerr != nil {
				return nil, fmt.Errorf("put wait cancelled: %w", cerr)
			}
		}
		if op.budget.expired() {
			return nil, errTimeout
		}
		if c.doneClosed() {
			return nil, errConnClosed
		}
		changed := sub.changedChan()
		// Re-check after capturing the broadcast channel: a frame delivered
		// between tryRecv and select must not be missed.
		m, ok, err = sub.tryRecv()
		if err != nil {
			return nil, err
		}
		if ok {
			if allowed(m.T) {
				return m, nil
			}
			continue
		}
		if timer == nil && op.budget.kind == budgetDeadline {
			timer = op.budget.clock().After(op.budget.remaining())
			dl = timer.C()
		}
		select {
		case <-changed:
			// loop and drain
		case <-op.ctx.Done():
			return nil, fmt.Errorf("put wait cancelled: %w", op.ctx.Err())
		case <-c.doneCh:
			// loop: queued frames are delivered before the disconnect is reported
		case <-dl:
			return nil, errTimeout
		}
	}
}

// ---------- 唯一决策入口与结果落地 ----------

// observeTarget 做一次预算内的只读观察；预算耗尽/ctx 取消时不调用 hook、不发
// 任何 stat 请求。观察只用于区分冲突与未知，绝不生成成功结论。
func (op *putOperation) observeTarget(plan putPlan, fileSize int64, sum string) putObservation {
	if !op.canStartNewRequest() {
		return targetUnknown
	}
	return op.c.observePutTargetWithin(plan.baseline, op.agentID, op.remote, fileSize, sum, op.budget)
}

// waitPacing 是 L2 的可取消/受预算约束限速等待：等待下一分块间隔期间同时监听
// ctx 取消、连接关闭与有限预算；取消/到期立即返回（不拖完整个间隔），调用方
// 必须停止发送后续分块与 fend。
func (op *putOperation) waitPacing(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if op.ctx != nil {
		if err := op.ctx.Err(); err != nil {
			return err
		}
	}
	if !op.budget.valid() {
		return errBudgetExpired
	}
	wait := d
	if op.budget.kind == budgetDeadline {
		rem := op.budget.remaining()
		if rem <= 0 {
			return errBudgetExpired
		}
		if rem < wait {
			wait = rem
		}
	}
	timer := op.budget.clock().After(wait)
	defer timer.Stop()
	timerCh := timer.C()
	select {
	case <-timerCh:
	case <-op.ctx.Done():
		return op.ctx.Err()
	case <-op.c.doneCh:
		return errConnClosed
	}
	if wait < d {
		return errBudgetExpired
	}
	return nil
}

// evaluatePutAttempt 是生产代码中唯一调用 decidePut 的位置：
//  1. 必要时做一次预算内只读目标观察（不改变成功判定）；
//  2. 仅在仍可能换路（nextPath 非空、已证明未提交的瞬时网络原因且目标前置条件
//     仍同基线）时计算真实 retryBudget；
//  3. 调用纯函数 decidePut。
func (op *putOperation) evaluatePutAttempt(plan putPlan, facts attemptFacts, skipObservation bool) (putDecision, attemptFacts) {
	// L3: once the bound approval is no longer valid, do not issue even a
	// read-only target observation/stat; the frozen approval boundary stops here.
	approvalOK := op.approvalError() == nil
	if !skipObservation && approvalOK && facts.observation == targetUnknown && !facts.explicitConflict && !facts.commitImpossible &&
		(facts.receipt == receiptNone || facts.receipt == receiptRejected) && facts.failure == failureNetwork {
		facts.observation = op.observeTarget(plan, plan.sourceSize, plan.sourceSHA)
	}
	// L1: explicit runtime classification for timeout/cancel (never parsed from
	// decision reason text). Budget-expired/cancelled states also gate retries
	// for possibly-dispatched attempts whose outcome remains unknown.
	retry := retryBudget{}
	if op.ctx != nil && op.ctx.Err() != nil {
		retry.Cancelled = true
		if errors.Is(op.ctx.Err(), context.DeadlineExceeded) {
			retry.BudgetExpired = true
		}
	}
	if op.budget.valid() && op.budget.kind == budgetDeadline && op.budget.expired() {
		retry.BudgetExpired = true
	}
	if plan.nextPath != "" && facts.failure == failureNetwork && !facts.explicitConflict &&
		facts.receipt != receiptContradictory {
		rb := op.retryBudget(plan)
		rb.BudgetExpired = rb.BudgetExpired || retry.BudgetExpired
		rb.Cancelled = rb.Cancelled || retry.Cancelled
		retry = rb
	}
	return decidePut(plan, facts, retry), facts
}

// applyAttemptResult 把唯一决策落到 fileOut 与退出码；不创建任何新尝试。
func (op *putOperation) applyAttemptResult(res *fileOut, plan putPlan, att putAttemptResult, facts attemptFacts, dec putDecision, prog *progressPrinter) (*fileOut, int) {
	if res == nil {
		res = &fileOut{Agent: op.agentID, Remote: op.remote, Local: op.local, Size: plan.sourceSize, SHA256: plan.sourceSHA}
	}
	if dec.conclusion == putResultCommitted {
		if prog != nil {
			prog.finish()
		}
		res.OK = true
		res.Result = putResultCommitted
		res.Error = ""
		res.Size = plan.sourceSize
		res.SHA256 = plan.sourceSHA
		if att.mode != "" {
			// P2P 成功：模式/注记来自适配器事实。
			res.Mode = att.mode
			res.Direct = att.mode == "direct"
			res.P2PNote = att.note
			res.ResumedFrom = att.resumedFrom
			res.Compressed = att.compressed
		} else {
			if res.Mode == "" {
				res.Mode = "wss-relay"
			}
			if att.note != "" {
				res.P2PNote = appendP2PNote(res.P2PNote, att.note)
			}
		}
		res.ElapsedMs = time.Since(op.start).Milliseconds()
		return res, exitOK
	}

	detail := att.errText
	code := att.codeHint
	if dec.conclusion != putResultConflict {
		// L1: use the explicit decision classification, never reason strings.
		switch {
		case dec.Timeout:
			detail = appendDetail(detail, "wait budget exhausted; no further attempt could be dispatched")
			code = exitTimeout
		case dec.Cancelled:
			detail = appendDetail(detail, "operation cancelled; no further attempt was dispatched")
			if code == exitOK || code == 0 {
				code = exitFailed
			}
		}
	}
	if code == exitOK {
		code = exitFailed
	}
	return applyPutFailure(res, op.start, dec, detail, code)
}

// noAttemptResult 是“已决定派发但预算/ctx 已不允许新请求”时的事实：明确未发送，
// 不产生任何业务帧，仍由 decidePut 结算。
func (op *putOperation) noAttemptResult() putAttemptResult {
	failure := failureNetwork
	code := exitTimeout
	text := "timeout after " + op.budget.total.String() + " before the put request could be sent; request not sent and no data was written"
	if op.ctx != nil && op.ctx.Err() != nil {
		failure = failureCancel
		code = exitFailed
		if errors.Is(op.ctx.Err(), context.DeadlineExceeded) {
			code = exitTimeout
		}
		text = "put cancelled before any request was sent; request not sent and no data was written"
	} else if op.c != nil && op.c.doneClosed() && op.budget.valid() && !op.budget.expired() {
		failure = failureNetwork
		code = exitFailed
		text = "put not sent: connection closed before any request could be sent; request not sent and no data was written"
	}
	if !op.budget.valid() {
		failure = failureNetwork
		code = exitTimeout
		text = "put not sent: wait budget is invalid/expired; request not sent and no data was written"
	}
	return putAttemptResult{
		facts: attemptFacts{
			delivery: deliveryNotSent, receipt: receiptNone, writer: writerNotStarted, failure: failure,
		},
		errText: text, codeHint: code, skipObservation: true,
	}
}

// finishWithoutAttempt 用于“本应有下一次尝试但预算/ctx/连接已不允许”的路径：
// 只做一次纯决策结算，不开始任何新请求。
func (op *putOperation) finishWithoutAttempt(plan putPlan, res *fileOut) (*fileOut, int) {
	if bad, code := op.approvalFailure(res); bad != nil {
		return bad, code
	}
	plan.nextPath = ""
	att := op.noAttemptResult()
	dec, facts := op.evaluatePutAttempt(plan, att.facts, att.skipObservation)
	return op.applyAttemptResult(res, plan, att, facts, dec, nil)
}

// ---------- P2P 适配器（一次业务尝试，仅报事实） ----------

func (op *putOperation) runP2PPutAttempt(plan putPlan, offset int64, gz bool) putAttemptResult {
	prog := newProgress("put "+baseName(op.local), plan.sourceSize-offset, op.opts.Progress)
	t := op.attemptTimeout()
	var pr p2pRes
	var perr error
	if op.opts.Path.isZero() {
		if putP2PHookIsDefault(putP2PFileHook, defaultPutP2PFileHook) {
			// Production path: pass the operation's exact shared budget/context.
			pr, perr = op.c.p2pPutBound(op.ctx, op.budget, op.agentID, op.remote, op.local, offset, gz, t, prog, pathPolicy{}, &plan, op.guardDispatch)
		} else {
			pr, perr = putP2PFileHook(op.c, op.agentID, op.remote, op.local, offset, gz, t, prog)
		}
	} else if putP2PPolicyHookIsDefault(putP2PPolicyFileHook, defaultPutP2PPolicyFileHook) {
		pr, perr = op.c.p2pPutBound(op.ctx, op.budget, op.agentID, op.remote, op.local, offset, gz, t, prog, op.opts.Path, &plan, op.guardDispatch)
	} else {
		pr, perr = putP2PPolicyFileHook(op.c, op.agentID, op.remote, op.local, offset, gz, t, prog, op.opts.Path)
	}
	prog.finish()
	if perr == nil {
		facts := attemptFacts{delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped, failure: failureNone}
		// 适配器只在 done 的大小与全量摘要均匹配本地源时返回成功；编排器再核对一次。
		if pr.Size != plan.sourceSize || pr.SHA256 == "" || !strings.EqualFold(pr.SHA256, plan.sourceSHA) {
			facts = attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity}
		}
		return putAttemptResult{
			facts: facts, mode: pr.Mode, note: pr.Note, resumedFrom: offset, compressed: gz,
			skipObservation: true,
		}
	}
	facts := p2pPutAttemptFacts(perr)
	observe := !facts.explicitConflict && facts.receipt != receiptContradictory &&
		(facts.failure == failureNetwork || facts.delivery == deliveryUncertain || facts.writer == writerMaybeActive)
	return putAttemptResult{
		facts: facts, errText: perr.Error(), codeHint: exitFailed, skipObservation: !observe,
	}
}

// ---------- WSS 适配器（一次尝试；只报事实，不调用 decidePut） ----------

// runWSSPutAttempt 执行且仅执行一次 WSS 写入尝试，并回报事实。它不会重试/换路，
// 也不会自行结算成功或失败。
//   - fack/fend 的否定状态、长度/摘要不一致都是明确失败/矛盾证据；
//   - fend 无肯定回执（超时/断线/发送失败）只报 receiptNone + writerMaybeActive，
//     绝不靠后续 stat 生成成功；
//   - 唯一例外：肯定 fend 回执（OK=true、长度匹配）但旧端缺 SHA256 时，做一次
//     预算内的同目标只读长度+摘要核对，只把核对结果作为回执事实上报。
func (c *ctl) runWSSPutAttempt(op *putOperation, plan putPlan, res *fileOut, prog *progressPrinter) putAttemptResult {
	id := c.nextRequestID("p")
	// One explicit subscription spans put -> fack -> fchunk* -> fend: no
	// re-subscription between phases and no lazy mailbox.
	sub, oerr := c.openRequest(id, op.agentID, "fack", "fend", "err")
	if oerr != nil {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliveryNotSent, receipt: receiptNone, writer: writerNotStarted, failure: failureNetwork},
			errText:  "open put request: " + oerr.Error(),
			codeHint: exitFailed, skipObservation: true,
		}
	}
	defer sub.release()

	if d, serr := c.writeGuarded(op.ctx, op.budget, buildPutRequest(op.agentID, id, op.remote, plan.sourceSize, plan.sourceSHA, op.opts.Resume), op.guardDispatch); serr != nil {
		if d == writeNotSent {
			f, code := putSendFailureFacts(serr)
			text := "send put: " + serr.Error() + "; the put request was not sent and no data was written"
			if errors.Is(serr, errBudgetExpired) {
				text = "timeout after " + op.budget.total.String() + " before the put request could be sent; request not sent and no data was written"
				f, code = failureNetwork, exitTimeout
			}
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliveryNotSent, receipt: receiptNone, writer: writerNotStarted, failure: f},
				errText:  text,
				codeHint: code, skipObservation: true,
			}
		}
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliveryUncertain, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork},
			errText:  "send put: " + serr.Error() + "; the request may or may not have reached the node",
			codeHint: exitFailed,
		}
	}
	m, err := op.waitResponse(sub, "fack", "err")
	if err != nil {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: putWaitFailure(op, err)},
			errText:  "put fack: " + err.Error(),
			codeHint: errCode(err),
		}
	}
	if m == nil {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerMaybeActive, failure: failureProtocol},
			errText:  "missing fack response",
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if m.T == "err" {
		// No chunk/fend was sent yet: whether err came from the node or the hub
		// route layer, no receiver write was started.
		kind := classifyWSSErrText(m.Msg)
		facts := attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: kind}
		if kind == failureConflict {
			facts.explicitConflict = true
		}
		return putAttemptResult{facts: facts, errText: "remote rejected put: " + m.Msg, codeHint: exitFailed, skipObservation: true}
	}
	if m.T != "fack" || (m.ID != "" && m.ID != id) {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerMaybeActive, failure: failureProtocol},
			errText:  "unexpected fack phase response: type=" + m.T,
			codeHint: exitFailed, skipObservation: true,
		}
	}
	off, perr := planWSSPut(op.local, plan.sourceSize, op.opts.Resume, m)
	if perr != nil {
		if !m.OK {
			kind := classifyWSSErrText(perr.Error())
			facts := attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: kind}
			if kind == failureConflict {
				facts.explicitConflict = true
			}
			return putAttemptResult{facts: facts, errText: perr.Error(), codeHint: exitFailed, skipObservation: true}
		}
		// fack accepted and the node has an upload session, but no data/fend will
		// ever be sent: by protocol the node cannot commit this attempt.
		kind := failureProtocol
		if strings.Contains(perr.Error(), "mismatch") {
			kind = failureIntegrity
		}
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: kind, commitImpossible: true},
			errText:  perr.Error() + "; no data was sent; the remote upload session may remain until its idle timeout",
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if res != nil {
		res.ResumedFrom = off
	}
	lf, oerr := os.Open(op.local)
	if oerr != nil {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureLocal, commitImpossible: true},
			errText:  "open local: " + oerr.Error() + "; the remote upload session may remain active",
			codeHint: exitFailed, skipObservation: true,
		}
	}
	defer func() { _ = lf.Close() }()
	if off > 0 {
		if _, serr := lf.Seek(off, io.SeekStart); serr != nil {
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureLocal, commitImpossible: true},
				errText:  "seek local: " + serr.Error() + "; the remote upload session may remain active",
				codeHint: exitFailed, skipObservation: true,
			}
		}
	}
	wantSend := plan.sourceSize - off
	if wantSend < 0 {
		wantSend = 0
	}
	const chunk = 36 * 1024
	buf := make([]byte, chunk)
	sent := int64(0)
	sendStart := time.Now()
	for sent < wantSend {
		toRead := int64(chunk)
		if rem := wantSend - sent; rem < toRead {
			toRead = rem
		}
		n, rerr := lf.Read(buf[:toRead])
		if n > 0 {
			if d, serr := c.sendTracked(op.ctx, op.budget, &wa.Msg{T: "fchunk", Agent: op.agentID, ID: id, D: base64.StdEncoding.EncodeToString(buf[:n])}); serr != nil {
				if d == writeNotSent {
					f, code := putSendFailureFacts(serr)
					text := "send fchunk: " + serr.Error() + "; chunk was not sent; upload result unknown (prior data may have been received)"
					if errors.Is(serr, errBudgetExpired) {
						text = "timeout after " + op.budget.total.String() + " before the fchunk could be sent; chunk not sent and upload result unknown (prior data may have been received)"
						f, code = failureNetwork, exitTimeout
					}
					return putAttemptResult{
						facts:    attemptFacts{delivery: deliveryNotSent, receipt: receiptNone, writer: writerMaybeActive, failure: f},
						errText:  text,
						codeHint: code, skipObservation: true,
					}
				}
				return putAttemptResult{
					facts:    attemptFacts{delivery: deliveryUncertain, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork},
					errText:  "send fchunk: " + serr.Error() + "; upload result unknown (data may have been received)",
					codeHint: exitFailed,
				}
			}
			sent += int64(n)
			if prog != nil {
				prog.update(sent)
			}
			if op.rate > 0 {
				want := time.Duration(float64(sent) / float64(op.rate) * float64(time.Second))
				if d := want - time.Since(sendStart); d > 0 {
					if perr := op.waitPacing(d); perr != nil {
						fail := failureNetwork
						code := exitFailed
						text := "rate-limit wait ended before the next chunk could be sent; no end frame was sent"
						switch {
						case errors.Is(perr, context.Canceled):
							fail, code = failureCancel, exitFailed
							text = "transfer cancelled while rate-limiting chunks; no further chunk or end frame was sent"
						case errors.Is(perr, context.DeadlineExceeded):
							fail, code = failureNetwork, exitTimeout
							text = "timeout while rate-limiting chunks; no further chunk or end frame was sent"
						case errors.Is(perr, errBudgetExpired):
							fail, code = failureNetwork, exitTimeout
							text = "timeout after " + op.budget.total.String() + " while rate-limiting chunks; no further chunk or end frame was sent"
						case errors.Is(perr, errConnClosed):
							fail, code = failureNetwork, exitFailed
							text = "connection closed while rate-limiting chunks; no further chunk or end frame was sent"
						}
						return putAttemptResult{
							facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: fail, commitImpossible: true},
							errText:  text,
							codeHint: code, skipObservation: true,
						}
					}
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF && sent == wantSend {
				break
			}
			if rerr == io.EOF {
				rerr = io.ErrUnexpectedEOF
			}
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureLocal, commitImpossible: true},
				errText:  "read local: " + rerr.Error() + "; no end frame was sent (upload session may remain active until its idle timeout)",
				codeHint: exitFailed, skipObservation: true,
			}
		}
	}
	if sent != wantSend {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureLocal, commitImpossible: true},
			errText:  fmt.Sprintf("local file changed during upload: read %d of %d bytes; no end frame was sent", sent, wantSend),
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if d, serr := c.sendTracked(op.ctx, op.budget, buildPutFend(op.agentID, id, plan.sourceSize, plan.sourceSHA)); serr != nil {
		if d == writeNotSent {
			f, code := putSendFailureFacts(serr)
			text := "send fend: " + serr.Error() + "; fend was not sent; upload result unknown"
			if errors.Is(serr, errBudgetExpired) {
				text = "timeout after " + op.budget.total.String() + " before the fend could be sent; fend not sent and upload result unknown"
				f, code = failureNetwork, exitTimeout
			}
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliveryNotSent, receipt: receiptNone, writer: writerMaybeActive, failure: f},
				errText:  text,
				codeHint: code, skipObservation: true,
			}
		}
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliveryUncertain, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork},
			errText:  "send fend: " + serr.Error() + "; upload result unknown",
			codeHint: exitFailed,
		}
	}
	m, err = op.waitResponse(sub, "fend", "err")
	if err != nil {
		// No positive receipt: unknown; stat can never replace a lost fend receipt.
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: putWaitFailure(op, err)},
			errText:  "upload result unknown: no positive fend receipt (" + err.Error() + "); stat is not accepted in place of a receipt",
			codeHint: exitFailed,
		}
	}
	if m == nil {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerMaybeActive, failure: failureProtocol},
			errText:  "missing fend response",
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if m.T == "err" {
		if isHubRouteError(m.Msg) {
			// Hub route error after fend was sent: earlier fchunk/fend may have
			// reached the node; this is not an explicit "not committed" receipt.
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: failureNetwork},
				errText:  "hub route error after fend was sent: " + m.Msg + "; upload result unknown",
				codeHint: exitFailed,
			}
		}
		kind := classifyWSSErrText(m.Msg)
		if strings.Contains(strings.ToLower(m.Msg), "target state unknown") || strings.Contains(m.Msg, wa.CommitUnknownCode) || kind == failureProtocol || kind == failureNetwork {
			return putAttemptResult{facts: attemptFacts{delivery: deliverySent, receipt: receiptNone, writer: writerMaybeActive, failure: kind}, errText: "upload result unknown: " + m.Msg, codeHint: exitFailed, skipObservation: true}
		}
		facts := attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: kind}
		if kind == failureConflict {
			facts.explicitConflict = true
		}
		return putAttemptResult{facts: facts, errText: "remote rejected fend: " + m.Msg, codeHint: exitFailed, skipObservation: true}
	}
	if m.T != "fend" || (m.ID != "" && m.ID != id) {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerMaybeActive, failure: failureProtocol},
			errText:  "unexpected fend phase response: type=" + m.T,
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if !m.OK {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptRejected, writer: writerStopped, failure: failureProtocol},
			errText:  "remote reported fend OK=false",
			codeHint: exitFailed, skipObservation: true,
		}
	}
	if m.Size != plan.sourceSize {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity},
			errText:  fmt.Sprintf("upload size mismatch: expected %d, remote reported %d; stat cannot override a conflicting receipt", plan.sourceSize, m.Size),
			codeHint: exitFailed, skipObservation: true,
		}
	}
	endSum := strings.ToLower(strings.TrimSpace(m.SHA256))
	if endSum != "" {
		if !strings.EqualFold(endSum, plan.sourceSHA) {
			return putAttemptResult{
				facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity},
				errText:  fmt.Sprintf("upload sha256 mismatch: local=%s remote=%s; stat cannot override a conflicting receipt", plan.sourceSHA, endSum),
				codeHint: exitFailed, skipObservation: true,
			}
		}
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped, failure: failureNone},
			codeHint: exitOK, skipObservation: true,
		}
	}
	// 唯一兼容分支：匹配的肯定 fend 回执（OK=true 且长度一致）但旧端缺摘要。
	// 只做一次预算内的同目标只读长度+摘要核对；预算耗尽/取消时不发新 stat。
	post, ran := op.snapshotWithin(10 * time.Second)
	if !ran {
		code := exitFailed
		if op.budget.valid() && op.budget.expired() {
			code = exitTimeout
		}
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity},
			errText:  "positive fend receipt omitted sha256 and legacy read-only verification could not run before the wait budget expired or cancellation; upload result unknown",
			codeHint: code, skipObservation: true,
		}
	}
	if post.Known && post.Exists && !post.Dir && post.Size == plan.sourceSize &&
		post.SHA256 != "" && strings.EqualFold(post.SHA256, plan.sourceSHA) {
		return putAttemptResult{
			facts:    attemptFacts{delivery: deliverySent, receipt: receiptCommitted, writer: writerStopped, failure: failureNone},
			note:     "legacy node fend lacked sha256; length and sha256 verified by one read-only stat of the same target",
			codeHint: exitOK, skipObservation: true,
		}
	}
	return putAttemptResult{
		facts:    attemptFacts{delivery: deliverySent, receipt: receiptContradictory, writer: writerStopped, failure: failureIntegrity},
		errText:  "remote did not report upload sha256 and legacy read-only verification did not confirm size+sha256",
		codeHint: exitFailed, skipObservation: true,
	}
}

// ---------- 编排器：唯一创建下一次业务尝试的地方 ----------

// dispatchWSS 创建“唯一的 WSS 尝试”。default putWSSHook 会经 plan.run 复用同一
// op（同一预算/取消/批准/连接绑定）；测试注入的假 hook 仍按既有签名接管。
func (op *putOperation) dispatchWSS(plan putPlan, res *fileOut) (*fileOut, int) {
	plan.nextPath = ""
	plan.run = op
	if plan.tried == nil {
		plan.tried = map[writePath]bool{}
	}
	plan.tried[writePathWSS] = true
	if res == nil {
		res = &fileOut{Agent: op.agentID, Remote: op.remote, Local: op.local, Size: plan.sourceSize, SHA256: plan.sourceSHA}
	}
	res.Mode = "wss-relay"
	res.Result = ""
	return putWSSHook(op.c, op.agentID, op.local, op.remote, plan.sourceSize, plan.sourceSHA, op.rate, op.timeout, op.opts, res, plan)
}

// executePut 是唯一的换路决策/派发点：
//   - p2pFirst（策略允许且未限速/未跳过）时执行一次 P2P 尝试；
//   - decidePut 返回 nextPath=WSS 且预算未耗尽、ctx 未取消、连接/批准仍有效时，
//     才创建唯一一次 WSS 尝试；否则不发送任何第二业务请求；
//   - 其余情况（未派发、已 committed、unknown、conflict、非瞬时失败）不再派发。
func (op *putOperation) executePut(plan putPlan, res *fileOut, p2pFirst bool, offset int64, gz bool) (*fileOut, int) {
	if plan.tried == nil {
		plan.tried = map[writePath]bool{}
	}
	if p2pFirst {
		plan.nextPath = writePathWSS
		plan.tried[writePathP2P] = true
		if !op.canStartNewRequest() {
			return op.finishWithoutAttempt(plan, res)
		}
		if bad, code := op.approvalFailure(res); bad != nil {
			return bad, code
		}
		att := op.runP2PPutAttempt(plan, offset, gz)
		dec, facts := op.evaluatePutAttempt(plan, att.facts, att.skipObservation)
		att.facts = facts
		if dec.conclusion != putResultCommitted && dec.nextPath == writePathWSS {
			// 唯一一次换路。派发前再次核对预算/取消/连接/批准（decidePut 计算与
			// 实际派发之间不得因过期或换代而写出新的业务请求）。
			var blockDetail string
			blockCode := exitFailed
			switch {
			case op.ctx != nil && op.ctx.Err() != nil:
				blockDetail = "operation cancelled before the alternate path could be dispatched"
				blockCode = exitFailed
				if errors.Is(op.ctx.Err(), context.DeadlineExceeded) {
					blockCode = exitTimeout
				}
			case !op.canStartNewRequest():
				blockDetail = "wait budget exhausted before the alternate path could be dispatched"
				blockCode = exitTimeout
			case !op.linkUnchanged():
				blockDetail = "connection instance/generation changed before the alternate path could be dispatched"
			case op.approvalError() != nil:
				blockDetail = "approval invalidated before the alternate path could be dispatched: " + op.approvalError().Error()
			}
			if blockDetail == "" {
				plan.tried[writePathWSS] = true
				plan.nextPath = ""
				return op.dispatchWSS(plan, res)
			}
			return applyPutFailure(res, op.start, dec, appendDetail(att.errText, blockDetail+"; no second attempt was sent"), blockCode)
		}
		return op.applyAttemptResult(res, plan, att, facts, dec, nil)
	}
	if !op.canStartNewRequest() {
		return op.finishWithoutAttempt(plan, res)
	}
	if bad, code := op.approvalFailure(res); bad != nil {
		return bad, code
	}
	plan.nextPath = ""
	plan.tried[writePathWSS] = true
	return op.dispatchWSS(plan, res)
}

// putJSON 上传文件（唯一编排入口）。opts.Resume 时按远端前缀摘要续写；成功以
// 远端确认的长度+摘要为准。可选的 putOption 绑定 ctx/预算/B1 approval；未提供时
// 自动创建操作内 approval 并从 timeout 构造一个跨阶段共享的预算。
func (c *ctl) putJSON(agentID, local, remote string, rate int, timeout time.Duration, opts xferOpts, extra ...putOption) (*fileOut, int) {
	op, oerr := c.newPutOperation(agentID, local, remote, rate, timeout, opts, extra...)
	if oerr != nil {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "put operation: " + oerr.Error() + "; nothing was sent", Result: putResultNotCommitted}, exitFailed
	}
	if aerr := op.approvalError(); aerr != nil {
		code := exitFailed
		if op.approvalExplicit {
			code = exitDenied
		}
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "put approval invalid: " + aerr.Error() + "; nothing was sent", Result: putResultNotCommitted}, code
	}

	fi, err := os.Stat(local)
	if err != nil || fi.IsDir() {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "read local: not a regular file", Result: putResultNotCommitted}, exitFailed
	}
	fileSize := fi.Size()
	sum, herr := sha256File(local)
	if herr != nil {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "read local: " + herr.Error(), Result: putResultNotCommitted}, exitFailed
	}
	res := &fileOut{Agent: agentID, Remote: remote, Local: local, Size: fileSize, SHA256: sum}
	plan := putPlan{sourceSize: fileSize, sourceSHA: sum, tried: map[writePath]bool{}}

	// Any operation that cannot start a new request after local preparation must
	// not dispatch: no baseline stat, no P2P, no WSS, no observe.
	if !op.canStartNewRequest() {
		return op.finishWithoutAttempt(plan, res)
	}
	if bad, code := op.approvalFailure(res); bad != nil {
		return bad, code
	}

	// --skip-existing：远端同大小（可选校验 sha256）则跳过（有界只读请求）。
	if opts.SkipExisting && !opts.Overwrite {
		if allowance, ok := op.readAllowance(30 * time.Second); ok {
			st, code := c.statPath(agentID, remote, opts.Checksum, allowance)
			if bad, badCode := op.approvalFailure(res); bad != nil {
				return bad, badCode
			}
			if code == exitOK && !st.Dir && st.Size == fileSize {
				if !opts.Checksum || strings.EqualFold(st.SHA256, sum) {
					res.OK, res.Skipped = true, true
					res.ElapsedMs = time.Since(op.start).Milliseconds()
					return res, exitOK
				}
			}
		}
		if !op.canStartNewRequest() {
			return op.finishWithoutAttempt(plan, res)
		}
	}

	p2pFirst := opts.Path.p2pAllowed() && rate == 0
	offset := int64(0)
	skipP2P := false
	haveBaseline := false
	if p2pFirst {
		if bad, code := op.approvalFailure(res); bad != nil {
			return bad, code
		}
		baseline, ok := op.snapshotWithin(30 * time.Second)
		if !ok {
			return op.finishWithoutAttempt(plan, res)
		}
		plan.baseline = baseline
		haveBaseline = true
		if opts.Resume {
			switch {
			case baseline.Known && baseline.Exists && baseline.Dir:
				res.Error = "remote target is a directory; refusing to upload"
				res.Result = putResultConflict
				res.ElapsedMs = time.Since(op.start).Milliseconds()
				return res, exitFailed
			case baseline.Known && baseline.Exists:
				if baseline.Size > fileSize {
					res.Error = fmt.Sprintf("remote is %d bytes, larger than local %d; not resuming", baseline.Size, fileSize)
					res.Result = putResultNotCommitted
					res.ElapsedMs = time.Since(op.start).Milliseconds()
					return res, exitFailed
				}
				if baseline.Size == fileSize {
					if baseline.SHA256 != "" && strings.EqualFold(baseline.SHA256, sum) {
						res.OK, res.Skipped = true, true
						res.ElapsedMs = time.Since(op.start).Milliseconds()
						return res, exitOK
					}
					res.Error = "remote file has same size but different content; use --overwrite"
					res.Result = putResultNotCommitted
					res.ElapsedMs = time.Since(op.start).Milliseconds()
					return res, exitFailed
				}
				offset = baseline.Size
			case baseline.Known && !baseline.Exists:
				offset = 0
			default:
				// 无法确定远端状态时不执行 P2P 续传（避免 offset=0 覆盖），交给 WSS 由节点判定。
				skipP2P = true
				res.P2PNote = "p2p resume skipped: remote state unknown; using wss-relay"
			}
		}
	}

	gz := opts.Compress && offset == 0
	if p2pFirst && !skipP2P {
		return op.executePut(plan, res, true, offset, gz)
	}

	switch {
	case !opts.Path.p2pAllowed():
		res.P2PNote = appendP2PNote(res.P2PNote, "path policy: --relay uses wss-relay only (no UDP/STUN/reuse)")
	case rate != 0 && opts.Path.URelayOnly:
		res.P2PNote = appendP2PNote(res.P2PNote, "rate-limited transfer uses wss-relay; --urelay skipped")
	case rate != 0:
		res.P2PNote = appendP2PNote(res.P2PNote, "rate-limited transfer uses wss-relay")
	}

	// WSS-only / WSS 首次派发：仍需先取得（预算内的）目标基线；预算耗尽则不派发。
	if !haveBaseline {
		if bad, code := op.approvalFailure(res); bad != nil {
			return bad, code
		}
		baseline, ok := op.snapshotWithin(30 * time.Second)
		if !ok {
			return op.finishWithoutAttempt(plan, res)
		}
		plan.baseline = baseline
	}
	return op.executePut(plan, res, false, 0, gz)
}

// putWSS 是 WSS-only 的直接入口（B2/B3 测试与旧调用者）。它只执行一次 WSS 尝试，
// 由同一 evaluatePutAttempt 结算；plan.nextPath 恒为空，因此绝不创建下一次尝试。
// 当 putJSON 经 plan.run 共享操作上下文时复用其预算/取消/批准/连接代次。
func (c *ctl) putWSS(agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan, extra ...putOption) (*fileOut, int) {
	op := plan.run
	if op == nil {
		var oerr error
		op, oerr = c.newPutOperation(agentID, local, remote, rate, timeout, opts, extra...)
		if oerr != nil {
			if res == nil {
				res = &fileOut{Agent: agentID, Remote: remote, Local: local, Size: fileSize, SHA256: sum}
			}
			return applyPutFailure(res, time.Now(), putDecision{conclusion: putResultNotCommitted, reason: "put operation setup failed"}, oerr.Error(), exitFailed)
		}
		if plan.sourceSize == 0 && plan.sourceSHA == "" {
			plan.sourceSize, plan.sourceSHA = fileSize, sum
		}
	}
	if res == nil {
		res = &fileOut{Agent: agentID, Remote: remote, Local: local, Size: fileSize, SHA256: sum}
	}
	if aerr := op.approvalError(); aerr != nil {
		code := exitFailed
		if op.approvalExplicit {
			code = exitDenied
		}
		return applyPutFailure(res, op.start, putDecision{conclusion: putResultNotCommitted, reason: "approval invalid"}, aerr.Error()+"; nothing was sent", code)
	}
	res.Mode = "wss-relay"
	wssPlan := plan
	wssPlan.nextPath = ""
	wssPlan.run = op
	if wssPlan.sourceSize == 0 && wssPlan.sourceSHA == "" {
		wssPlan.sourceSize, wssPlan.sourceSHA = fileSize, sum
	}
	if wssPlan.tried == nil {
		wssPlan.tried = map[writePath]bool{}
	}
	wssPlan.tried[writePathWSS] = true
	prog := newProgress("put "+baseName(local), fileSize, opts.Progress)
	att := c.runWSSPutAttempt(op, wssPlan, res, prog)
	dec, facts := op.evaluatePutAttempt(wssPlan, att.facts, att.skipObservation)
	att.facts = facts
	return op.applyAttemptResult(res, wssPlan, att, facts, dec, prog)
}
