package main

import "strings"

// 本文件是 REFACTOR-N1.1 §6.1 的单一写入判定层：适配器（WSS/P2P）只上报
// “发送事实 / 回执类型 / 写者状态 / 失败类别 / 目标观察”，由纯函数 decidePut
// 统一得出提交结论与下一步动作。所有枚举零值都表示“缺少证据”，不得默认成功
// 或默认回退。B5 将在此基础上接入统一 Operation/Transfer 编排。

// putResult 是一次 put 的对外提交结论，值与 fileOut.Result 的兼容字段一致。
type putResult string

const (
	putResultCommitted    putResult = "committed"
	putResultNotCommitted putResult = "not-committed"
	putResultUnknown      putResult = "unknown"
	putResultConflict     putResult = "conflict"
)

// writePath 标识一条写入路径。
type writePath string

const (
	writePathP2P writePath = "p2p"
	writePathWSS writePath = "wss-relay"
)

// putDelivery 描述本次写入是否真的进入了写调用。
type putDelivery uint8

const (
	deliveryUnknown   putDelivery = iota // 缺少证据
	deliveryNotSent                      // 确定没有进入写调用、未写出任何字节
	deliveryUncertain                    // 进入了写调用但写调用失败，可能已局部写出
	deliverySent                         // 写调用成功返回
)

// putReceipt 描述与本次尝试匹配的终态回执类型。
type putReceipt uint8

const (
	receiptNone          putReceipt = iota // 缺少回执
	receiptCommitted                       // 匹配的肯定终态（归属、阶段、大小、摘要均通过）
	receiptRejected                        // 接收方明确拒绝/未提交
	receiptContradictory                   // 回执归属/阶段/内容不一致，或完成证据互相矛盾
)

// putWriter 描述远端写者是否可能仍然活动。
type putWriter uint8

const (
	writerUnknown     putWriter = iota // 缺少证据
	writerNotStarted                   // 写者尚未开始（确定未派发）
	writerStopped                      // 写者已停止（明确拒绝/已结束）
	writerMaybeActive                  // 写者可能仍活动
)

// putFailure 是失败类别。零值 failureNone 表示没有失败证据。
type putFailure uint8

const (
	failureNone putFailure = iota
	failureNetwork
	failureIntegrity
	failurePermission
	failureIdentity
	failureCertificate
	failureProtocol
	failureLocal
	failureCancel
	failureConflict
)

// putObservation 是写入前基线之后的一次只读目标观察结论。
type putObservation uint8

const (
	targetUnknown      putObservation = iota // 缺少观察/无法比较（零值）
	targetSameBaseline                       // 与写入前基线一致（包含两边都不存在）
	targetExpected                           // 等于本次期望的大小+摘要
	targetChanged                            // 相对基线发生非预期变化（含原存在现消失）
)

// attemptFacts 是适配器上报的一次写入尝试事实。
type attemptFacts struct {
	delivery    putDelivery
	receipt     putReceipt
	writer      putWriter
	failure     putFailure
	observation putObservation
	// explicitConflict 表示接收方明确报告目标冲突（target-changed 等）。
	// 它优先于事后内容匹配：即使目标现在等于期望内容也不得抹掉冲突。
	explicitConflict bool
	// commitImpossible 表示适配器能证明本次尝试按协议不可能提交：例如 WSS 在
	// 发送结束帧（fend）之前已停止且确定不会再发送，而节点只在收到 fend 后才
	// 原子提交。远端暂存会话可能仍存活到闲置回收，但不能据此声称已提交或
	// 像“回执丢失”那样按可能已提交处理。它不等于“写者已停止”的通用证据。
	commitImpossible bool
}

// putPlan 是编排器在第一次写入派发前绑定的计划：源版本、目标基线与可用路径。
type putPlan struct {
	sourceSize int64
	sourceSHA  string
	baseline   remoteSnapshot
	// nextPath 是策略允许的下一路径；空表示没有可换的路径（如 WSS 最后路径）。
	nextPath writePath
	// tried 记录已经派发过的路径；同一路径绝不重复派发。
	tried map[writePath]bool
	// run 是本次操作绑定的运行上下文（预算/取消/批准/连接代次）。decidePut 是
	// 纯函数，不读取该字段（保留零值可测）；仅 WSS 适配器经共享 plan 复用同一预算。
	run *putOperation
}

// retryBudget 汇总换路前必须全部成立的外部条件；零值不允许换路。
type retryBudget struct {
	Remaining       int  // 剩余允许的换路派发次数（0=不允许）
	SourceUnchanged bool // 源文件大小+摘要仍等于 plan 绑定值
	LinkUnchanged   bool // 连接/代际仍可用（B5 绑定批准对象）
	ApprovalOK      bool // 原批准与可见范围策略仍允许下一路径
	// BudgetExpired / Cancelled 是显式运行分类（不靠 reason 文案推断）：
	// 有限操作预算已耗尽 / 操作 ctx 已取消。decidePut 据此设置
	// putDecision.Timeout / Cancelled，退出码由调用方按字段决定。
	BudgetExpired bool
	Cancelled     bool
}

// putDecision 是唯一决策结果：提交结论 + 是否允许换到 plan.nextPath。
type putDecision struct {
	conclusion putResult
	nextPath   writePath // 非空时表示允许唯一一次换到该路径
	reason     string
	// Timeout / Cancelled 是显式停止分类：对应操作预算耗尽或 ctx 取消阻止了
	// 继续等待/换路。调用方不得解析 reason 字符串来决定退出码；提交/冲突结论
	// 始终不带这两个标记。
	Timeout   bool
	Cancelled bool
}

// failureLabel 返回失败类别的稳定英文标签，用于错误说明。
func failureLabel(f putFailure) string {
	switch f {
	case failureNetwork:
		return "network"
	case failureIntegrity:
		return "integrity"
	case failurePermission:
		return "permission"
	case failureIdentity:
		return "identity"
	case failureCertificate:
		return "certificate"
	case failureProtocol:
		return "protocol"
	case failureLocal:
		return "local-read"
	case failureCancel:
		return "cancel"
	case failureConflict:
		return "conflict"
	default:
		return "none"
	}
}

// classifyPutObservation 用写入前基线、失败后的只读观察与期望内容，得出
// “同基线 / 同期望 / 非预期变化 / 未知”。它不判断是否提交，只描述目标状态。
func classifyPutObservation(baseline, post remoteSnapshot, wantSize int64, wantSHA string) putObservation {
	if !baseline.Known || !post.Known {
		return targetUnknown
	}
	if baseline.Dir || post.Dir {
		// 目录不能作为普通文件写入目标：按非预期目标状态处理。
		return targetChanged
	}
	if !baseline.Exists && !post.Exists {
		return targetSameBaseline
	}
	if baseline.Exists && post.Exists && baseline.SHA256 != "" && post.SHA256 != "" &&
		baseline.Size == post.Size && strings.EqualFold(baseline.SHA256, post.SHA256) {
		return targetSameBaseline
	}
	if post.Exists && wantSHA != "" && post.SHA256 != "" && post.Size == wantSize &&
		strings.EqualFold(post.SHA256, wantSHA) {
		return targetExpected
	}
	if baseline.Exists && baseline.SHA256 == "" {
		// 基线文件内容未知，无法确认仍是同一内容。
		return targetUnknown
	}
	return targetChanged
}

// decidePut 是唯一的写入决策点（纯函数）。规则：
//  1. 回执矛盾/缺失、写者可能活跃、写调用后无肯定终态 → unknown，绝不自动换路；
//     “目标不存在 / 仍像旧基线 / 现在等于期望”都不能把 unknown 变成成功或重试。
//  2. 明确冲突优先：即使目标现在等于期望内容也不得抹掉冲突；肯定终态与明确冲突
//     同时出现属于矛盾证据，按 unknown 处理（不成功、不重放）。
//  3. 只有本次匹配且完整的肯定终态（receiptCommitted + deliverySent + 无致命失败）
//     才能得出 committed。
//  4. 只有确定未派发（写者未开始）或接收方明确未提交且写者已停止，并且失败属于
//     瞬时网络原因、源版本/目标前置条件保持、连接/批准未变、预算未耗尽、新路径
//     未试过且策略允许时，才允许唯一一次换路；完整性/身份/权限/证书/协议/本地
//     读取失败或取消一律停止。
func decidePut(plan putPlan, facts attemptFacts, budget retryBudget) putDecision {
	d := decidePutCore(plan, facts, budget)
	if d.conclusion == putResultCommitted || d.conclusion == putResultConflict {
		return d
	}
	switch facts.failure {
	case failureNetwork, failureCancel, failureNone:
		if budget.BudgetExpired {
			d.Timeout = true
		}
		if budget.Cancelled {
			d.Cancelled = true
		}
	}
	return d
}

// decidePutCore 是纯决策规则主体；显式 Timeout/Cancelled 分类由 decidePut 包装
// 统一附加，确保所有非提交/非冲突结论都能被调用方按字段识别。
func decidePutCore(plan putPlan, facts attemptFacts, budget retryBudget) putDecision {
	// 相互矛盾的完成证据：先定性，绝不成功。
	if facts.receipt == receiptContradictory {
		if facts.explicitConflict {
			return putDecision{conclusion: putResultConflict, reason: "conflicting completion evidence with explicit target conflict"}
		}
		return putDecision{conclusion: putResultUnknown, reason: "contradictory completion evidence"}
	}
	// 明确冲突优先且不可被事后内容匹配抹掉。
	if facts.explicitConflict {
		if facts.receipt == receiptCommitted {
			return putDecision{conclusion: putResultUnknown, reason: "positive receipt contradicted by explicit target conflict"}
		}
		return putDecision{conclusion: putResultConflict, reason: "receiver reported target conflict"}
	}
	// 只有匹配的肯定终态才可以提交；要求写调用确实成功返回且无致命失败证据。
	if facts.receipt == receiptCommitted {
		if facts.delivery != deliverySent {
			return putDecision{conclusion: putResultUnknown, reason: "positive receipt without a dispatched write"}
		}
		switch facts.failure {
		case failureNone, failureNetwork:
			return putDecision{conclusion: putResultCommitted, reason: "matched positive terminal receipt"}
		default:
			return putDecision{conclusion: putResultUnknown, reason: "positive receipt conflicts with failure category " + failureLabel(facts.failure)}
		}
	}
	// 只读观察显示目标发生非预期变化（如原来存在现已消失）：冲突，停止并重新规划。
	if facts.observation == targetChanged {
		return putDecision{conclusion: putResultConflict, reason: "target changed unexpectedly"}
	}
	// 是否已证明“未提交且无存活写者”。
	rejectedStopped := facts.receipt == receiptRejected && facts.writer == writerStopped
	neverDispatched := facts.delivery == deliveryNotSent &&
		(facts.writer == writerNotStarted || facts.writer == writerUnknown)
	if !rejectedStopped && !neverDispatched && !facts.commitImpossible {
		// 进入写调用后出错、写者可能活跃、回执丢失或矛盾：未知；不得换路。
		return putDecision{conclusion: putResultUnknown, reason: "write outcome unknown; writer may still be active"}
	}
	// 已证明未提交。完整性/身份/权限/证书/协议/本地/取消等非瞬时原因直接停止。
	switch facts.failure {
	case failureIntegrity, failurePermission, failureIdentity, failureCertificate,
		failureProtocol, failureLocal, failureCancel, failureConflict:
		return putDecision{conclusion: putResultNotCommitted, reason: "non-retryable failure category: " + failureLabel(facts.failure)}
	case failureNone, failureNetwork:
		// 继续检查回退条件。
	default:
		return putDecision{conclusion: putResultNotCommitted, reason: "unclassified failure category"}
	}
	if facts.failure != failureNetwork {
		return putDecision{conclusion: putResultNotCommitted, reason: "failure is not a transient network cause"}
	}
	// 未提交且写者已停止，但目标已被他人改成期望内容：前置条件已变，停止并重新规划。
	// 该冲突证据优先于预算/批准条件（目标明确变化不可被事后条件抹掉）。
	if facts.observation == targetExpected {
		return putDecision{conclusion: putResultConflict, reason: "target was changed to expected content by another writer"}
	}
	if plan.nextPath == "" {
		return putDecision{conclusion: putResultNotCommitted, reason: "no alternate path allowed"}
	}
	if plan.tried[plan.nextPath] {
		return putDecision{conclusion: putResultNotCommitted, reason: "alternate path already tried"}
	}
	if budget.Remaining <= 0 {
		return putDecision{conclusion: putResultNotCommitted, reason: "retry budget exhausted"}
	}
	if !budget.SourceUnchanged {
		return putDecision{conclusion: putResultNotCommitted, reason: "source version changed"}
	}
	if !budget.LinkUnchanged {
		return putDecision{conclusion: putResultNotCommitted, reason: "connection changed or closed"}
	}
	if !budget.ApprovalOK {
		return putDecision{conclusion: putResultNotCommitted, reason: "approval or visibility policy no longer allows the alternate path"}
	}
	// 目标前置条件必须仍与写入前基线一致；无法确认时不得换路。
	if facts.observation != targetSameBaseline {
		return putDecision{conclusion: putResultNotCommitted, reason: "target precondition could not be confirmed"}
	}
	return putDecision{
		conclusion: putResultNotCommitted,
		nextPath:   plan.nextPath,
		reason:     "definite uncommitted + transient network failure; one alternate path allowed",
	}
}
