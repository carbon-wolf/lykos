package main

import (
	"errors"
	"strings"

	wa "github.com/carbon-wolf/lykos/common"
)

// 本文件把具体传输适配器的失败/回执转换为 attemptFacts（REFACTOR-N1.1 §6.1）。
// 这里只做纯映射：不重试、不查询远端、不判断提交成功。

// p2pPutAttemptFacts 把 P2P put 适配器的错误映射为写入事实。
//
//	p2pStateNotStarted：仅用于确定未派发（本地读取/压缩/协议前置检查失败或
//	  建链尚未发送 init）。带有本地/协议类 Kind 的失败绝不允许回退。
//	p2pStateFailed：节点经信令明确拒绝（err 表示未提交且该次操作已结束）。
//	p2pStateUnknown / 其他：进入写调用后结果未知，写者可能仍活跃。
//	p2pStateCommitted + error：done 已到但后续校验失败，完成证据矛盾 → unknown。
func p2pPutAttemptFacts(err error) attemptFacts {
	if err == nil {
		return attemptFacts{
			delivery: deliverySent,
			receipt:  receiptCommitted,
			writer:   writerStopped,
			failure:  failureNone,
		}
	}
	var pe *p2pError
	if !errors.As(err, &pe) {
		// 泛化错误不能证明“未提交且写者已停止”。
		return attemptFacts{
			delivery: deliveryUncertain,
			receipt:  receiptNone,
			writer:   writerMaybeActive,
			failure:  failureNetwork,
		}
	}
	facts := attemptFacts{failure: pe.Kind}
	switch pe.State {
	case p2pStateNotStarted:
		facts.delivery = deliveryNotSent
		facts.writer = writerNotStarted
		facts.receipt = receiptNone
		if facts.failure == failureNone {
			facts.failure = classifyP2PFailureCode(pe.Code)
		}
	case p2pStateFailed:
		if pe.Code == wa.CommitUnknownCode || pe.Code == "rename-fail" {
			return attemptFacts{delivery: deliverySent, writer: writerMaybeActive, receipt: receiptNone, failure: failureLocal}
		}
		facts.delivery = deliverySent
		facts.writer = writerStopped
		facts.receipt = receiptRejected
		kind := pe.Kind
		if kind == failureNone {
			kind = classifyP2PFailureCode(pe.Code)
		}
		facts.failure = kind
		if kind == failureConflict {
			facts.explicitConflict = true
		}
	case p2pStateCommitted:
		facts.delivery = deliverySent
		facts.writer = writerStopped
		facts.receipt = receiptContradictory
		if facts.failure == failureNone {
			facts.failure = failureIntegrity
		}
	default:
		facts.delivery = deliveryUncertain
		facts.writer = writerMaybeActive
		facts.receipt = receiptNone
		if facts.failure == failureNone {
			facts.failure = failureNetwork
		}
	}
	return facts
}

// classifyP2PFailureCode 把节点显式错误码映射为失败类别。
// 未知错误码保守归类为协议失败（不自动回退）。
func classifyP2PFailureCode(code string) putFailure {
	c := strings.TrimSpace(code)
	lc := strings.ToLower(c)
	switch {
	case c == "target-changed" || c == "target-is-dir" || c == "resume-mismatch" ||
		strings.Contains(lc, "target changed") || strings.Contains(lc, "target is a directory"):
		return failureConflict
	case c == "sha-mismatch" || c == "size-mismatch" || c == "gunzip-fail" || c == "hash-fail" ||
		c == "missing-sha" || strings.Contains(lc, "conflicting expected digest") ||
		strings.Contains(lc, "conflicting expected size") || strings.Contains(lc, "sha256 mismatch") ||
		strings.Contains(lc, "length mismatch"):
		return failureIntegrity
	case c == "cand-wait-timeout" || c == "relay-wait-timeout" || c == "relay-join-a" || c == "no-link":
		return failureNetwork
	case strings.Contains(lc, "denied") || strings.Contains(lc, "permission") ||
		strings.Contains(lc, "access is denied"):
		return failurePermission
	default:
		return failureProtocol
	}
}

// classifyWSSErrText 把 WSS 路径收到的 err 文本映射为失败类别。
// 节点显式拒绝（sha256/length/target changed 等）与 hub 路由层错误都覆盖在内；
// 未知文本按协议失败处理（不自动重试/回退）。
func classifyWSSErrText(msg string) putFailure {
	m := strings.ToLower(strings.TrimSpace(msg))
	switch {
	case strings.Contains(m, "target changed") || strings.Contains(m, "is a directory") ||
		strings.Contains(m, "target-is-dir") || strings.Contains(m, "conflict"):
		return failureConflict
	case strings.Contains(m, "sha256 mismatch") || strings.Contains(m, "length mismatch") ||
		strings.Contains(m, "conflicting expected") || strings.Contains(m, "hash:") ||
		strings.Contains(m, "prefix sha256 mismatch"):
		return failureIntegrity
	case strings.Contains(m, "agent offline") || strings.Contains(m, "no active session") ||
		strings.Contains(m, "agent send failed"):
		return failureNetwork
	case strings.Contains(m, "denied") || strings.Contains(m, "permission") ||
		strings.Contains(m, "access is denied"):
		return failurePermission
	default:
		return failureProtocol
	}
}

// isHubRouteError 判断 WSS fend 阶段收到的 err 是否可能来自 hub 路由层
// （消息未被转发）。这类错误不能当作接收方“明确未提交”的回执：此前发送的
// fchunk/fend 可能已到达节点，必须按结果未知处理。
func isHubRouteError(msg string) bool {
	m := strings.ToLower(msg)
	for _, p := range []string{
		"agent offline",
		"no active session for request id",
		"request id already in use",
		"too many active requests",
		"request id or agent id too long",
		"agent send failed",
		"denied:",
	} {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}

// Downloads may switch transport only for a positively identified transient
// failure. Ambiguous disk, handshake, integrity and teardown errors stop here.
func downloadCanFallback(err error) bool {
	if err == nil || streamPending(err) != nil || errors.Is(err, wa.ErrCommitConflict) {
		return false
	}
	var pe *p2pError
	if !errors.As(err, &pe) {
		return false
	}
	if pe.Kind != failureNone {
		return pe.Kind == failureNetwork
	}
	if pe.Code == "" && wa.IsP2PTimeout(pe.Err) {
		return true
	}
	return classifyP2PFailureCode(pe.Code) == failureNetwork
}
