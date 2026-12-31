package main

import (
	"errors"
	"strconv"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B4：同步 exec 的共享纯事件归并。
//
// CLI doExecJSON（收集 stdout/stderr）与 REPL execStream/waitFor（实时展示）
// 都只通过 reduceExec 推进同一条状态机：终态/取消/超时判定、取消请求次数
// （最多一次）、结果字段、超时退出码与截断规则完全一致。归并器不读时钟、
// 不写连接、不打印：它只根据事件与当前状态产出下一个状态和一个效果
// （输出、发送取消、启动 grace 计时）。
//
// 事件来源：
//   - 同步 exec 流：out/eout/exit/err/kill 回执、连接关闭、流失败；
//   - 本地生命周期：主截止（timeout/interrupt）、取消发送成功/失败、
//     取消确认宽限到期。
//
// 异步任务（job/job_data/job_kill）不使用本归并器；它们的状态分类仍由
// operation.go 的 classifyJobState/classifyKillReceipt 统一（run/starting/
// cancelling 进行中，exited/killed 终态，空值/pending/未知值非终态）。

type execCancelReason uint8

const (
	execCancelNone execCancelReason = iota
	execCancelTimeout
	execCancelInterrupt
)

type execEventKind uint8

const (
	execEvIgnore execEventKind = iota
	execEvOut
	execEvErrOut
	execEvExit
	execEvErr
	execEvKill
	execEvDeadline
	execEvCancelSent
	execEvCancelSendFailed
	execEvDisconnect
	execEvGraceExpired
	execEvStreamFailed
)

type execEvent struct {
	kind          execEventKind
	text          string
	code          int
	state         string
	ok            bool
	reason        execCancelReason
	delivery      writeDelivery
	budgetExpired bool
}

// execEventFromMsg 把同步 exec 订阅收到的协议帧映射为归并事件。异步 job 帧
// （job/job_data/job_kill 的 job 回执）不会出现在同步 exec 订阅中。
func execEventFromMsg(m *wa.Msg) execEvent {
	if m == nil {
		return execEvent{kind: execEvIgnore}
	}
	switch m.T {
	case "out":
		return execEvent{kind: execEvOut, text: m.D}
	case "eout":
		return execEvent{kind: execEvErrOut, text: m.E}
	case "exit":
		return execEvent{kind: execEvExit, code: m.Code}
	case "err":
		return execEvent{kind: execEvErr, text: m.Msg}
	case "kill":
		return execEvent{kind: execEvKill, state: m.State, ok: m.OK, text: m.Msg}
	default:
		return execEvent{kind: execEvIgnore}
	}
}

type execEffectKind uint8

const (
	execEffectNone execEffectKind = iota
	execEffectOutput
	execEffectSendCancel
	execEffectStartGrace
)

// execEffect 是归并器要求调用方执行的一次动作。归并器自身不产生副作用。
//   - execEffectOutput：stream 为 "out" 或 "eout"，text 为被接受（截断后）的输出；
//   - execEffectSendCancel：主截止/中断首次触发，要求发送唯一一次 kill；
//   - execEffectStartGrace：kill 已写入，开始独立 grace 计时。
type execEffect struct {
	kind   execEffectKind
	stream string
	text   string
}

// execState 是一次同步 exec 的完整可序列化状态。零值不代表任何有效执行：
// 必须由 newExecState 初始化，并把 request 设置为实际发送结果。
type execState struct {
	maxOut  int
	timeout time.Duration
	grace   time.Duration

	outLen    int
	errLen    int
	truncated bool

	request       string
	status        string
	code          int
	ok            bool
	exit          *int
	terminal      bool
	resultUnknown bool
	cancel        string
	errText       string
	done          bool

	cancelling     bool
	reason         execCancelReason
	cancelRequests int
}

// newExecState 初始化主超时与取消确认窗口长度。maxOut<=0 表示不截断。
func newExecState(maxOut int, timeout, grace time.Duration) execState {
	return execState{maxOut: maxOut, timeout: timeout, grace: grace}
}

// prefix 返回取消阶段错误文案的统一前缀（与 CLI/REPL 既有语义一致）。
func (s execState) prefix() string {
	if s.reason == execCancelInterrupt {
		return "interrupted by user (^C); "
	}
	return "timeout after " + s.timeout.String() + "; "
}

// cancelCode 返回取消/超时/中断阶段的进程退出码。超时始终 exitTimeout；
// 用户中断在未断线时 exitFailed、断线时 exitNoAgent（既有 REPL 语义）。
func (s execState) cancelCode(connectionClosed bool) int {
	if s.reason == execCancelInterrupt {
		if connectionClosed {
			return exitNoAgent
		}
		return exitFailed
	}
	return exitTimeout
}

// cancelStatus 返回取消阶段的 status 字段。
func (s execState) cancelStatus() string {
	if s.reason == execCancelInterrupt {
		return replExecInterrupted
	}
	return execStatusTimeout
}

// execStateRegisterFailed 是订阅注册失败（未发送任何帧）时的终态。
func execStateRegisterFailed(err error, maxOut int, timeout, grace time.Duration) execState {
	s := newExecState(maxOut, timeout, grace)
	s.done = true
	s.request = reqNotSent
	s.status = execStatusNotSent
	s.code = exitFailed
	s.errText = "request could not be registered: " + err.Error() + "; command was not executed"
	return s
}

// execStateSendFailed 把首次 exec 请求的写结果映射为终态。writeNotSent +
// errBudgetExpired 是“排队过期、零发送”的 exitTimeout；其余未发送是确定
// 失败；写入不确定则保留 resultUnknown。
func execStateSendFailed(delivery writeDelivery, err error, budget waitBudget, maxOut int, timeout, grace time.Duration) execState {
	s := newExecState(maxOut, timeout, grace)
	s.done = true
	if delivery == writeNotSent {
		s.request = reqNotSent
		if errors.Is(err, errBudgetExpired) {
			s.status = execStatusTimeout
			s.code = exitTimeout
			s.errText = "timeout after " + budget.total.String() + " before the request could be sent; request not sent, command was not executed"
			return s
		}
		s.status = execStatusNotSent
		s.code = exitFailed
		s.errText = "request not sent: " + err.Error() + "; command was not executed"
		return s
	}
	s.request = string(delivery)
	s.status = execStatusUnknown
	s.code = exitFailed
	s.resultUnknown = true
	s.errText = "request send failed: " + err.Error() + "; delivery uncertain, command may or may not be running (result unknown)"
	return s
}

// reduceExec 是唯一的事件归并函数。它满足：
//   - done 之后所有事件都被忽略（迟到帧/重复事件无效）；
//   - 主截止/中断至多触发一次取消请求，且只发出一次 SendCancel 效果；
//   - 未取消时 exit 才是成功终态；取消阶段的可信终态只补充取消信息并
//     保留原超时/中断退出码；
//   - 正常 exit 绝不写入 cancel=killed/confirmed 之外的“已杀死”结论；
//   - 超时/断线/取消失败且无终态证据时 resultUnknown=true；
//   - out/eout 各自独立按 maxOut 截断，先到先保留。
func reduceExec(prev execState, ev execEvent) (execState, execEffect) {
	s := prev
	none := execEffect{kind: execEffectNone}
	if s.done {
		return s, none
	}

	switch ev.kind {
	case execEvOut, execEvErrOut:
		stream := "out"
		if ev.kind == execEvErrOut {
			stream = "eout"
		}
		text := ev.text
		max := s.maxOut
		if max > 0 {
			used := s.outLen
			if stream == "eout" {
				used = s.errLen
			}
			switch {
			case used >= max:
				s.truncated = true
				text = ""
			case len(text) > max-used:
				text = text[:max-used]
				s.truncated = true
				used = max
			default:
				used += len(text)
			}
			if stream == "out" {
				s.outLen = used
			} else {
				s.errLen = used
			}
		}
		return s, execEffect{kind: execEffectOutput, stream: stream, text: text}

	case execEvExit:
		code := ev.code
		if !s.cancelling {
			// 正常完成：唯一允许 ok=true 的路径。
			s.exit = &code
			s.terminal = true
			s.ok = true
			s.code = exitOK
			s.status = execStatusOK
			s.errText = ""
			s.done = true
			return s, none
		}
		// 取消阶段收到可信 exit：确认终止并补充退出码，但保留超时/中断退出码。
		s.exit = &code
		s.terminal = true
		s.cancel = cancelConfirmed
		s.resultUnknown = false
		s.code = s.cancelCode(false)
		s.status = s.cancelStatus()
		s.errText = s.prefix() + "cancellation confirmed: command terminated (exit " + strconv.Itoa(code) + ")"
		s.done = true
		return s, none

	case execEvErr:
		if !s.cancelling {
			s.code = exitFailed
			s.status = execStatusRemoteErr
			s.errText = ev.text
			s.done = true
			return s, none
		}
		s.cancel = cancelRejected
		s.terminal = false
		s.resultUnknown = true
		s.code = s.cancelCode(false)
		s.status = s.cancelStatus()
		s.errText = s.prefix() + "cancellation rejected: " + ev.text + "; command may still be running (result unknown)"
		s.done = true
		return s, none

	case execEvKill:
		if !s.cancelling {
			// 非取消阶段收到 kill 回执：展示由调用方负责，不改变终态。
			return s, none
		}
		failCancel := func(reason string) {
			if reason == "" {
				reason = "unknown error"
			}
			s.cancel = cancelFailed
			s.terminal = false
			s.resultUnknown = true
			s.code = s.cancelCode(false)
			s.status = s.cancelStatus()
			s.errText = s.prefix() + "cancellation failed: " + reason + "; command may still be running (result unknown)"
			s.done = true
		}
		switch ev.state {
		case "cancel_requested":
			if s.cancel != cancelConfirmed {
				s.cancel = cancelRequested
			}
		case "already_exited":
			// 节点明确说命令已退出：继续等 exit 以拿退出码，最迟 grace 到点。
			s.terminal = true
			s.cancel = cancelConfirmed
		case "kill_failed":
			failCancel(ev.text)
		case "not_found":
			// 节点没有该请求对应的运行中命令：可能已退出（exit 在途），
			// 也可能从未到达节点；不是终态证据。
			s.cancel = cancelUnknown
		default:
			if ev.ok {
				if s.cancel != cancelConfirmed {
					s.cancel = cancelRequested
				}
			} else {
				failCancel(ev.text)
			}
		}
		return s, none

	case execEvDeadline:
		if s.cancelling {
			return s, none
		}
		s.cancelling = true
		s.reason = ev.reason
		if s.reason == execCancelNone {
			s.reason = execCancelTimeout
		}
		s.cancelRequests++
		return s, execEffect{kind: execEffectSendCancel}

	case execEvCancelSent:
		if !s.cancelling || s.done {
			return s, none
		}
		s.cancel = cancelUnacknowledged
		return s, execEffect{kind: execEffectStartGrace}

	case execEvCancelSendFailed:
		if !s.cancelling {
			return s, none
		}
		s.terminal = false
		s.resultUnknown = true
		s.code = s.cancelCode(false)
		s.status = s.cancelStatus()
		if ev.delivery == writeNotSent {
			s.cancel = cancelNotSent
			if ev.budgetExpired {
				s.errText = s.prefix() + "cancellation not sent before the " + s.grace.String() + " cleanup window expired; command may still be running (result unknown)"
			} else {
				s.errText = s.prefix() + "cancellation not sent: " + ev.text + "; command may still be running (result unknown)"
			}
		} else {
			s.cancel = cancelSendUncertain
			s.errText = s.prefix() + "cancellation send failed: " + ev.text + "; delivery uncertain, command may still be running (result unknown)"
		}
		s.done = true
		return s, none

	case execEvDisconnect:
		if !s.cancelling {
			s.code = exitNoAgent
			s.status = execStatusUnknown
			s.resultUnknown = true
			s.terminal = false
			s.errText = "connection closed after request was sent; delivery to the agent is unconfirmed, command may still be running (result unknown)"
			s.done = true
			return s, none
		}
		s.code = s.cancelCode(true)
		s.status = s.cancelStatus()
		s.done = true
		switch s.cancel {
		case cancelConfirmed:
			s.resultUnknown = false
			s.errText = s.prefix() + "cancellation confirmed but connection closed before the exit result was received"
		case cancelRequested:
			s.resultUnknown = true
			s.errText = s.prefix() + "cancellation requested, but termination was not confirmed before the connection closed; command may still be running (result unknown)"
		case cancelUnknown:
			s.resultUnknown = true
			s.errText = s.prefix() + "cancellation not confirmed: agent has no running command for this request (it may have already exited); connection closed before termination was confirmed (result unknown)"
		default:
			s.resultUnknown = true
			s.errText = s.prefix() + "connection closed before cancellation was acknowledged; command state unknown (result unknown)"
		}
		return s, none

	case execEvGraceExpired:
		if !s.cancelling {
			return s, none
		}
		s.code = s.cancelCode(false)
		s.status = s.cancelStatus()
		s.done = true
		switch s.cancel {
		case cancelConfirmed:
			s.resultUnknown = false
			if s.exit != nil {
				s.errText = s.prefix() + "cancellation confirmed: command terminated (exit " + strconv.Itoa(*s.exit) + ")"
			} else {
				s.errText = s.prefix() + "agent reports command already exited (exit code not received)"
			}
		case cancelRequested:
			s.resultUnknown = true
			s.errText = s.prefix() + "cancellation requested but termination was not confirmed within " + s.grace.String() + "; command may still be running (result unknown)"
		case cancelUnknown:
			s.resultUnknown = true
			s.errText = s.prefix() + "cancellation not confirmed: agent has no running command for this request (it may have already exited); command state unknown (result unknown)"
		default:
			s.resultUnknown = true
			s.errText = s.prefix() + "cancellation request was not acknowledged within " + s.grace.String() + "; command may still be running (result unknown)"
		}
		return s, none

	case execEvStreamFailed:
		if !s.cancelling {
			s.code = exitFailed
			s.status = execStatusUnknown
			s.resultUnknown = true
			s.terminal = false
			s.errText = "response stream failed: " + ev.text + "; command result unknown"
			s.done = true
			return s, none
		}
		s.code = s.cancelCode(false)
		s.status = s.cancelStatus()
		s.resultUnknown = true
		s.terminal = false
		s.errText = s.prefix() + "response stream failed: " + ev.text + "; command state unknown (result unknown)"
		s.done = true
		return s, none
	}
	return s, none
}

// execSendCancel 执行归并器产出的唯一一次取消请求：kill 与等待回执共享独立的
// grace（execCancelConfirmWait）上限，不继承已耗尽的主预算，也不会被折算成
// 不限时。它把写结果重新喂回归并器，并返回 grace 预算以及是否需要启动计时。
func (c *ctl) execSendCancel(state *execState, agentID, id string) (waitBudget, bool) {
	grace := c.deadlineBudget(state.grace)
	delivery, err := c.writeTracked(grace, &wa.Msg{T: "kill", Agent: agentID, ID: id})
	if err != nil {
		*state, _ = reduceExec(*state, execEvent{
			kind:          execEvCancelSendFailed,
			text:          err.Error(),
			delivery:      delivery,
			budgetExpired: errors.Is(err, errBudgetExpired),
		})
		return grace, false
	}
	var eff execEffect
	*state, eff = reduceExec(*state, execEvent{kind: execEvCancelSent})
	return grace, eff.kind == execEffectStartGrace && !state.done
}

// toReplResult 把共享状态投影为 REPL 结果（输出由 REPL 的展示缓冲提供）。
func (s execState) toReplResult(stdout, stderr string) replExecResult {
	return replExecResult{
		code:          s.code,
		errText:       s.errText,
		status:        s.status,
		request:       s.request,
		cancel:        s.cancel,
		terminal:      s.terminal,
		resultUnknown: s.resultUnknown,
		exit:          s.exit,
		stdout:        stdout,
		stderr:        stderr,
		truncated:     s.truncated,
	}
}
