package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// appendLimited 把 s 追加进 b，最多保留 max 字节；超限时 trunc=true。
func appendLimited(b *strings.Builder, s string, max int, trunc *bool) {
	if max <= 0 {
		b.WriteString(s)
		return
	}
	if b.Len() >= max {
		*trunc = true
		return
	}
	if room := max - b.Len(); len(s) > room {
		b.WriteString(s[:room])
		*trunc = true
	} else {
		b.WriteString(s)
	}
}

// ---------- A2：请求/取消结果状态（仅作 lyko.v1 的兼容扩展字段） ----------

// Status 取值。既有字段（ok/exit/stdout/stderr/error）的语义保持不变：
// ok=true 仍只在收到远端 exit 时成立，lyko 进程退出码仍由调用方返回的 code 决定。
const (
	execStatusOK        = "ok"           // 收到预期的远端成功结果（如 exec 的 exit、jobs 列表、job 终态）
	execStatusRemoteErr = "remote_error" // 远端明确返回 err（只读/gate/启动失败/取消失败等）
	execStatusNotSent   = "not_sent"     // 请求确定没有发出（连接未初始化），没有任何远端副作用
	execStatusUnknown   = "unknown"      // 请求可能已送达但结果未知（写失败/发送后断线/确认阶段断线）
	execStatusTimeout   = "timeout"      // 等待超时；取消与终态确认情况由 cancel/terminal/resultUnknown 表达
)

// Request 字段取值：请求是否发出。
const (
	reqSent      = "sent"      // 已成功写入本地 WebSocket（node 是否已处理仍以响应为准）
	reqNotSent   = "not_sent"  // 确定未发出（连接未初始化，或预算在写出前已耗尽）
	reqUncertain = "uncertain" // 写入失败：可能部分/全部送达，不能断言未执行
)

// Cancel 字段取值：超时后取消请求与终态确认的结果。
const (
	cancelNotSent        = "not_sent"       // kill 确定未发出
	cancelSendUncertain  = "send_uncertain" // kill 写入失败，是否送达不确定
	cancelUnacknowledged = "unacknowledged" // kill 已写入，但等待窗口内未收到节点回执
	cancelRequested      = "requested"      // 节点已回执“取消已请求”，但终态未确认
	cancelConfirmed      = "confirmed"      // 已确认命令终止（收到 exit 或节点明确回报已退出）
	cancelFailed         = "failed"         // 节点明确回报取消失败（或 hub 以 err 拒绝）
	cancelRejected       = "rejected"       // hub 拒绝 kill 续传（典型：流路由已因 exit 回收）
	cancelUnknown        = "unknown"        // 节点表示没有该请求对应的运行中命令（可能已退出，但未拿到终态）
)

// 可被测试缩短的等待；生产使用默认值。
var (
	// execCancelConfirmWait 是 exec 超时发送 kill 后，等待“取消已请求/终态已确认”的最长时间。
	// 无论等待结果如何，超时调用仍返回 exitTimeout，且不会阻塞更久。
	// A2：它是独立于主预算的一次性清理上限（发送 kill 与等待回执共享），不是新的业务请求预算。
	execCancelConfirmWait = 2 * time.Second
	// jobPollInterval 是 jobLog follow 与 jobKill 等待终态时的轮询间隔。
	jobPollInterval = 300 * time.Millisecond
	// jobStartWait 是 exec_async 等待节点确认 job 已创建的最长时间。
	jobStartWait = 15 * time.Second
)

type execOut struct {
	OK        bool   `json:"ok"`
	Agent     string `json:"agent"`
	Exit      *int   `json:"exit,omitempty"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated,omitempty"`
	ElapsedMs int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
	// 以下为 A2 兼容扩展字段（omitempty）：不改变既有字段语义，只补充“请求是否发出、
	// 取消处于哪个阶段、终态是否确认、远端是否可能仍在运行”。
	Status        string `json:"status,omitempty"`        // execStatus*
	Request       string `json:"request,omitempty"`       // req*
	Cancel        string `json:"cancel,omitempty"`        // cancel*（未触发取消时省略）
	Terminal      bool   `json:"terminal,omitempty"`      // 已确认远端终态
	ResultUnknown bool   `json:"resultUnknown,omitempty"` // 未确认终态且请求可能已送达：远端可能仍在运行
}

// doExecJSON 同步执行命令。时间预算语义（A2/B4）：
//   - timeout<=0 沿用既有“不限时”语义（调用方在入口处明确允许）；
//   - timeout>0 创建同一绝对截止点：等待写权、实际发送、等待 exit 都从它扣除；
//   - 发送前预算已耗尽：零新增发，返回 exitTimeout 且明确未发送/未执行；
//   - 发送后预算耗尽：保留 exitTimeout 与 resultUnknown，只允许一次独立短上限
//     （execCancelConfirmWait）的取消清理，不再发其它业务请求或轮询；
//   - 到达截止点后不再把排队/持续流中的帧当作正常成功；超时后的帧只能作为
//     取消阶段的回执/终态证据。
//
// 终态判定、退出码、取消次数、结果字段与截断规则由 exec_state.go 的
// reduceExec 统一；本函数只负责等待、发送取消和收集输出。
func (c *ctl) doExecJSON(agentID, cmd string, timeout time.Duration, maxOut int) (*execOut, int) {
	id := c.nextRequestID("e")
	res := &execOut{Agent: agentID}
	start := time.Now()
	var sb, eb strings.Builder
	state := newExecState(maxOut, timeout, execCancelConfirmWait)
	finish := func() (*execOut, int) {
		res.OK = state.ok
		res.Exit = state.exit
		res.Stdout, res.Stderr = sb.String(), eb.String()
		res.Truncated = state.truncated
		res.ElapsedMs = time.Since(start).Milliseconds()
		res.Error = state.errText
		res.Status = state.status
		res.Request = state.request
		res.Cancel = state.cancel
		res.Terminal = state.terminal
		res.ResultUnknown = state.resultUnknown
		return res, state.code
	}
	applyEffect := func(eff execEffect) {
		if eff.kind != execEffectOutput {
			return
		}
		if eff.stream == "out" {
			sb.WriteString(eff.text)
		} else {
			eb.WriteString(eff.text)
		}
	}
	// consume 处理一条订阅帧并执行输出效果；返回 true 表示状态已到终态。
	consume := func(m *wa.Msg) bool {
		st, eff := reduceExec(state, execEventFromMsg(m))
		state = st
		applyEffect(eff)
		return state.done
	}

	budget := c.budgetFrom(timeout, true)

	// Register before sending: no lazy mailbox, no msgCh mirror, and the same
	// subscription stays active through the exit wait and the cancel cleanup.
	sub, oerr := c.openRequest(id, agentID, "out", "eout", "err", "exit", "kill")
	if oerr != nil {
		state = execStateRegisterFailed(oerr, maxOut, timeout, execCancelConfirmWait)
		return finish()
	}
	defer sub.release()

	// drainQueued 在截止/断线时只处理此刻已经排队的帧（不等待新帧）。
	drainQueued := func() bool {
		for {
			m, ok, derr := sub.tryRecv()
			if derr != nil {
				state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: derr.Error()})
				return true
			}
			if !ok {
				return false
			}
			if consume(m) {
				return true
			}
		}
	}

	if delivery, err := c.writeTracked(budget, &wa.Msg{T: "exec", Agent: agentID, ID: id, Cmd: cmd}); err != nil {
		state = execStateSendFailed(delivery, err, budget, maxOut, timeout, execCancelConfirmWait)
		return finish()
	}
	state.request = reqSent

	timeoutReached := false
	for !state.done {
		// 已到截止点先走超时分支（即使队列/select 能读到消息，也不再把超时后的
		// 持续输出当作成功结果；B3 审计 L2）。
		if budget.expired() {
			timeoutReached = true
			break
		}
		m, merr := sub.next(budget)
		if merr != nil {
			switch {
			case errors.Is(merr, errTimeout) || budget.expired():
				timeoutReached = true
			case errors.Is(merr, errConnClosed):
				// sub.next 先交付已入队帧；队列为空才报告连接关闭。
				drainQueued()
				if !state.done {
					state, _ = reduceExec(state, execEvent{kind: execEvDisconnect})
				}
			default:
				state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: merr.Error()})
			}
			break
		}
		if consume(m) {
			break
		}
	}
	if !state.done && !timeoutReached {
		// 所有分支都应设置终态；防御未来改动导致继续执行取消阶段。
		state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: "request finished without a result"})
	}
	if state.done {
		return finish()
	}

	// 主截止触发唯一一次取消（reduceExec 保证至多一次 SendCancel 效果）。
	state, eff := reduceExec(state, execEvent{kind: execEvDeadline, reason: execCancelTimeout})
	if eff.kind == execEffectSendCancel {
		grace, _ := c.execSendCancel(&state, agentID, id)
		for !state.done {
			if grace.expired() {
				// 宽限已到：先处理此刻已排队的帧，再以宽限到期结算；持续流不会
				// 在此之后继续延长等待或改变原超时结论。
				drainQueued()
				if !state.done {
					state, _ = reduceExec(state, execEvent{kind: execEvGraceExpired})
				}
				break
			}
			m, merr := sub.next(grace)
			if merr != nil {
				switch {
				case errors.Is(merr, errTimeout) || grace.expired():
					drainQueued()
					if !state.done {
						state, _ = reduceExec(state, execEvent{kind: execEvGraceExpired})
					}
				case errors.Is(merr, errConnClosed):
					drainQueued()
					if !state.done {
						state, _ = reduceExec(state, execEvent{kind: execEvDisconnect})
					}
				default:
					state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: merr.Error()})
				}
				break
			}
			if consume(m) {
				break
			}
		}
	}
	return finish()
}

// ---------- 异步 job ----------

type jobStartOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Job   string `json:"job,omitempty"`
	State string `json:"state,omitempty"`
	Msg   string `json:"message,omitempty"`
	Error string `json:"error,omitempty"`
	// 以下为 A2 兼容扩展字段（omitempty）。
	Status        string `json:"status,omitempty"`
	Request       string `json:"request,omitempty"`
	Cancel        string `json:"cancel,omitempty"`
	Terminal      bool   `json:"terminal,omitempty"`
	ResultUnknown bool   `json:"resultUnknown,omitempty"`
	Exit          *int   `json:"exit,omitempty"`
}

// execAsync 启动后台 job。A2：请求发送与等待启动回执共享 jobStartWait 这一有限预算；
// 回执里的 State 只按 classifyJobState 分类，空值/pending/未知值不会被当成终态。
func (c *ctl) execAsync(agentID, cmd string) (*jobStartOut, int) {
	id := c.nextRequestID("a")
	res := &jobStartOut{Agent: agentID}
	budget := c.deadlineBudget(jobStartWait)
	sub, oerr := c.openRequest(id, agentID, "job", "err")
	if oerr != nil {
		res.Status = execStatusNotSent
		res.Error = "request could not be registered: " + oerr.Error() + "; job was not started"
		return res, exitFailed
	}
	defer sub.release()
	if delivery, err := c.writeTracked(budget, &wa.Msg{T: "exec_async", Agent: agentID, ID: id, Cmd: cmd}); err != nil {
		res.Request = string(delivery)
		if delivery == writeNotSent {
			if errors.Is(err, errBudgetExpired) {
				res.Status = execStatusTimeout
				res.Error = "timeout after " + budget.total.String() + " before the request could be sent; request not sent, job was not started"
				return res, exitTimeout
			}
			res.Status = execStatusNotSent
			res.Error = "request not sent: " + err.Error() + "; job was not started"
			return res, exitFailed
		}
		res.Status = execStatusUnknown
		res.ResultUnknown = true
		res.Error = "request send failed: " + err.Error() + "; delivery uncertain, job may or may not have been started (result unknown)"
		return res, exitFailed
	}
	res.Request = reqSent
	m, err := sub.next(budget)
	if err != nil {
		res.ResultUnknown = true
		if errors.Is(err, errTimeout) {
			res.Status = execStatusTimeout
			res.Error = "timeout after " + budget.total.String() + " waiting for job start; request was sent, job may have been started (result unknown)"
			return res, exitTimeout
		}
		if errors.Is(err, errConnClosed) {
			res.Status = execStatusUnknown
			res.Error = "connection closed after request was sent; job may have been started (result unknown)"
			return res, errCode(err)
		}
		res.Status = execStatusUnknown
		res.Error = "response stream failed: " + err.Error() + "; job may have been started (result unknown)"
		return res, exitFailed
	}
	if m.T == "err" {
		res.Status = execStatusRemoteErr
		res.Error = m.Msg
		return res, exitFailed
	}
	if !validJobReceipt(m, agentID, m.Job, "job") {
		res.ResultUnknown = true
		res.Status = execStatusUnknown
		res.Error = "invalid job start receipt"
		return res, exitFailed
	}
	res.Status = execStatusOK
	res.OK = true
	res.Job = m.Job
	res.State = m.State
	res.Msg = m.Msg
	// 只有协议定义的 exited/killed 才是终态；running/starting/cancelling 进行中，
	// 空值/pending/其它未知状态不得给出 terminal=true 或 exit。
	if classifyJobState(m.State).terminal() {
		res.Terminal = true
		code := m.Code
		res.Exit = &code
	}
	return res, exitOK
}

type jobsOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Jobs  []jJob `json:"jobs"`
	Error string `json:"error,omitempty"`
	// 以下为 A2 兼容扩展字段（omitempty）。
	Status        string `json:"status,omitempty"`
	Request       string `json:"request,omitempty"`
	ResultUnknown bool   `json:"resultUnknown,omitempty"`
}

// listJobs 列出后台任务。timeout<=0 沿用旧接口的“不限时”语义（由本入口显式允许）；
// timeout>0 时发送与等待共享同一预算，发前过期零新增发并返回 exitTimeout。
func (c *ctl) listJobs(agentID string, timeout time.Duration) (*jobsOut, int) {
	id := c.nextRequestID("j")
	res := &jobsOut{Agent: agentID}
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "jobs", "err")
	if oerr != nil {
		res.Status = execStatusNotSent
		res.Error = "request could not be registered: " + oerr.Error() + "; job list was not requested"
		return res, exitFailed
	}
	defer sub.release()
	if delivery, err := c.writeTracked(budget, &wa.Msg{T: "jobs", Agent: agentID, ID: id}); err != nil {
		res.Request = string(delivery)
		if delivery == writeNotSent {
			if errors.Is(err, errBudgetExpired) {
				res.Status = execStatusTimeout
				res.Error = "timeout after " + budget.total.String() + " before the job list request could be sent; request not sent, job list was not requested"
				return res, exitTimeout
			}
			res.Status = execStatusNotSent
			res.Error = "request not sent: " + err.Error() + "; job list was not requested"
			return res, exitFailed
		}
		res.Status = execStatusUnknown
		res.ResultUnknown = true
		res.Error = "request send failed: " + err.Error() + "; delivery uncertain, job list may or may not have been processed (result unknown)"
		return res, exitFailed
	}
	res.Request = reqSent
	m, err := sub.next(budget)
	if err != nil {
		res.Request = reqSent
		res.ResultUnknown = true
		if errors.Is(err, errTimeout) {
			res.Status = execStatusTimeout
			res.Error = "timeout after " + budget.total.String() + " waiting for job list; request was sent, result unknown"
			return res, exitTimeout
		}
		if errors.Is(err, errConnClosed) {
			res.Status = execStatusUnknown
			res.Error = "connection closed after request was sent; job list result unknown"
			return res, errCode(err)
		}
		res.Status = execStatusUnknown
		res.Error = "response stream failed: " + err.Error() + "; job list result unknown"
		return res, exitFailed
	}
	if m.T == "err" {
		res.Status = execStatusRemoteErr
		res.Error = m.Msg
		return res, exitFailed
	}
	jobs := make([]jJob, 0, len(m.Jobs))
	for _, j := range m.Jobs {
		jobs = append(jobs, toJJob(j))
	}
	res.OK = true
	res.Status = execStatusOK
	res.Jobs = jobs
	return res, exitOK
}

type jobLogOut struct {
	OK        bool   `json:"ok"`
	Agent     string `json:"agent"`
	Job       string `json:"job"`
	State     string `json:"state,omitempty"`
	Exit      *int   `json:"exit,omitempty"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated,omitempty"`
	TotOut    int64  `json:"totOut"`
	TotErr    int64  `json:"totErr"`
	ElapsedMs int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
	// 以下为 A2 兼容扩展字段（omitempty）。Exit 只在 job 终态时给出，
	// 非终态的 follow=false 快照不再带 exit=0 的误导值。
	Status        string `json:"status,omitempty"`
	Request       string `json:"request,omitempty"`
	Terminal      bool   `json:"terminal,omitempty"`
	ResultUnknown bool   `json:"resultUnknown,omitempty"`
}

func validJobReceipt(m *wa.Msg, agent, jid, typ string) bool {
	return m.T == typ && m.OK && m.Agent == agent && jid != "" && m.Job == jid
}

// jobLog 取 job 输出；follow=true 时持续轮询直到 job 结束（或总超时）。
//
// A2 预算语义：
//   - overall>0：有限总预算，发送、等回执与轮询间隔都从同一绝对截止点扣除；
//   - overall<=0：只有 follow 才按历史语义表示“显式不限时”（main/repl 在 --follow
//     且未给 --timeout 时传 0）；非 follow 传 0 得到已过期预算（fail-closed，不再无限等待）；
//   - 每次 poll 等待上限 20s 与父截止取较早者；预算耗尽后不再发新的 job_poll。
//
// A2 状态语义：只有 exited/killed 是终态；running/starting/cancelling 进行中；
// 空值/pending/其它未知状态不是终态，不得 terminal=true/exit=0/误报成功——
// 这里直接以非零退出返回 unknown（follow 也因此有界退出，不会无限空转）。
// 旧节点在 job_kill 时可能提前写 killed（见 classifyKillReceipt）；jobLog 无法从线上
// 区分新旧节点，killed 仍按协议终态处理，这是记录的旧节点混跑残余风险。
func (c *ctl) jobLog(agentID, jid string, follow bool, overall time.Duration, maxOut int) (*jobLogOut, int) {
	res := &jobLogOut{Agent: agentID, Job: jid}
	start := time.Now()
	var outOff, errOff int64
	var sb, eb strings.Builder
	trunc := false
	budget := c.budgetFrom(overall, follow)
	finish := func(code int, status string) (*jobLogOut, int) {
		res.Status = status
		res.Stdout, res.Stderr = sb.String(), eb.String()
		res.Truncated = trunc
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, code
	}
	sentPoll := false
	for {
		if budget.expired() {
			res.ResultUnknown = true
			if !sentPoll {
				res.Request = reqNotSent
				res.Error = "timeout after " + budget.total.String() + " before any job poll could be sent; job state " + jobStateLabel(res.State) + " (not confirmed; no request sent)"
			} else {
				res.Error = "timeout after " + budget.total.String() + " waiting for job to finish; job state " + jobStateLabel(res.State) + " (not confirmed; no further poll was sent)"
			}
			return finish(exitTimeout, execStatusTimeout)
		}
		// 单次轮询等待上限 20s，与父预算取较早者。
		phase := budget.capped(20 * time.Second)
		id := c.nextRequestID("q")
		sub, oerr := c.openRequest(id, agentID, "job_data", "err")
		if oerr != nil {
			res.ResultUnknown = true
			res.Error = "job poll request could not be registered: " + oerr.Error() + "; job state unknown (it may still be running)"
			return finish(exitFailed, execStatusUnknown)
		}
		if delivery, err := c.writeTracked(budget, &wa.Msg{T: "job_poll", Agent: agentID, ID: id, Job: jid, Offset: outOff, Size: errOff}); err != nil {
			sub.release()
			res.ResultUnknown = true
			if delivery == writeNotSent {
				if errors.Is(err, errBudgetExpired) {
					if !sentPoll {
						res.Request = reqNotSent
						res.Error = "timeout after " + budget.total.String() + " before a job poll could be sent; job state " + jobStateLabel(res.State) + " (not confirmed; request not sent)"
					} else {
						res.Error = "timeout after " + budget.total.String() + " before the next job poll could be sent; job state " + jobStateLabel(res.State) + " (not confirmed; no further request sent)"
					}
					return finish(exitTimeout, execStatusTimeout)
				}
				res.Request = string(delivery)
				res.Error = "job poll request not sent: " + err.Error() + "; job state unknown (it may still be running)"
				return finish(exitFailed, execStatusNotSent)
			}
			res.Request = string(delivery)
			res.Error = "job poll request send failed: " + err.Error() + "; delivery uncertain, job state unknown (it may still be running)"
			return finish(exitFailed, execStatusUnknown)
		}
		sentPoll = true
		res.Request = reqSent
		m, err := sub.next(phase)
		sub.release()
		if err != nil {
			res.ResultUnknown = true
			if errors.Is(err, errTimeout) {
				limit := phase.total
				if budget.expired() {
					limit = budget.total
				}
				res.Error = "timeout after " + limit.String() + " waiting for job data; job state " + jobStateLabel(res.State) + " (not confirmed; it may still be running)"
				return finish(exitTimeout, execStatusTimeout)
			}
			if errors.Is(err, errConnClosed) {
				res.Error = "connection closed while polling job; job state unknown (it may still be running)"
				return finish(errCode(err), execStatusUnknown)
			}
			res.Error = "response stream failed while polling job: " + err.Error() + "; job state unknown (it may still be running)"
			return finish(exitFailed, execStatusUnknown)
		}
		if m.T == "err" {
			res.Error = m.Msg
			res.ResultUnknown = true
			return finish(exitFailed, execStatusRemoteErr)
		}
		if !validJobReceipt(m, agentID, jid, "job_data") {
			res.ResultUnknown = true
			res.Error = "invalid job log receipt"
			return finish(exitFailed, execStatusUnknown)
		}
		out, oe := base64.StdEncoding.DecodeString(m.D)
		stderr, ee := base64.StdEncoding.DecodeString(m.E)
		if oe != nil || ee != nil || m.TotOut < 0 || m.TotErr < 0 {
			trunc = true
			res.ResultUnknown = true
			res.Error = "invalid job log encoding or length"
			return finish(exitFailed, execStatusUnknown)
		}
		outOff += int64(len(out))
		errOff += int64(len(stderr))
		appendLimited(&sb, string(out), maxOut, &trunc)
		appendLimited(&eb, string(stderr), maxOut, &trunc)
		res.State = m.State
		res.TotOut, res.TotErr = m.TotOut, m.TotErr
		if m.Resume {
			// No unbounded page loop, even with an unlimited follow budget.
			if len(out)+len(stderr) == 0 || outOff > wa.JobStreamLimit || errOff > wa.JobStreamLimit || (outOff >= m.TotOut && errOff >= m.TotErr) {
				trunc = true
				res.ResultUnknown = true
				res.Error = "invalid job log continuation"
				return finish(exitFailed, execStatusUnknown)
			}
			continue
		}
		if outOff != m.TotOut || errOff != m.TotErr {
			trunc = true
		}
		switch classifyJobState(m.State) {
		case jobStateTerminal:
			code := m.Code
			res.Exit = &code
			res.Terminal = true
			res.OK = true
			return finish(exitOK, execStatusOK)
		case jobStateActive:
			if !follow {
				res.OK = true
				return finish(exitOK, execStatusOK)
			}
			// 轮询间隔也从同一预算扣除；预算已尽则下一轮循环顶部直接超时，不再发新请求。
			waitForBudget(budget.capped(jobPollInterval))
		default:
			// 空值/pending/其它未知状态：协议未定义，不能当终态、不能误报成功；
			// follow 在此有界退出为 unknown（不无限空转）。
			res.ResultUnknown = true
			res.Error = "job state " + jobStateLabel(m.State) + " is not a protocol-defined job state; cannot confirm job completion (result unknown)"
			return finish(exitFailed, execStatusUnknown)
		}
	}
}

// jobKill 取消后台 job。预算语义（A2）：
//   - timeout<=0 沿用“默认 15s 有限预算”，从不表示不限时；
//   - timeout>0 时等待写权、发送 job_kill、等待回执、后续轮询 job_poll 与轮询间隔
//     都从同一绝对截止点扣除；发前过期零新增发并返回 exitTimeout（未发送），
//     发后过期返回 exitTimeout + resultUnknown，且不再轮询。
//
// 状态语义（A2）：只有 exited/killed 是协议终态；running/starting/cancelling 进行中；
// 空值/pending/其它未知值不是终态，不得 terminal=true 或 cancel=confirmed，而是在
// 剩余预算内继续轮询，预算尽则 exit 3 未确认。旧节点对运行中 job 的 job_kill 回执
// （State=killed 且 Msg 非 "already ..."）是弱回执：单个回执或重复读到同一 killed
// 状态都不能确认终止（见 classifyKillReceipt），只能继续在预算内轮询至确认或超时。
func (c *ctl) jobKill(agentID, jid string, timeout time.Duration) (*jobStartOut, int) {
	id := c.nextRequestID("k")
	res := &jobStartOut{Agent: agentID, Job: jid}
	total := timeout
	if total <= 0 {
		total = 15 * time.Second
	}
	budget := c.deadlineBudget(total)
	sub, oerr := c.openRequest(id, agentID, "job", "err")
	if oerr != nil {
		res.Status = execStatusNotSent
		res.Error = "cancel request could not be registered: " + oerr.Error() + "; job was not signalled (it may still be running)"
		return res, exitFailed
	}

	if delivery, err := c.writeTracked(budget, &wa.Msg{T: "job_kill", Agent: agentID, ID: id, Job: jid}); err != nil {
		sub.release()
		res.Request = string(delivery)
		if delivery == writeNotSent {
			res.Cancel = cancelNotSent
			if errors.Is(err, errBudgetExpired) {
				// 发前已过期：没有写出任何字节，job_kill 确定未发送（零新增发）。
				res.Status = execStatusTimeout
				res.Error = "timeout after " + total.String() + " before the cancel request could be sent; cancel request not sent, job was not signalled (it may still be running)"
				return res, exitTimeout
			}
			res.Status = execStatusNotSent
			res.Error = "cancel request not sent: " + err.Error() + "; job was not signalled (it may still be running)"
			return res, exitFailed
		}
		res.Cancel = cancelSendUncertain
		res.Status = execStatusUnknown
		res.ResultUnknown = true
		res.Error = "cancel request send failed: " + err.Error() + "; delivery uncertain, job may or may not have been signalled (result unknown)"
		return res, exitFailed
	}
	res.Request = reqSent

	m, err := sub.next(budget)
	sub.release()
	if err != nil {
		res.ResultUnknown = true
		res.Cancel = cancelUnacknowledged
		if errors.Is(err, errTimeout) {
			res.Status = execStatusTimeout
			res.Error = "timeout after " + total.String() + " waiting for cancel acknowledgement; request was sent, cancel result unknown (job may still be running or may have been terminated)"
			return res, exitTimeout
		}
		if errors.Is(err, errConnClosed) {
			res.Status = execStatusUnknown
			res.Error = "connection closed after cancel request was sent; job termination not confirmed (result unknown)"
			return res, errCode(err)
		}
		res.Status = execStatusUnknown
		res.Error = "response stream failed after cancel request was sent: " + err.Error() + "; job termination not confirmed (result unknown)"
		return res, exitFailed
	}
	if m.T == "err" {
		// 取消失败（节点）或路由/只读拒绝（hub）；无法据此确认 job 已终止。
		res.Cancel = cancelFailed
		res.Status = execStatusRemoteErr
		res.ResultUnknown = true
		res.Error = m.Msg
		return res, exitFailed
	}
	if !validJobReceipt(m, agentID, jid, "job") {
		res.Status = execStatusUnknown
		res.ResultUnknown = true
		res.Cancel = cancelUnacknowledged
		res.Error = "invalid cancel receipt; job termination not confirmed"
		return res, exitFailed
	}
	res.State = m.State
	res.Msg = m.Msg
	killClass, weakKill := classifyKillReceipt(m)
	switch killClass {
	case jobStateTerminal:
		if !weakKill {
			// 节点明确回报可靠终态（exited，或新节点对已终态 job 的 killed 回执）。
			code := m.Code
			res.OK = true
			res.Terminal = true
			res.Cancel = cancelConfirmed
			res.Status = execStatusOK
			res.Exit = &code
			return res, exitOK
		}
		// 旧节点弱回执：killed 可能只是先写状态再尝试结束进程，单个回执不能证明终止。
		res.Cancel = cancelRequested
		if res.Msg == "" {
			res.Msg = "cancel requested (node reported killed before termination was confirmed)"
		}
	case jobStateActive:
		res.Cancel = cancelRequested
		if res.Msg == "" {
			res.Msg = "cancel requested"
		}
	default:
		// 空值/pending/未知状态：非终态、不得确认取消；在剩余预算内轮询。
		res.Cancel = cancelRequested
		weakKill = true
		if res.Msg == "" {
			res.Msg = "cancel requested (state " + jobStateLabel(m.State) + " not recognized)"
		}
	}

	// 节点尚未确认终态：在剩余预算内轮询。每次轮询都从同一绝对截止扣除；
	// 预算耗尽后不再发任何新 job_poll。
	for {
		if budget.expired() {
			res.Status = execStatusTimeout
			res.ResultUnknown = true
			res.Error = "timeout after " + total.String() + " waiting for job termination; cancel requested but not confirmed (job may still be running, result unknown)"
			return res, exitTimeout
		}
		pid := c.nextRequestID("q")
		psub, poerr := c.openRequest(pid, agentID, "job_data", "err")
		if poerr != nil {
			res.Status = execStatusUnknown
			res.ResultUnknown = true
			res.Error = "cancel requested, but job status request could not be registered: " + poerr.Error() + " (termination not confirmed)"
			return res, exitFailed
		}
		if delivery, err := c.writeTracked(budget, &wa.Msg{T: "job_poll", Agent: agentID, ID: pid, Job: jid}); err != nil {
			psub.release()
			res.ResultUnknown = true
			if delivery == writeNotSent {
				if errors.Is(err, errBudgetExpired) {
					res.Status = execStatusTimeout
					res.Error = "timeout after " + total.String() + " before the job status poll could be sent; cancel requested but termination not confirmed (job may still be running, result unknown)"
					return res, exitTimeout
				}
				res.Status = execStatusNotSent
				res.Error = "cancel requested, but job status request was not sent: " + err.Error() + "; termination not confirmed (result unknown)"
				return res, exitFailed
			}
			res.Status = execStatusUnknown
			res.Error = "cancel requested, but job status request send failed: " + err.Error() + "; termination not confirmed (result unknown)"
			return res, exitFailed
		}
		m, err := psub.next(budget)
		psub.release()
		if err != nil {
			res.ResultUnknown = true
			if errors.Is(err, errTimeout) {
				res.Status = execStatusTimeout
				res.Error = "timeout after " + total.String() + " waiting for job termination; cancel requested but not confirmed (job may still be running, result unknown)"
				return res, exitTimeout
			}
			if errors.Is(err, errConnClosed) {
				res.Status = execStatusUnknown
				res.Error = "cancel requested, but termination was not confirmed before the connection closed (result unknown)"
				return res, errCode(err)
			}
			res.Status = execStatusUnknown
			res.Error = "cancel requested, but response stream failed: " + err.Error() + " (termination not confirmed)"
			return res, exitFailed
		}
		if m.T == "err" {
			res.Status = execStatusUnknown
			res.ResultUnknown = true
			res.Error = "cancel requested, but job state query failed: " + m.Msg + " (termination not confirmed)"
			return res, exitFailed
		}
		if !validJobReceipt(m, agentID, jid, "job_data") {
			res.Status = execStatusUnknown
			res.ResultUnknown = true
			res.Error = "invalid poll receipt; job termination not confirmed"
			return res, exitFailed
		}
		res.State = m.State
		if classifyJobState(m.State).terminal() {
			if m.State == "killed" && weakKill {
				// 弱回执之后的同一 killed 状态不能增强证明；继续在预算内等待确认。
				res.Msg = "cancel requested; node reports killed but termination is not confirmed"
			} else {
				code := m.Code
				res.OK = true
				res.Terminal = true
				res.Cancel = cancelConfirmed
				res.Status = execStatusOK
				res.Exit = &code
				res.Msg = "terminated (" + m.State + ")"
				res.Error = ""
				res.ResultUnknown = false
				return res, exitOK
			}
		}
		// 进行中/未知/弱 killed：等待下一个轮询间隔（同样受预算约束）。
		waitForBudget(budget.capped(jobPollInterval))
	}
}
