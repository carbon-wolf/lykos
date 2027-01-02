package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	wa "github.com/carbon-wolf/lykos/common"

	"golang.org/x/term"
)

const (
	replShellAuditSource = "repl-shell"
	rawShellTier         = "raw"
	rawShellRule         = "unsafe-raw"
)

func (r *replState) rawShellTTY() bool {
	if r.shellTTY != nil {
		return r.shellTTY()
	}
	return rawShellTTYFromFiles(os.Stdin, os.Stdout)
}

// rawShellTTYFromFiles connects the term.IsTerminal checks to the boolean predicate.
func rawShellTTYFromFiles(stdin, stdout *os.File) bool {
	return rawShellTTYFor(term.IsTerminal(int(stdin.Fd())), term.IsTerminal(int(stdout.Fd())))
}

// rawShellTTYFor requires both stdin and stdout to be terminals.
func rawShellTTYFor(stdinTTY, stdoutTTY bool) bool {
	return stdinTTY && stdoutTTY
}

// rawShellBlockedReason 实现 raw shell 的入场硬边界：真实交互 TTY + 非 --json。
// 非交互 CLI、管道、重定向与机器输出永远不能启动 shell_start/sin。
func (r *replState) rawShellBlockedReason() string {
	if !r.rawShellTTY() {
		return "raw shell requires a real interactive TTY (stdin and stdout); pipes and non-interactive calls are refused"
	}
	if r.opts != nil && r.opts.json {
		return "raw shell is disabled with --json"
	}
	return ""
}

func (r *replState) shellRecordDir() string {
	if r.opts != nil && strings.TrimSpace(r.opts.shellRecordDir) != "" {
		return r.opts.shellRecordDir
	}
	return defaultShellRecordDir()
}

func (r *replState) finishRawShell(reason, errMsg string) error {
	rec := r.shellRec
	sub := r.shellSub
	r.shellRec = nil
	r.shellSub = nil
	r.shellOn = false
	r.shellPTY = false
	r.ptyNodeEpoch = 0
	r.ptyTargetEpoch = 0
	r.shellID = ""
	var closeErr error
	if rec != nil {
		closeErr = rec.close(reason, errMsg)
	}
	// Release only after the session state is cleared: later frames can no
	// longer revive this session, and the tracked-request path counts them as
	// drops instead of recreating a legacy route or mirroring into msgCh.
	if sub != nil {
		sub.release()
	}
	return closeErr
}

func (r *replState) finishRawShellReport(reason, errMsg string) {
	r.finishRawShellReportResult(reason, errMsg, true)
}

// finishRawShellOnREPLExit 在 REPL 正常/异常退出时 best-effort 停止远端 raw shell。
func (r *replState) finishRawShellOnREPLExit(reason, errMsg string) {
	rec := r.shellRec
	if !r.shellOn || rec == nil {
		r.finishRawShellReport(reason, errMsg)
		return
	}
	var stopErr error
	if c := r.getC(); c != nil {
		stopErr = c.send(&wa.Msg{T: "shell_stop", Agent: rec.agent, ID: rec.session})
	}
	if stopErr != nil {
		r.finishRawShellReportResult(reason, errMsg+"; shell_stop send failed: "+stopErr.Error(), false)
		return
	}
	r.finishRawShellReport(reason, errMsg)
}

func (r *replState) finishRawShellReportResult(reason, errMsg string, ok bool) {
	rec := r.shellRec
	var agentID, sessionID, recPath string
	if rec != nil {
		agentID, sessionID, recPath = rec.agent, rec.session, rec.Path()
	}
	if err := r.finishRawShell(reason, errMsg); err != nil {
		fmt.Fprintf(console, "\n[session recording close failed: %s]\n", RedactForOutput(err.Error()))
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_close", Target: sessionID,
			Session: sessionID, Recording: recPath, Decision: "error",
			OK: false, ExitCode: exitFailed, Error: "close session recording: " + err.Error(),
		})
		return
	}
	if rec != nil {
		entry := clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_close", Target: sessionID,
			Session: sessionID, Recording: recPath, Decision: reason,
			OK: ok, ExitCode: exitOK,
		}
		if !ok {
			entry.ExitCode = exitFailed
			entry.Error = errMsg
		}
		activeAudit.Log(entry)
	}
}

// abortRawShell 结束录制/发送失败的会话，并保证错误不会被记成成功或用户取消。
func (r *replState) abortRawShell(reason string, cause error, entry clientAuditEntry) {
	rec := r.shellRec
	entry.Source = replShellAuditSource
	if entry.Agent == "" {
		if rec != nil {
			entry.Agent = rec.agent
		} else {
			entry.Agent = r.getC().cur
		}
	}
	if entry.Action == "" {
		entry.Action = "shell_record"
	}
	if entry.Target == "" {
		if rec != nil {
			entry.Target = rec.session
		} else {
			entry.Target = r.shellID
		}
	}
	if entry.Session == "" {
		if rec != nil {
			entry.Session = rec.session
		} else {
			entry.Session = r.shellID
		}
	}
	if entry.Recording == "" && rec != nil {
		entry.Recording = rec.Path()
	}
	agentID, sessionID, recordingPath := entry.Agent, entry.Session, entry.Recording
	entry.Decision = "error"
	entry.OK = false
	entry.ExitCode = exitFailed
	if entry.Error == "" {
		entry.Error = cause.Error()
	}
	// 无论错误原因都尽力停止远端 Shell；失败信息记入审计，避免静默吞错。
	if agentID != "" && sessionID != "" {
		if c := r.getC(); c != nil {
			if stopErr := c.send(&wa.Msg{T: "shell_stop", Agent: agentID, ID: sessionID}); stopErr != nil {
				entry.Error += "; shell_stop send failed: " + stopErr.Error()
			}
		}
	}
	closeErr := r.finishRawShell(reason, cause.Error())
	if closeErr != nil {
		entry.Error += "; session recording close: " + closeErr.Error()
	}
	activeAudit.Log(entry)
	closeEntry := clientAuditEntry{
		Source: replShellAuditSource, Agent: agentID, Action: "shell_close", Target: sessionID,
		Session: sessionID, Recording: recordingPath, Decision: reason,
		OK: true, ExitCode: exitOK,
	}
	if closeErr != nil {
		closeEntry.Decision = "error"
		closeEntry.OK = false
		closeEntry.ExitCode = exitFailed
		closeEntry.Error = "close session recording: " + closeErr.Error()
	}
	activeAudit.Log(closeEntry)
	fmt.Fprintf(console, "\n[raw shell session ended: %s]\n", RedactForOutput(cause.Error()))
	if r.ed != nil {
		r.ed.SetPrompt(r.prompt())
	}
}

func (r *replState) cmdRawShell(rest string) {
	rest = strings.TrimSpace(rest)
	fields := strings.Fields(rest)
	if len(fields) == 0 || fields[0] != "--unsafe" {
		if rest == "" {
			fmt.Fprintln(console, "raw shell 默认禁用：它是不安全的有状态交互 Shell，会话内没有逐行安全门禁。")
		} else {
			fmt.Fprintf(console, "unknown shell arguments %q\n", RedactForOutput(rest))
		}
		fmt.Fprintln(console, "如确需进入，请显式执行：shell --unsafe [--pty|--line]（需要真实交互 TTY）")
		return
	}
	wantPTY, wantLine := false, false
	for _, f := range fields[1:] {
		switch f {
		case "--pty":
			wantPTY = true
		case "--line":
			wantLine = true
		default:
			fmt.Fprintf(console, "unknown shell arguments %q\n", RedactForOutput(rest))
			fmt.Fprintln(console, "如确需进入，请显式执行：shell --unsafe [--pty|--line]（需要真实交互 TTY）")
			return
		}
	}
	if len(fields) > 2 {
		fmt.Fprintln(console, "shell: --pty 与 --line 只能选择一个且不能重复")
		return
	}
	if reason := r.rawShellBlockedReason(); reason != "" {
		fmt.Fprintln(console, "[raw shell refused] "+RedactForOutput(reason))
		return
	}
	if !r.ensureAgent() {
		return
	}
	c := r.getC()
	a := c.agentByID(c.cur)
	canPTY := r.canPTYPassthrough()
	usePTY := false
	switch {
	case wantLine:
		usePTY = false
	case wantPTY:
		if !canPTY {
			fmt.Fprintln(console, "[shell] 当前控制端未处于交互 raw 终端模式，无法使用 PTY shell（不要设置 AGCTL_PLAIN）")
			return
		}
		if a == nil || !agentSupportsPTY(a) {
			fmt.Fprintln(console, "[shell] 目标节点未声明 PTY 支持（需支持 ConPTY 的 lykod 或 litenode/0.5.0+）；可改用 shell --unsafe --line")
			return
		}
		usePTY = true
	default:
		usePTY = canPTY && agentSupportsPTY(a)
	}
	if usePTY {
		fmt.Fprintln(console, "[!] 即将进入不安全的有状态 PTY Shell（完整终端）：会话内不做逐行 Tier 1 审核，所有输入将直接送入远端 shell。")
		fmt.Fprintln(console, "    强制本地录制。输入仅记录事件，输出按模式脱敏。远端回显仍可能含敏感数据。")
		fmt.Fprintln(console, "    离开：Ctrl-]（向远端发送停止请求）；在远端输入 exit / Ctrl-D 可正常退出。")
	} else {
		fmt.Fprintln(console, "[!] 即将进入不安全的有状态 raw Shell：会话内不做逐行 Tier 1 审核，也没有续行/解释器沙箱；所有输入将直接送入远端 shell。")
		fmt.Fprintln(console, "    会话强制本地脱敏录制；硬禁可使用 lykod -no-shell、lykohub -disable-shell 或 lykod -read-only。")
	}
	r.startUnsafeRawShellMode(usePTY)
}

// startUnsafeRawShell preserves the historical pipe/line mode entry used by
// tests and callers that explicitly do not want a full terminal.
func (r *replState) startUnsafeRawShell() {
	r.startUnsafeRawShellMode(false)
}

func (r *replState) startUnsafeRawShellMode(pty bool) {
	if reason := r.rawShellBlockedReason(); reason != "" {
		fmt.Fprintln(console, "[raw shell refused] "+RedactForOutput(reason))
		return
	}
	if pty && !r.canPTYPassthrough() {
		fmt.Fprintln(console, "[raw shell refused] 完整 PTY 模式需要交互终端 raw 输入通道（不要设置 AGCTL_PLAIN）")
		return
	}
	c := r.getC()
	agentID := c.currentAgent()
	targetEpoch, nodeEpoch := c.targetEpochValue(), c.observedEpoch(agentID)
	if pty && (nodeEpoch == 0 || !agentSupportsPTY(c.agentByID(agentID))) {
		fmt.Fprintln(console, "[shell] PTY target unavailable")
		return
	}
	shellID := c.nextRequestID("sh")
	sub, oerr := c.openShellInbox(shellID, agentID)
	if oerr != nil {
		msg := "open shell response inbox: " + oerr.Error()
		fmt.Fprintf(console, "[raw shell refused] %s\n", RedactForOutput(msg))
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_open", Target: shellID,
			Session: shellID, Decision: "error", OK: false, ExitCode: exitFailed, Error: msg,
		})
		return
	}
	recMode := shellRecordMode
	if pty {
		recMode = shellRecordModePTY
	}
	rec, err := newShellRecorderMode(r.shellRecordDir(), agentID, shellID, recMode)
	if err != nil {
		sub.release()
		fmt.Fprintf(console, "[raw shell refused] 无法开始会话录制：%s\n", RedactForOutput(err.Error()))
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_open", Target: shellID,
			Session: shellID, Decision: "error", OK: false, ExitCode: exitFailed,
			Error: "start session recording: " + err.Error(),
		})
		return
	}
	r.shellOn = true
	r.shellID = shellID
	r.shellRec = rec
	r.shellSub = sub
	r.shellPTY = pty
	r.ptyEndClean = false
	recPath := rec.Path()
	startMsg := &wa.Msg{T: "shell_start", Agent: agentID, ID: shellID}
	if pty {
		r.ptyNodeEpoch, r.ptyTargetEpoch = nodeEpoch, targetEpoch
		if !r.ptySessionCurrent(c) {
			return
		}
		cols, rows, ok := r.ptyTerminalSize()
		if !ok {
			cols, rows = 80, 24
		}
		startMsg.State = "pty"
		startMsg.D = fmt.Sprintf("%d,%d", cols, rows)
	}
	if err := c.send(startMsg); err != nil {
		cause := fmt.Errorf("send shell_start: %w", err)
		closeErr := r.finishRawShell("send_error", cause.Error())
		auditErr := cause.Error()
		if closeErr != nil {
			auditErr += "; session recording close: " + closeErr.Error()
		}
		fmt.Fprintf(console, "[raw shell failed] %s\n", RedactForOutput(cause.Error()))
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_open", Target: shellID,
			Session: shellID, Recording: recPath, Decision: "error", OK: false, ExitCode: exitFailed, Error: auditErr,
		})
		return
	}
	activeAudit.Log(clientAuditEntry{
		Source: replShellAuditSource, Agent: agentID, Action: "shell_open", Target: shellID,
		Session: shellID, Recording: recPath, Decision: "unsafe_flag", OK: true, ExitCode: exitOK,
	})
	if pty {
		fmt.Fprintln(console, "[UNSAFE RAW PTY SHELL] 已请求 PTY 交互会话。没有逐行安全门禁，所有输入将直接发送。")
		fmt.Fprintln(console, "  需要硬禁可在 lykod.json 设置 allowShell:false，或在 hub 加 -disable-shell；需要节点写保护请使用只读配置。")
		fmt.Fprintf(console, "  [session recording: redacted] %s\n", RedactForOutput(recPath))
		fmt.Fprintln(console, "  (Ctrl-] 本地离开并请求停止远端 shell；远端 exit / Ctrl-D 正常退出)")
	} else {
		fmt.Fprintln(console, "[UNSAFE RAW SHELL] 已进入不安全的有状态交互 Shell；入场后没有逐行安全门禁，所有输入将直接发送，审计中标记为 raw/unsafe-raw。")
		fmt.Fprintln(console, "  需要硬禁请使用 lykod -no-shell / lykohub -disable-shell；需要节点写保护请使用 lykod -read-only。")
		fmt.Fprintf(console, "  [session recording: redacted] %s\n", RedactForOutput(recPath))
		fmt.Fprintln(console, "  (:quit / exit 结束并落盘；Ctrl-C 清空当前行)")
	}
}

// handleShellLine 是原始交互 Shell 的唯一发送入口。入场后不再做逐行意图识别或 Tier 1 确认；
// 会话安全性来自入场 TTY/显式确认、强制脱敏录制与节点/服务端硬禁开关，而非逐行沙箱。
func (r *replState) handleShellLine(line string) {
	c := r.getC()
	agentID, shellID := c.cur, r.shellID
	rec := r.shellRec
	if rec == nil {
		stopErrText := ""
		if c != nil && agentID != "" && shellID != "" {
			if stopErr := c.send(&wa.Msg{T: "shell_stop", Agent: agentID, ID: shellID}); stopErr != nil {
				stopErrText = "; shell_stop send failed: " + stopErr.Error()
			}
		}
		closeErr := r.finishRawShell("record_error", "session recording unavailable")
		fmt.Fprintln(console, "\n[raw shell aborted: session recording unavailable]")
		errText := "raw shell session recording unavailable" + stopErrText
		if closeErr != nil {
			errText += "; session recording close: " + closeErr.Error()
		}
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "exec", Target: line,
			Session: shellID, GateTier: rawShellTier, GateRule: rawShellRule,
			Decision: "error", OK: false, ExitCode: exitFailed,
			Error: errText,
		})
		closeEntry := clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "shell_close", Target: shellID,
			Session: shellID, Decision: "record_error", OK: true, ExitCode: exitOK,
		}
		if closeErr != nil {
			closeEntry.Decision = "error"
			closeEntry.OK = false
			closeEntry.ExitCode = exitFailed
			closeEntry.Error = "close session recording: " + closeErr.Error()
		}
		activeAudit.Log(closeEntry)
		return
	}
	recPath := rec.Path()
	dec := gateDecision{
		Tier: rawShellTier, Rule: rawShellRule,
		Reason: "raw interactive shell has no per-line gate", Action: "exec", Cmd: line,
	}

	offline := c.agentByID(agentID) == nil
	if !r.shellOn || offline {
		reason := "session_changed"
		if offline {
			reason = "agent_offline"
		}
		r.finishRawShellReport(reason, "shell session closed before dispatch")
		fmt.Fprintln(console, "\n[raw shell session ended; line not sent]")
		activeAudit.Log(clientAuditEntry{
			Source: replShellAuditSource, Agent: agentID, Action: "exec", Target: line,
			Session: shellID, Recording: recPath, GateTier: rawShellTier, GateRule: rawShellRule,
			Decision: "denied", OK: false, ExitCode: exitDenied, Error: "shell session closed before dispatch",
		})
		return
	}

	if err := rec.recordInput(line, dec, "unsafe_send"); err != nil {
		r.abortRawShell("record_error", fmt.Errorf("record input: %w", err), clientAuditEntry{
			Agent: agentID, Action: "exec", Target: line, Session: shellID, Recording: recPath,
			GateTier: rawShellTier, GateRule: rawShellRule,
		})
		return
	}
	if err := c.send(&wa.Msg{T: "sin", Agent: agentID, ID: shellID, D: line}); err != nil {
		r.abortRawShell("send_error", fmt.Errorf("send sin: %w", err), clientAuditEntry{
			Agent: agentID, Action: "exec", Target: line, Session: shellID, Recording: recPath,
			GateTier: rawShellTier, GateRule: rawShellRule,
		})
		return
	}
	activeAudit.Log(clientAuditEntry{
		Source: replShellAuditSource, Agent: agentID, Action: "exec", Target: line,
		Session: shellID, Recording: recPath, GateTier: rawShellTier, GateRule: rawShellRule,
		Decision: "unsafe_send", OK: true, ExitCode: exitOK,
	})
}

func (r *replState) handleShellOutput(m wa.Msg) {
	rec := r.shellRec
	if rec == nil {
		r.abortRawShell("record_error", errors.New("session recording unavailable"), clientAuditEntry{Action: "shell_record"})
		return
	}
	if m.D != "" {
		if err := rec.recordOutput("stdout", m.D); err != nil {
			r.abortRawShell("record_error", fmt.Errorf("record output: %w", err), clientAuditEntry{Action: "shell_record"})
			return
		}
	}
	if m.E != "" {
		if err := rec.recordOutput("stderr", m.E); err != nil {
			r.abortRawShell("record_error", fmt.Errorf("record output: %w", err), clientAuditEntry{Action: "shell_record"})
			return
		}
	}
	if r.shellPTY {
		// Full PTY output already contains CRLF and terminal control sequences;
		// bypass the line editor/normalizer and write it verbatim.
		if m.D != "" {
			r.ptyWrite(m.D)
		}
		if m.E != "" {
			r.ptyWrite(m.E)
		}
		return
	}
	if m.D != "" {
		fmt.Fprint(console, m.D)
	}
	if m.E != "" {
		fmt.Fprint(console, m.E)
	}
}
