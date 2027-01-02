package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// 交互式 REPL（人工用）。脚本与自动化请用一次性子命令 + --json。
// 新手可直接输入 menu 打开一步步引导；老手用命令 + Tab 补全。

var replCommands = []string{
	"nodes", "agents", "list", "use", "exec", "shell", "get", "put", "ls", "stat",
	"jobs", "joblog", "jobkill", "sysinfo", "screenshot", "clip", "ping", "elevate",
	"pf", "vnc",
	"update", "keys", "revoke", "history", "menu", "wizard",
	"whoami", "status", "tasks", "clear", "reconnect", "help", "stop", "quit", "exit",
}

var curPfSess *pfSess // REPL 当前 pf 会话（pf stop 用）

var replHelp = map[string]string{
	"tasks":      "tasks                     查看 REPL 后台正在运行的 get/put 任务数",
	"nodes":      "nodes | agents | list     刷新并列出在线节点（* 标记当前目标）",
	"agents":     "agents | list | nodes     刷新并列出在线节点（* 标记当前目标）",
	"use":        "use <id|->                选择当前目标（在线 id 或唯一前缀；- 切回上一个）",
	"exec":       "exec [--async] [--timeout 60s] [-y] <cmd>  执行命令（经过三层安全门禁；Ctrl-C 可中断）",
	"shell":      "shell --unsafe [--pty|--line]  进入不安全 raw shell（需真实 TTY；兼容节点自动选择 PTY，Ctrl-] 离开；强制脱敏录制）；旧节点/其他节点回退逐行模式",
	"get":        "get [-r] [--resume] [--bg] [--parallel N] [-z] [--segments N] [--tar] [--sync] [--delete] [--skip-existing] <remote> [local]  下载（校验 sha256；--bg 后台不阻塞 REPL）",
	"put":        "put [-r] [--resume] [--bg] [--parallel N] [-z] [--tar] [--sync] [--skip-existing] <local> <remote>  上传（校验 sha256；--bg 后台不阻塞 REPL）",
	"ls":         "ls [-r] [path]            列出远端目录（-r 递归）",
	"stat":       "stat [--hash] <path>      查看远端文件信息（--hash 附带 sha256）",
	"jobs":       "jobs                      列出当前目标的异步任务",
	"joblog":     "joblog <job> [--follow]   查看异步任务输出",
	"jobkill":    "jobkill <job>             终止异步任务及其进程树",
	"sysinfo":    "sysinfo                   查看目标机系统信息",
	"screenshot": "screenshot [路径]         截取目标主屏并保存 PNG",
	"pf":         "pf -L 本地端口:host:端口 [-R 远端端口:host:端口] [-D 本地SOCKS5端口]  端口转发（Ctrl-C 退出并清理）",
	"vnc":        "vnc [--fps 10] [--q 45] [--scale 0.6] [--view] [--port P]  打开目标机屏幕查看器（关页或 vnc stop 结束）",
	"clip":       "clip get | clip set <文本>  读取/写入目标剪贴板",
	"ping":       "ping                      测当前目标延迟",
	"elevate":    "elevate                   请求提权（需门禁确认）",
	"update":     "update <本地 lykod.exe>   上传新二进制并原地替换重启（需门禁确认）",
	"keys":       "keys                      列出服务端凭据（前缀/角色/标签）",
	"revoke":     "revoke <label或key前缀>   吊销单台目标凭据（需门禁确认）",
	"history":    "history [条数] | history clear   查看/清空持久化历史",
	"menu":       "menu | wizard             新手引导菜单（一步步选，不用记命令）",
	"whoami":     "whoami | status           查看当前目标简要状态",
	"clear":      "clear                     清屏",
	"reconnect":  "reconnect                 手动重连服务端",
	"help":       "help [命令]               查看命令列表或某个命令的详细用法",
	"stop":       "stop                      让当前目标 lykod 优雅停止（不删文件；需门禁确认）",
	"quit":       "quit | exit | Ctrl-D      退出 REPL",
}

type replState struct {
	c              *ctl
	ed             *lineEditor
	opts           *options
	shellOn        bool
	shellPTY       bool
	ptyEndClean    bool
	ptyNodeEpoch   uint64
	ptyTargetEpoch uint64
	shellID        string
	shellRec       *shellRecorder
	shellSub       *request // raw shell's owned bounded inbox (see shell_inbox.go)
	shellTTY       func() bool
	prev           string
	quit           bool
	guidePrompt    string
	mu             sync.Mutex
	keyLabels      []string
}

func runREPL(c *ctl, o *options) {
	r := &replState{c: c, opts: o}
	r.ed = newLineEditor(r.complete)
	r.installHistoryGuard()
	r.ed.LoadHistory(defaultHistoryPath())
	console = r.ed.Writer()
	defer func() {
		console = os.Stdout
		r.ed.Close()
	}()
	r.run()
}

func (r *replState) getC() *ctl {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.c
}

func (r *replState) setC(c *ctl) {
	r.mu.Lock()
	r.c = c
	r.mu.Unlock()
}

func (r *replState) prompt() string {
	if r.guidePrompt != "" {
		return r.guidePrompt
	}
	if r.shellOn {
		return "unsafe-sh> "
	}
	c := r.getC()
	if c.cur == "" {
		return "lyko> "
	}
	if c.agentByID(c.cur) == nil {
		return c.cur + " (offline)> "
	}
	return c.cur + "> "
}

func (r *replState) confirmGateREPL(dec gateDecision, agentID string, autoYes bool) (string, bool) {
	source := "repl"
	shown := RedactGateForOutput(dec)
	switch dec.Tier {
	case tierAllow:
		return "auto_allow", true
	case tierDeny:
		fmt.Fprintf(console, "[gate: DENIED] rule=%s — %s\n", shown.Rule, shown.Reason)
		entry := clientAuditEntry{
			Source: source, Agent: agentID, Action: dec.Action, Target: dec.Cmd,
			GateTier: dec.Tier, GateRule: dec.Rule, Decision: "denied",
			OK: false, ExitCode: exitDenied, Error: dec.Reason,
		}
		activeAudit.Log(entry)
		return "denied", false
	case tierConfirm:
		if autoYes {
			return "flag_yes", true
		}
		fmt.Fprintf(console, "[gate: confirm] target=%s action=%s rule=%s\n  reason: %s\n", RedactForOutput(agentID), shown.Action, shown.Rule, shown.Reason)
		if shown.Cmd != "" {
			fmt.Fprintf(console, "  cmd:    %s\n", shown.Cmd)
		}
		ans, err := r.ask("Proceed? [y/N]", "n")
		r.guidePrompt = ""
		if err != nil {
			fmt.Fprintf(console, "[gate: confirmation error: %s]\n", RedactForOutput(err.Error()))
			entry := clientAuditEntry{
				Source: source, Agent: agentID, Action: dec.Action, Target: dec.Cmd,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: "error",
				OK: false, ExitCode: exitFailed, Error: err.Error(),
			}
			activeAudit.Log(entry)
			return "error", false
		}
		if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
			return "user_confirmed", true
		}
		fmt.Fprintln(console, "[cancelled]")
		entry := clientAuditEntry{
			Source: source, Agent: agentID, Action: dec.Action, Target: dec.Cmd,
			GateTier: dec.Tier, GateRule: dec.Rule, Decision: "user_declined",
			OK: false, ExitCode: exitDenied, Error: "cancelled by user",
		}
		activeAudit.Log(entry)
		return "user_declined", false
	default:
		return "denied", false
	}
}

// installHistoryGuard keeps raw shell input out of the ordinary editor and
// persistent history. Normal REPL commands remain recordable after leaving raw
// shell (the guard consults the live shellOn state on every submitted line).
func (r *replState) installHistoryGuard() {
	if r.ed == nil {
		return
	}
	r.ed.SetHistoryGuard(func(string) bool { return !r.shellOn })
}

func (r *replState) readLine() (string, error) {
	r.installHistoryGuard()
	r.ed.SetPrompt(r.prompt())
	type lineRes struct {
		line string
		err  error
	}
	ch := make(chan lineRes, 1)
	go func() {
		l, err := r.ed.ReadLine()
		ch <- lineRes{l, err}
	}()
	for {
		c := r.getC()
		var shellWake <-chan struct{}
		var shellSub *request
		if c != nil && r.shellOn && r.shellSub != nil {
			shellSub = r.shellSub
			// Snapshot before draining: a frame delivered during the drain closes
			// this snapshot and wakes the select below, so no exit is left unseen.
			shellWake = shellSub.changedChan()
			r.drainShellInbox(c, shellSub)
			if !r.shellOn || r.shellSub != shellSub {
				// Remote exit, error or inbox overflow ended the session while
				// draining. Clear the released inbox and keep waiting for input.
				continue
			}
		}
		select {
		case res := <-ch:
			return res.line, res.err
		case <-shellWake:
		case m, ok := <-c.msgCh:
			if !ok {
				// The connection read loop closes msgCh after dispatching every
				// frame. Drain the owned inbox once more so an exit already queued
				// behind the final output is not masked by the channel close.
				if r.shellOn && r.shellSub != nil {
					r.drainShellInbox(c, r.shellSub)
					if !r.shellOn {
						continue
					}
				}
				return "", errConnClosed
			}
			r.asyncMsg(m)
		}
	}
}

func (r *replState) run() {
	defer r.finishRawShellOnREPLExit("repl_exit", "REPL exited")
	printREPLBanner(console)
	for !r.quit {
		line, err := r.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(console, "")
				return
			}
			if errors.Is(err, errConnClosed) {
				r.finishRawShellReport("connection_closed", "connection closed")
				if !r.reconnect(false) {
					return
				}
				continue
			}
			fmt.Fprintln(console, "\ninput error:", RedactForOutput(err.Error()))
			return
		}
		r.handleLine(line)
		if r.shellOn && r.shellPTY {
			r.runPTYShell()
		}
	}
}

func (r *replState) reconnect(manual bool) bool {
	o := r.opts
	if o == nil {
		return false
	}
	backoff := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	if !manual {
		fmt.Fprintln(console, "[disconnected; reconnecting...]")
	}
	for i := 0; i < len(backoff); i++ {
		if i > 0 || manual {
			fmt.Fprintf(console, "[reconnect in %s...]\n", backoff[i])
			time.Sleep(backoff[i])
		}
		nc, err := dial(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure)
		if err == nil {
			r.setC(nc)
			nc.awaitAgents(2 * time.Second)
			fmt.Fprintln(console, "[reconnected]")
			r.ed.SetPrompt(r.prompt())
			return true
		}
		if manual {
			fmt.Fprintln(console, "reconnect:", RedactForOutput(err.Error()))
			return false
		}
	}
	fmt.Fprintln(console, "[reconnect failed; exiting]")
	return false
}

// asyncMsg 处理空闲/输入期间到达的推送消息（shell 输出、agent 上下线等）。
func (r *replState) asyncMsg(m wa.Msg) {
	c := r.getC()
	switch m.T {
	case "agents":
		// routeMsg already applied this notification in receive order.
		if r.shellOn && r.shellPTY && !r.ptySessionCurrent(c) {
			return
		}
		if r.shellOn && c.agentByID(c.cur) == nil {
			r.finishRawShellReport("agent_offline", "target agent went offline")
			fmt.Fprintln(console, "\n[agent went offline; left shell]")
		}
		r.ed.SetPrompt(r.prompt())
	case "sout":
		if r.shellOn && m.ID == r.shellID {
			r.handleShellOutput(m)
		}
	case "shell_exit":
		if r.shellOn && m.ID == r.shellID {
			if r.shellPTY {
				r.ptyEndClean = true
			}
			r.finishRawShellReport("remote_exit", "remote shell exited")
			fmt.Fprintln(console, "\n[shell exited]")
			r.ed.SetPrompt(r.prompt())
		}
	case "out":
		fmt.Fprint(console, m.D)
	case "eout":
		fmt.Fprint(console, m.E)
	case "exit":
		fmt.Fprintf(console, "\n[exit %d]\n", m.Code)
	case "err":
		if r.shellOn && m.ID == r.shellID {
			r.finishRawShellReport("remote_error", redactLongHexForDisplay(m.Msg))
			r.ed.SetPrompt(r.prompt())
		}
		fmt.Fprintf(console, "\n[err] %s\n", redactLongHexForDisplay(m.Msg))
	case "msg":
		fmt.Fprintf(console, "\n[agent] %s\n", redactLongHexForDisplay(m.Msg))
	}
}

func printREPLBanner(w io.Writer) {
	fmt.Fprintln(w, "lyko REPL — 输入 menu 打开新手引导，help 查看全部命令")
	fmt.Fprintln(w, "提示: Tab 补全、Up/Down 历史、Ctrl-R 搜索历史、Ctrl-C 中断命令、Ctrl-D 退出")
}

// ---------- 参数解析辅助 ----------

var (
	replBgSeq int32
	replBgRun int32
)

func repError(errStr string, code int) bool {
	if code == exitOK && errStr == "" {
		return false
	}
	if errStr != "" {
		fmt.Fprintf(console, "[err] %s\n", redactLongHexForDisplay(errStr))
	} else {
		fmt.Fprintf(console, "[err] code %d\n", code)
	}
	return true
}

func (r *replState) handleLine(line string) {
	if r.shellOn && r.shellPTY {
		// Full PTY sessions receive raw bytes in runPTYShell, not REPL lines.
		return
	}
	if r.shellOn {
		control := strings.TrimSpace(line)
		if control == ":quit" || control == ":q" || control == "exit" {
			c := r.getC()
			sid := r.shellID
			if stopErr := c.send(&wa.Msg{T: "shell_stop", Agent: c.cur, ID: sid}); stopErr != nil {
				safeStopErr := RedactForOutput(stopErr.Error())
				fmt.Fprintf(console, "\n[shell stop send failed: %s]\n", safeStopErr)
				r.finishRawShellReportResult("local_quit", "left raw shell; shell_stop send failed: "+safeStopErr, false)
				return
			}
			r.finishRawShellReport("local_quit", "left raw shell")
			return
		}
		if control == ":clear" {
			r.clearScreen()
			return
		}
		r.handleShellLine(line)
		return
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	fields := strings.Fields(line)
	invoked := fields[0]
	rest := strings.TrimSpace(line[len(invoked):])
	// Raw shell has its own strict entry contract and its lines are never
	// parsed as REPL commands. Do not add per-line option validation inside it.
	if invoked == "shell" {
		r.cmdRawShell(rest)
		return
	}
	// Resolve command aliases and validate every local option before dispatch,
	// ensureAgent, background task creation, dialing, or audit writes.
	in, ierr := parseREPLIntent(invoked, rest)
	if ierr != nil {
		fmt.Fprintln(console, redactLongHexForDisplay(ierr.Error()))
		return
	}
	if !in.Implemented {
		if in.Known {
			fmt.Fprintf(console, "command %q is not available in the interactive REPL; use the standalone CLI: lyko %s ...\n", redactLongHexForDisplay(invoked), in.Action)
		} else {
			fmt.Fprintf(console, "unknown command %q (输入 menu 看引导，help 看命令)\n", redactLongHexForDisplay(invoked))
		}
		return
	}
	cmd := in.Action
	switch cmd {
	case "help":
		r.printHelp(rest)
	case "menu":
		r.runGuide()
	case "nodes":
		c := r.getC()
		c.awaitAgents(2 * time.Second)
		r.printAgents()
		r.ed.SetPrompt(r.prompt())
	case "use":
		r.cmdUse(strings.Join(in.Args, " "))
		r.ed.SetPrompt(r.prompt())
	case "whoami":
		c := r.getC()
		if c.cur == "" || c.agentByID(c.cur) == nil {
			fmt.Fprintln(console, "no active target; use <id> first")
			break
		}
		for _, a := range c.agentSnapshot() {
			if a.ID == c.cur {
				fmt.Fprintf(console, "id=%s user=%s host=%s arch=%s ver=%s elevated=%v integrity=%s adminGroup=%v elevType=%s\n",
					a.ID, a.User, a.Host, a.Arch, a.Ver, a.Elevated, a.Integrity, a.AdminGroup, a.ElevationType)
				break
			}
		}
	case "exec":
		if in.Body == "" {
			fmt.Fprintln(console, "usage: exec [--async] [--timeout 60s] [-y] <cmd>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateExec(in.Body)
		decision, ok := r.confirmGateREPL(dec, c.cur, in.Bools["yes"])
		if !ok {
			break
		}
		start := time.Now()
		if in.Bools["async"] {
			res, code := c.execAsync(c.cur, in.Body)
			activeAudit.Log(clientAuditEntry{
				Source: "repl", Agent: c.cur, Action: "exec_async", Target: in.Body,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
				OK: code == exitOK, ExitCode: code, ElapsedMs: time.Since(start).Milliseconds(), Error: res.Error,
			})
			if !repError(res.Error, code) {
				fmt.Fprintf(console, "job %s started (%s)\n", res.Job, res.State)
			}
		} else {
			res := r.execStream(in.Body, in.durationVal("timeout", 60*time.Second))
			// 远端 err 已由 dispatch 打印；发送失败/超时/^C 取消结果在这里如实提示。
			if res.status != execStatusRemoteErr && res.errText != "" {
				repError(res.errText, res.code)
			}
			activeAudit.Log(clientAuditEntry{
				Source: "repl", Agent: c.cur, Action: "exec", Target: in.Body,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
				OK: res.code == exitOK && res.errText == "", ExitCode: res.code,
				ElapsedMs: time.Since(start).Milliseconds(), Error: res.errText,
			})
		}
	case "ls":
		if !r.ensureAgent() {
			break
		}
		path := "."
		if len(in.Args) > 0 {
			path = in.Args[0]
		}
		c := r.getC()
		res, code := c.listDir(c.cur, path, in.Bools["recursive"], in.durationVal("timeout", 30*time.Second))
		if !repError(res.Error, code) {
			for _, e := range res.Entries {
				if e.Dir {
					fmt.Fprintf(console, "%-12s %s\n", "<DIR>", e.Name)
				} else {
					fmt.Fprintf(console, "%-12d %s\n", e.Size, e.Name)
				}
			}
			fmt.Fprintf(console, "(%d entries)\n", res.Count)
		}
	case "stat":
		if len(in.Args) < 1 || !r.ensureAgent() {
			if len(in.Args) < 1 {
				fmt.Fprintln(console, "usage: stat [--hash] <path>")
			}
			break
		}
		res, code := r.getC().statPath(r.getC().cur, in.Args[0], in.Bools["hash"], in.durationVal("timeout", 30*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "size=%d dir=%v mtime=%d sha256=%s\n", res.Size, res.Dir, res.MTime, res.SHA256)
		}
	case "get":
		if len(in.Args) < 1 {
			fmt.Fprintln(console, "usage: get [-r] [--resume] [--bg] [--parallel N] [--tar] [--sync] [--delete] <remote> [local]")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		aid, remote := c.currentAgent(), in.Args[0]
		local := ""
		if len(in.Args) >= 2 {
			local = in.Args[1]
		}
		nw := in.intVal("parallel", transferParallel)
		rec := in.Bools["recursive"]
		xopts := xferOpts{
			Resume: in.Bools["resume"], Compress: in.Bools["compress"],
			Segments: in.intVal("segments", 0), SkipExisting: in.Bools["skip-existing"], Overwrite: in.Bools["overwrite"],
			Tar: in.Bools["tar"], Sync: in.Bools["sync"], Checksum: in.Bools["checksum"], Delete: in.Bools["delete"],
			Parallel: nw, AuditSource: "repl",
			Path: pathPolicy{RelayOnly: in.Bools["relay"], URelayOnly: in.Bools["urelay"]},
		}
		opTimeout := in.durationVal("timeout", 10*time.Minute)
		var xferApproval *approval
		// F4：--delete 绝不先用 evaluateAction("sync-delete", remote) 以未绑定计划的旧目标放行。
		// 必须先把显式本地根与远端清单固化为确定性计划，再由门禁确认计划本身
		// （syncDeletePlanDecision(plan) 绑定 remote/local 根与计划摘要）；--bg 同样先完成
		// 计划构建与确认，之后后台协程只执行已批准的计划。
		if xopts.Delete {
			if !rec || !xopts.Sync || xopts.Tar {
				fmt.Fprintln(console, "usage: get --delete requires -r --sync and an explicit non-current local directory (not --tar); nothing was deleted")
				break
			}
			if len(in.Args) < 2 || strings.TrimSpace(local) == "" {
				fmt.Fprintln(console, "usage: get --delete requires an explicit local directory: get -r --sync --delete <remote> <local>; nothing was deleted")
				break
			}
			plan, perr := c.planSyncDelete(aid, remote, local, opTimeout, xopts)
			if perr != nil {
				fmt.Fprintf(console, "[err] sync-delete plan: %s\n", RedactForOutput(perr.Error()))
				break
			}
			xopts.DeletePlan = plan
			ap, aerr := newApproval(c, r, aid, "sync-delete", remote, local, xopts)
			if aerr != nil {
				fmt.Fprintf(console, "[err] sync-delete approval: %s\n", RedactForOutput(aerr.Error()))
				break
			}
			xferApproval = ap
			dec := syncDeletePlanDecision(plan)
			if _, ok := r.confirmGateREPL(dec, aid, in.Bools["yes"]); !ok {
				break
			}
			if verr := xferApproval.validateFor("sync-delete", remote, local, xopts); verr != nil {
				fmt.Fprintf(console, "[err] sync-delete approval invalid: %s\n", RedactForOutput(verr.Error()))
				break
			}
		} else {
			ap, aerr := newApproval(c, r, aid, "get", remote, local, xopts)
			if aerr != nil {
				fmt.Fprintf(console, "[err] get approval: %s\n", RedactForOutput(aerr.Error()))
				break
			}
			xferApproval = ap
		}
		runOne := func() string {
			if xferApproval == nil {
				return "[get FAILED] approval missing; nothing was sent"
			}
			action := "get"
			if xopts.Delete {
				action = "sync-delete"
			}
			if verr := xferApproval.validateFor(action, remote, local, xopts); verr != nil {
				return "[get FAILED] approval invalid: " + verr.Error()
			}
			if xopts.Delete {
				res, _ := c.getTreeSyncDelete(aid, remote, local, 0, opTimeout, xopts)
				if !res.OK {
					detail := res.Error
					if len(res.Errors) > 0 {
						if detail != "" {
							detail += "; "
						}
						detail += strings.Join(res.Errors, "; ")
					}
					return "[sync-delete FAILED] " + detail
				}
				return fmt.Sprintf("[sync-delete] downloaded %d files, %d bytes -> %s; deleted %d/%d planned, skipped %d",
					res.Files, res.Bytes, res.Local, res.Deleted, res.DeletePlanned, res.Skipped)
			}
			if rec {
				res, _ := c.getTree(aid, remote, local, 0, opTimeout, xopts)
				if !res.OK {
					return "[get FAILED] " + strings.Join(res.Errors, "; ")
				}
				msg := fmt.Sprintf("[downloaded %d files, %d bytes -> %s] skipped=%d", res.Files, res.Bytes, res.Local, res.Skipped)
				if res.PathNote != "" {
					msg += " (" + res.PathNote + ")"
				}
				return msg
			}
			loc := local
			if loc == "" {
				loc = baseName(remote)
			}
			off := int64(0)
			if in.Bools["resume"] {
				if st, err := os.Stat(loc); err == nil {
					off = st.Size()
				}
			}
			res, _ := c.getJSON(aid, remote, loc, off, 0, opTimeout, xopts)
			if !res.OK {
				return "[get FAILED] " + res.Error
			}
			return fmt.Sprintf("[downloaded %d bytes -> %s mode=%s elapsed=%dms]", res.Size, res.Local, res.Mode, res.ElapsedMs)
		}
		if in.Bools["bg"] {
			id := atomic.AddInt32(&replBgSeq, 1)
			atomic.AddInt32(&replBgRun, 1)
			fmt.Fprintf(console, "[bg #%d started] get %s (提示符可继续输入其它命令，输入 tasks 查看后台数)\n", id, remote)
			go func() {
				defer atomic.AddInt32(&replBgRun, -1)
				msg := runOne()
				fmt.Fprintf(console, "\n[bg #%d done] %s\n", id, RedactForOutput(msg))
			}()
		} else {
			fmt.Fprintln(console, RedactForOutput(runOne()))
		}
	case "put":
		if len(in.Args) < 2 {
			fmt.Fprintln(console, "usage: put [-r] [--resume] [--bg] [--parallel N] <local> <remote>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		aid, loc, rem := c.currentAgent(), in.Args[0], in.Args[1]
		nw := in.intVal("parallel", transferParallel)
		rec := in.Bools["recursive"]
		xopts := xferOpts{
			Resume: in.Bools["resume"], Compress: in.Bools["compress"],
			Segments: in.intVal("segments", 0), SkipExisting: in.Bools["skip-existing"], Overwrite: in.Bools["overwrite"],
			Tar: in.Bools["tar"], Sync: in.Bools["sync"], Checksum: in.Bools["checksum"],
			Parallel: nw, AuditSource: "repl",
			Path: pathPolicy{RelayOnly: in.Bools["relay"], URelayOnly: in.Bools["urelay"]},
		}
		opTimeout := in.durationVal("timeout", 10*time.Minute)
		ap, aerr := newApproval(c, r, aid, "put", rem, loc, xopts)
		if aerr != nil {
			fmt.Fprintf(console, "[err] put approval: %s\n", RedactForOutput(aerr.Error()))
			break
		}
		runOne := func() string {
			if verr := ap.validateFor("put", rem, loc, xopts); verr != nil {
				return "[put FAILED] approval invalid: " + verr.Error()
			}
			if rec {
				// B5/B1: bind the tree approval at the root; putTree validates it
				// before any remote dispatch and derives per-file approvals that
				// inherit the frozen connection/target epoch for each putJSON.
				res, _ := c.putTree(aid, loc, rem, 0, opTimeout, xopts, withPutApproval(ap))
				if !res.OK {
					detail := strings.Join(res.Errors, "; ")
					if res.Error != "" && !strings.Contains(detail, res.Error) {
						if detail != "" {
							detail += "; "
						}
						detail += res.Error
					}
					return "[put FAILED] " + detail
				}
				msg := fmt.Sprintf("[uploaded %d files, %d bytes -> %s] skipped=%d", res.Files, res.Bytes, res.Remote, res.Skipped)
				if res.PathNote != "" {
					msg += " (" + res.PathNote + ")"
				}
				return msg
			}
			// B5: pass the REPL approval (target epoch/conn/action/source/target/options)
			// into the put orchestrator; any target switch before dispatch or
			// before a fallback makes the operation fail closed with zero new
			// business requests.
			res, _ := c.putJSON(aid, loc, rem, 0, opTimeout, xopts, withPutApproval(ap))
			if !res.OK {
				return "[put FAILED] " + res.Error
			}
			return fmt.Sprintf("[uploaded %d bytes -> %s mode=%s elapsed=%dms]", res.Size, res.Remote, res.Mode, res.ElapsedMs)
		}
		if in.Bools["bg"] {
			id := atomic.AddInt32(&replBgSeq, 1)
			atomic.AddInt32(&replBgRun, 1)
			fmt.Fprintf(console, "[bg #%d started] put %s (提示符可继续输入其它命令)\n", id, loc)
			go func() {
				defer atomic.AddInt32(&replBgRun, -1)
				msg := runOne()
				fmt.Fprintf(console, "\n[bg #%d done] %s\n", id, RedactForOutput(msg))
			}()
		} else {
			fmt.Fprintln(console, RedactForOutput(runOne()))
		}
	case "tasks":
		fmt.Fprintf(console, "[background transfers running: %d]\n", atomic.LoadInt32(&replBgRun))
	case "sysinfo":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.sysinfo(c.cur, in.durationVal("timeout", 30*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintln(console, string(res.Sysinfo))
		}
	case "screenshot":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.screenshot(c.cur, strings.Join(in.Args, " "), in.durationVal("timeout", 60*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[screenshot] %s (%d bytes)\n", res.Path, res.Size)
		}
	case "pf":
		if len(in.Args) >= 1 && (in.Args[0] == "stop" || in.Args[0] == "close") {
			if curPfSess != nil {
				curPfSess.close()
				fmt.Fprintln(console, "[pf] 已请求停止")
			} else {
				fmt.Fprintln(console, "[pf] 当前无 pf 会话")
			}
			break
		}
		var specs []pfSpec
		bad := false
		for _, mode := range []string{"L", "R", "D"} {
			for _, s := range in.Lists[mode] {
				sp, err := parsePfSpec(mode, s)
				if err != nil {
					fmt.Fprintln(console, "error:", RedactForOutput(err.Error()))
					bad = true
					break
				}
				specs = append(specs, sp)
			}
		}
		if bad || len(specs) == 0 {
			fmt.Fprintln(console, "usage: pf -L 本地端口:host:端口 [-R 远端端口:host:端口] [-D 本地端口] | pf stop")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		sess := newPfSess(c, c.cur, specs)
		curPfSess = sess
		id := atomic.AddInt32(&replBgSeq, 1)
		atomic.AddInt32(&replBgRun, 1)
		fmt.Fprintf(console, "[bg #%d started] pf %s（输入 pf stop 停止）\n", id, sess.statusText())
		go func() {
			defer atomic.AddInt32(&replBgRun, -1)
			err := sess.run(func(f2 string, a ...interface{}) {
				fmt.Fprintf(console, f2+"\n", a...)
			})
			curPfSess = nil
			if err != nil {
				fmt.Fprintf(console, "\n[bg #%d pf FAILED] %s\n", id, RedactForOutput(err.Error()))
			} else {
				fmt.Fprintf(console, "\n[bg #%d pf 已结束]\n", id)
			}
		}()
	case "vnc":
		if len(in.Args) >= 1 && in.Args[0] == "stop" {
			if viewer := curVncViewer.Load(); viewer != nil {
				viewer.stopOnce.Do(func() { close(viewer.stop) })
				fmt.Fprintln(console, "[vnc] 已请求停止")
			} else {
				fmt.Fprintln(console, "[vnc] 当前无 vnc 会话")
			}
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		opts := vncOpts{
			FPS:      in.intVal("fps", 10),
			Q:        in.intVal("quality", 45),
			Scale:    0.6,
			ViewOnly: in.Bools["view"],
			Port:     in.intVal("port", 0),
			Timeout:  in.durationVal("timeout", 2*time.Hour),
		}
		if s := in.Values["scale"]; s != "" {
			if v, err := strconv.ParseFloat(s, 64); err == nil && v >= 0.25 && v <= 1 {
				opts.Scale = v
			}
		}
		id := atomic.AddInt32(&replBgSeq, 1)
		atomic.AddInt32(&replBgRun, 1)
		agentID := c.cur
		fmt.Fprintf(console, "[bg #%d started] vnc %s（浏览器将自动打开；关闭查看器页面或输入 vnc stop 结束）\n", id, agentID)
		go func() {
			defer atomic.AddInt32(&replBgRun, -1)
			err := c.vncOpen(agentID, opts, func(f2 string, a ...interface{}) {
				fmt.Fprintf(console, f2+"\n", a...)
			})
			if err != nil {
				fmt.Fprintf(console, "\n[bg #%d vnc FAILED] %s\n", id, RedactForOutput(err.Error()))
			} else {
				fmt.Fprintf(console, "\n[bg #%d vnc 会话结束]\n", id)
			}
		}()
	case "jobs":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.listJobs(c.cur, in.durationVal("timeout", 15*time.Second))
		if !repError(res.Error, code) {
			if len(res.Jobs) == 0 {
				fmt.Fprintln(console, "(no jobs)")
			} else {
				fmt.Fprintf(console, "%-10s %-8s %-5s %-10s %9s %9s %s\n", "JOB", "STATE", "EXIT", "ELAPSED", "OUT", "ERR", "CMD")
				for _, j := range res.Jobs {
					fmt.Fprintf(console, "%-10s %-8s %-5d %-10s %9d %9d %s\n", j.Job, j.State, j.Exit,
						fmt.Sprintf("%.1fs", float64(j.ElapsedMs)/1000), j.OutBytes, j.ErrBytes, j.Cmd)
				}
			}
		}
	case "joblog":
		if len(in.Args) < 1 {
			fmt.Fprintln(console, "usage: joblog <job> [--follow] [--timeout 60s]")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		overall := in.durationVal("timeout", 60*time.Second)
		if in.Bools["follow"] {
			overall = 0 // follow 默认等到 job 结束
		}
		res, code := c.jobLog(c.cur, in.Args[0], in.Bools["follow"], overall, 1<<20)
		if !repError(res.Error, code) {
			if res.Stdout != "" {
				fmt.Fprintln(console, strings.TrimRight(res.Stdout, "\r\n"))
			}
			if res.Stderr != "" {
				fmt.Fprintln(console, strings.TrimRight(res.Stderr, "\r\n"))
			}
			state := res.State
			if res.Exit != nil {
				state += fmt.Sprintf(" (exit %d)", *res.Exit)
			}
			fmt.Fprintf(console, "[job %s %s]\n", res.Job, state)
		}
	case "jobkill":
		if len(in.Args) < 1 {
			fmt.Fprintln(console, "usage: jobkill <job>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.jobKill(c.cur, in.Args[0], in.durationVal("timeout", 15*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "job %s: %s\n", res.Job, res.State)
		}
	case "clip":
		if len(in.Args) < 1 || (in.Args[0] != "get" && in.Args[0] != "set") {
			fmt.Fprintln(console, "usage: clip get | clip set <文本>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		op := in.Args[0]
		txt := strings.TrimSpace(strings.Join(in.Args[1:], " "))
		res, code := r.getC().clipOp(r.getC().cur, op, txt, in.durationVal("timeout", 15*time.Second))
		if !repError(res.Error, code) {
			if op == "get" {
				fmt.Fprintln(console, res.Text)
			} else {
				fmt.Fprintln(console, "ok")
			}
		}
	case "ping":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.doPingJSON(c.cur, in.durationVal("timeout", 5*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "%s rtt %dms\n", res.Agent, res.RttMs)
		}
	case "elevate":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateAction("elevate", c.cur)
		decision, ok := r.confirmGateREPL(dec, c.cur, in.Bools["yes"])
		if !ok {
			break
		}
		res, code := c.doElevateJSON(c.cur, in.durationVal("timeout", 10*time.Second))
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Agent: c.cur, Action: "elevate", GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[elevate] %s\n", res.Message)
		}
	case "update":
		if len(in.Args) < 1 {
			fmt.Fprintln(console, "usage: update <本地 lykod.exe>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateAction("update", in.Args[0])
		decision, ok := r.confirmGateREPL(dec, c.cur, in.Bools["yes"])
		if !ok {
			break
		}
		res, code := c.doUpdate(c.cur, in.Args[0], in.durationVal("timeout", 3*time.Minute))
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Agent: c.cur, Action: "update", Target: in.Args[0], GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[updated %s ver=%s staged=%d bytes]\n", res.Agent, res.Ver, res.Size)
		}
	case "keys":
		r.cmdKeys()
	case "revoke":
		target := in.RawTarget
		if target == "" {
			fmt.Fprintln(console, "usage: revoke <label或key前缀>")
			break
		}
		// Gate/display/audit copies are built for the revoke operation type;
		// cmdRevoke still sends the exact original target to the hub.
		shown := revokeDisplayTarget(target)
		dec := evaluateAction("revoke", shown)
		decision, ok := r.confirmGateREPL(dec, "", in.Bools["yes"])
		if !ok {
			break
		}
		outcome := r.cmdRevoke(target)
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Action: "revoke", Target: shown, GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: outcome.ok, ExitCode: outcome.code, Error: outcome.errText,
		})
	case "history":
		arg := strings.TrimSpace(strings.Join(in.Args, " "))
		if arg == "clear" || in.Bools["c"] {
			r.ed.ClearHistory()
			fmt.Fprintln(console, "[history cleared]")
		} else {
			n := 30
			if arg != "" {
				if v, err := parseDur(arg); err == nil && v > 0 {
					// 允许 history 20
				}
			}
			if arg != "" && isAllDigits(arg) {
				fmt.Sscanf(arg, "%d", &n)
			}
			for _, ln := range r.ed.historyLines(n) {
				fmt.Fprintln(console, ln)
			}
		}
	case "clear":
		r.clearScreen()
	case "reconnect":
		r.reconnect(true)
	case "stop":
		c := r.getC()
		if c.cur == "" {
			fmt.Fprintln(console, "no target; use <id> first")
			break
		}
		dec := evaluateAction("stop", c.cur)
		decision, ok := r.confirmGateREPL(dec, c.cur, in.Bools["yes"])
		if !ok {
			break
		}
		res, code := c.doBye(c.cur)
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Agent: c.cur, Action: "stop", GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if code == exitOK {
			fmt.Fprintf(console, "[stop] %s is offline\n", res.Agent)
		} else {
			fmt.Fprintln(console, "stop:", RedactForOutput(res.Error))
		}
	case "quit":
		r.quit = true
	default:
		fmt.Fprintf(console, "unknown command %q (输入 menu 看引导，help 看命令)\n", redactLongHexForDisplay(invoked))
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func fmtDurationMs(ms int64) string {
	return fmt.Sprintf("%dms", ms)
}

func (r *replState) clearScreen() {
	if r.ed.raw {
		fmt.Fprint(console, "\033[2J\033[H")
	} else {
		fmt.Fprintln(console, "")
	}
}

// cmdUse 切换当前目标：只接受在线 agent 的 id（精确匹配或唯一前缀）。use - 切回上一个目标。
func (r *replState) cmdUse(arg string) {
	c := r.getC()
	if arg == "-" {
		if r.prev == "" {
			fmt.Fprintln(console, "use: no previous target")
			return
		}
		arg = r.prev
	}
	if arg == "" {
		cur := c.currentAgent()
		if cur == "" {
			fmt.Fprintf(console, "current: (none)  online: %s\n", c.ids())
			return
		}
		st := "online"
		if c.agentByID(cur) == nil {
			st = "offline"
		}
		fmt.Fprintf(console, "current: %s (%s)  online: %s\n", cur, st, c.ids())
		return
	}
	var hit []string
	for _, a := range c.agentSnapshot() {
		if a.ID == arg {
			hit = []string{a.ID}
			break
		}
		if strings.HasPrefix(a.ID, arg) {
			hit = append(hit, a.ID)
		}
	}
	switch len(hit) {
	case 0:
		fmt.Fprintf(console, "use: no online agent %q (online: %s; run 'agents' to refresh)\n", RedactForOutput(arg), c.ids())
	case 1:
		cur := c.currentAgent()
		if cur != "" && cur != hit[0] {
			r.prev = cur
		}
		c.setCurrentAgent(hit[0])
		fmt.Fprintf(console, "using %s\n", c.currentAgent())
	default:
		fmt.Fprintf(console, "use: %q is ambiguous: %s\n", RedactForOutput(arg), strings.Join(hit, ", "))
	}
}

func (r *replState) ensureAgent() bool {
	c := r.getC()
	list := c.agentSnapshot()
	cur := c.currentAgent()
	if cur != "" {
		if c.agentByID(cur) != nil {
			return true
		}
		if len(list) == 1 {
			fmt.Fprintf(console, "(%s is offline; switched to %s)\n", cur, list[0].ID)
			c.setCurrentAgent(list[0].ID)
			r.ed.SetPrompt(r.prompt())
			return true
		}
		if len(list) == 0 {
			fmt.Fprintf(console, "%s is offline and no agent is online\n", cur)
			return false
		}
		fmt.Fprintf(console, "%s is offline; pick one with: use <id>  (online: %s)\n", cur, c.ids())
		return false
	}
	if len(list) == 1 {
		c.setCurrentAgent(list[0].ID)
		r.ed.SetPrompt(r.prompt())
		return true
	}
	if len(list) == 0 {
		fmt.Fprintln(console, "no agent online")
		return false
	}
	fmt.Fprintf(console, "multiple agents online, pick one: use <id>  (online: %s)\n", c.ids())
	return false
}

func (r *replState) printAgents() {
	list := r.getC().agentSnapshot()
	if len(list) == 0 {
		fmt.Fprintln(console, "(no agent online)")
		return
	}
	fmt.Fprintf(console, "%-19s %-10s %-5s %-9s %-5s %-8s %-7s %-6s %s\n", "ID", "USER", "ELEV", "INTEGRITY", "ADM", "TYPE", "ARCH", "VER", "HOST")
	for _, a := range list {
		mark := " "
		if a.ID == r.getC().cur {
			mark = "*"
		}
		fmt.Fprintf(console, "%s%-18s %-10s %-5v %-9s %-5v %-8s %-7s %-6s %s\n", mark, a.ID, a.User, a.Elevated, a.Integrity, a.AdminGroup, a.ElevationType, a.Arch, a.Ver, a.Host)
	}
}

func (r *replState) printHelp(arg string) {
	if arg != "" {
		if line, ok := replHelp[strings.ToLower(arg)]; ok {
			fmt.Fprintln(console, line)
			return
		}
		fmt.Fprintf(console, "unknown command %q\n", RedactForOutput(arg))
		return
	}
	fmt.Fprintln(console, "commands (输入 menu 打开新手引导；help <命令> 看单条用法):")
	var keys []string
	for k := range replHelp {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintln(console, "  "+replHelp[k])
	}
	fmt.Fprintln(console, "按键: Tab 补全、Up/Down 历史、Ctrl-R 搜索历史、Ctrl-C 中断命令、Ctrl-D 退出")
}

// complete 是 Tab 补全：命令位补全命令名，use/revoke/put/update 补全对应参数。
func (r *replState) complete(buf []rune, cur int) ([]rune, int, []string) {
	start := cur
	for start > 0 && buf[start-1] != ' ' {
		start--
	}
	prefix := string(buf[start:cur])
	before := strings.TrimSpace(string(buf[:start]))
	fields := strings.Fields(string(buf[:start]))
	cmd := ""
	if len(fields) > 0 {
		cmd = fields[0]
	}
	var pool []string
	switch {
	case before == "":
		pool = replCommands
	case before == "help" || before == "?":
		pool = replCommands
	case before == "use":
		c := r.getC()
		for _, a := range c.agentSnapshot() {
			pool = append(pool, a.ID)
		}
	case before == "revoke":
		r.mu.Lock()
		pool = append(pool, r.keyLabels...)
		r.mu.Unlock()
	case (cmd == "put" || cmd == "update") && len(fields) >= 1:
		return r.completeLocalPath(buf, start, cur, prefix)
	default:
		return buf, cur, nil
	}
	var cands []string
	for _, p := range pool {
		if strings.HasPrefix(p, prefix) && !strings.Contains(p, " ") {
			cands = append(cands, p)
		}
	}
	if len(cands) == 0 {
		return buf, cur, nil
	}
	sort.Strings(cands)
	if len(cands) == 1 {
		rep := []rune(cands[0])
		nb := append([]rune{}, buf[:start]...)
		nb = append(nb, rep...)
		nb = append(nb, buf[cur:]...)
		nc := start + len(rep)
		if before == "" {
			nb = append(nb, 0)
			copy(nb[nc+1:], nb[nc:])
			nb[nc] = ' '
			nc++
		}
		return nb, nc, nil
	}
	lcp := commonPrefix(cands)
	if len([]rune(lcp)) > len([]rune(prefix)) {
		rep := []rune(lcp)
		nb := append([]rune{}, buf[:start]...)
		nb = append(nb, rep...)
		nb = append(nb, buf[cur:]...)
		return nb, start + len(rep), nil
	}
	return buf, cur, cands
}

func (r *replState) completeLocalPath(buf []rune, start, cur int, prefix string) ([]rune, int, []string) {
	dir := filepath.Dir(prefix)
	base := filepath.Base(prefix)
	if prefix == "" {
		dir, base = ".", ""
	}
	if strings.HasSuffix(prefix, string(os.PathSeparator)) {
		dir, base = prefix, ""
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return buf, cur, nil
	}
	var cands []string
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, base) {
			continue
		}
		p := filepath.Join(dir, name)
		if e.IsDir() {
			p += string(os.PathSeparator)
		}
		cands = append(cands, p)
	}
	if len(cands) == 0 {
		return buf, cur, nil
	}
	sort.Strings(cands)
	if len(cands) == 1 {
		rep := []rune(cands[0])
		nb := append([]rune{}, buf[:start]...)
		nb = append(nb, rep...)
		nb = append(nb, buf[cur:]...)
		return nb, start + len(rep), nil
	}
	lcp := commonPrefix(cands)
	if len([]rune(lcp)) > len([]rune(prefix)) {
		rep := []rune(lcp)
		nb := append([]rune{}, buf[:start]...)
		nb = append(nb, rep...)
		nb = append(nb, buf[cur:]...)
		return nb, start + len(rep), nil
	}
	return buf, cur, cands
}

func commonPrefix(list []string) string {
	if len(list) == 0 {
		return ""
	}
	p := []rune(list[0])
	for _, s := range list[1:] {
		rs := []rune(s)
		n := len(p)
		if len(rs) < n {
			n = len(rs)
		}
		i := 0
		for i < n && p[i] == rs[i] {
			i++
		}
		p = p[:i]
	}
	return string(p)
}

// ---------- 流式执行 + Ctrl-C / 超时中断 ----------

// replExecResult 是一次 REPL 流式 exec 的结论：与 doExecJSON 对齐的“请求是否发出、
// 取消处于哪个阶段、终态是否确认、远端是否可能仍在运行”语义，用于真实提示与审计。
// 终态判定来自共享的 exec_state.go（reduceExec），不再有 REPL 专属的第二套逻辑。
// stdout/stderr/truncated 仅作为同包测试的 parity 观测字段，不进入审计或 JSON 输出。
type replExecResult struct {
	code          int
	errText       string
	status        string
	request       string
	cancel        string
	terminal      bool
	resultUnknown bool
	exit          *int
	stdout        string
	stderr        string
	truncated     bool
}

const replExecInterrupted = "interrupted"

// replExecMaxOut 是 REPL exec 的输出保留上限，默认与 CLI（1<<20）一致；
// 仅测试可缩短以验证与 CLI 相同的截断规则。
var replExecMaxOut = 1 << 20

func (r *replState) execStream(cmd string, timeout time.Duration) replExecResult {
	c := r.getC()
	id := c.nextRequestID("e")
	agent := c.cur
	maxOut := replExecMaxOut
	// One explicit budget covers the write-queue/write and the reply wait below;
	// timeout<=0 keeps the legacy explicit-unlimited meaning (REPL --timeout 0).
	budget := c.budgetFrom(timeout, true)
	// Register the request subscription before sending; terminal handling lives
	// only on this subscription (no second msgCh terminal path).
	sub, oerr := c.openRequest(id, agent, "out", "eout", "err", "exit", "kill")
	if oerr != nil {
		return execStateRegisterFailed(oerr, maxOut, budget.total, execCancelConfirmWait).toReplResult("", "")
	}
	defer sub.release()
	if delivery, err := c.sendTracked(context.Background(), budget, &wa.Msg{T: "exec", Agent: agent, ID: id, Cmd: cmd}); err != nil {
		return execStateSendFailed(delivery, err, budget, maxOut, budget.total, execCancelConfirmWait).toReplResult("", "")
	}
	events, stop := r.watchCancel(budget)
	defer stop()
	return c.waitFor(id, agent, sub, budget, events, maxOut)
}

// watchCancel 在命令执行期间监听 Ctrl-C（及超时），只把取消事件交给执行循环；
// 不再自行发送 kill、注入 cancel_local 或打印 “command killed”。其余按键退回编辑器，不丢输入。
func (r *replState) watchCancel(b waitBudget) (<-chan string, func()) {
	done := make(chan struct{})
	events := make(chan string, 1)
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	go func() {
		var timer <-chan time.Time
		var timerStop func()
		if b.kind == budgetDeadline {
			t := b.clock().After(b.remaining())
			timerStop = func() { t.Stop() }
			timer = t.C()
		}
		defer func() {
			if timerStop != nil {
				timerStop()
			}
		}()
		var inCh <-chan byte
		if r.ed != nil {
			inCh = r.ed.inCh
		}
		emit := func(reason string) {
			select {
			case events <- reason:
			default:
			}
		}
		for {
			select {
			case <-done:
				return
			case <-timer:
				emit("timeout")
				return
			case b, ok := <-inCh:
				if !ok {
					return
				}
				if b == 3 {
					emit("interrupt")
					return
				}
				if r.ed != nil {
					r.ed.unread(b)
				}
			}
		}
	}()
	return events, stop
}

func killStatusText(m wa.Msg) string {
	msg := strings.TrimSpace(m.Msg)
	switch m.State {
	case "cancel_requested":
		if msg == "" {
			msg = "cancel requested"
		}
		return msg + " (termination not yet confirmed)"
	case "already_exited":
		return "agent reports command already exited"
	case "kill_failed":
		if msg == "" {
			msg = "unknown error"
		}
		return "cancel failed: " + msg
	case "not_found":
		return "agent has no running command for this request"
	}
	if msg != "" {
		return msg
	}
	if m.State != "" {
		return m.State
	}
	return "cancel status received"
}

func (c *ctl) dispatch(m wa.Msg) {
	switch m.T {
	case "agents":
		// routeMsg already applied this notification in receive order.
	case "cancel_local":
		// 兼容旧版本注入的本地取消标记，不打印
	case "out":
		fmt.Fprint(console, m.D)
	case "eout":
		fmt.Fprint(console, m.E)
	case "exit":
		fmt.Fprintf(console, "\n[exit %d]\n", m.Code)
	case "kill":
		// 节点的取消回执只说明“已请求/已失败/已退出”，不是本端臆断的终止结论。
		fmt.Fprintf(console, "\n[kill] %s\n", redactLongHexForDisplay(killStatusText(m)))
	case "sout":
		// 非 raw Shell 等待流不接受 shell 输出；迟到消息由 REPL 主状态机按 shellID 过滤或丢弃。
	case "shell_exit":
		// 同上：避免已关闭会话的迟到退出消息污染后续 exec 输出。
	case "err":
		fmt.Fprintf(console, "\n[err] %s\n", redactLongHexForDisplay(m.Msg))
	case "msg":
		fmt.Fprintf(console, "\n[agent] %s\n", redactLongHexForDisplay(m.Msg))
	}
}

// waitForAfterDrainHook 仅测试注入：waitFor 每次 drain 之后、进入 select 之前
// 调用，用于确定性地在 drain→select 窗口投递最后的 exit/err/kill 帧，验证不会
// 丢失唤醒。生产为 nil。
var waitForAfterDrainHook func()

// waitFor 等待一次 REPL exec 的终态。它只把订阅帧与本地截止/中断事件喂给共享的
// reduceExec；正常阶段流式展示输出并在 exit/err 结束，超时/^C 时通过归并效果
// 发送唯一一次 kill，并在独立 grace 内处理 kill 回执/exit 终态。
// 超时始终以 exitTimeout(3) 结束；发送失败/断线/取消确认情况写入返回值供审计。
//
// 截止点到达后先走超时/中断分支（B3 审计 L2），不再把此刻之后到达或持续流中的
// 帧当作正常成功；宽限内可信终态只补充取消信息，保留原超时/中断退出码。
// 每轮 select 前先快照 changed 再 drain，确保 drain→select 窗口内投递的终态帧
// 会关闭旧通道并唤醒（task-30 lost-wakeup 修复）。
func (c *ctl) waitFor(id, agentID string, sub *request, budget waitBudget, events <-chan string, maxOut int) replExecResult {
	state := newExecState(maxOut, budget.total, execCancelConfirmWait)
	state.request = reqSent
	var outBuf, errBuf strings.Builder
	var graceTimer budgetTimer
	var graceC <-chan time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	finish := func() replExecResult {
		return state.toReplResult(outBuf.String(), errBuf.String())
	}
	// showOutput 只展示归并器接受的（截断后）输出，与 CLI 写入缓冲的内容一致；
	// 非输出帧仍由原有 dispatch 展示（exit/kill/err 的展示格式不变）。
	showOutput := func(eff execEffect) {
		if eff.kind != execEffectOutput {
			return
		}
		if eff.stream == "out" {
			outBuf.WriteString(eff.text)
			if eff.text != "" {
				c.dispatch(wa.Msg{T: "out", D: eff.text})
			}
			return
		}
		errBuf.WriteString(eff.text)
		if eff.text != "" {
			c.dispatch(wa.Msg{T: "eout", E: eff.text})
		}
	}
	// processMsg 把一条订阅帧送进归并器；输出走 effect（统一截断+展示），终态
	// 帧先按原样展示一次再归并。
	processMsg := func(m wa.Msg) bool {
		if m.T != "out" && m.T != "eout" {
			c.dispatch(m)
		}
		st, eff := reduceExec(state, execEventFromMsg(&m))
		state = st
		showOutput(eff)
		return state.done
	}
	// drainQueued 只读取此刻已入队的帧；主预算已到截止点且尚未取消时停止继续
	// 消费，交给主循环按超时分支结算（不把持续流帧当作超时后的成功结果）。
	drainQueued := func() (bool, error) {
		for {
			if !state.cancelling && budget.kind == budgetDeadline && budget.expired() {
				return false, nil
			}
			m, ok, derr := sub.tryRecv()
			if derr != nil {
				return false, derr
			}
			if !ok {
				return false, nil
			}
			if processMsg(*m) {
				return true, nil
			}
		}
	}
	// triggerDeadline 进入取消阶段：归并器保证只发出一次 SendCancel 效果，
	// 这里执行唯一的 kill 写入并按结果启动独立 grace 计时。
	triggerDeadline := func(reason execCancelReason) bool {
		st, eff := reduceExec(state, execEvent{kind: execEvDeadline, reason: reason})
		state = st
		if eff.kind == execEffectSendCancel {
			grace, arm := c.execSendCancel(&state, agentID, id)
			if arm && !state.done {
				graceTimer = grace.clock().After(grace.remaining())
				graceC = graceTimer.C()
			}
		}
		return state.done
	}

	for !state.done {
		// Snapshot the wake-up channel BEFORE draining: a frame delivered during
		// or after the drain closes this snapshot and wakes the select below. The
		// previous drain-then-changedChan order could observe the newly-created
		// open channel and miss the queued final exit/err/kill forever (timeout 0)
		// or until the timeout fired.
		changed := sub.changedChan()
		// 主截止已到：先走超时分支（即使此刻已有帧入队/持续输出仍在到达），
		// 已入队帧在取消阶段按归并规则处理，绝不按正常成功返回。
		if !state.cancelling && budget.kind == budgetDeadline && budget.expired() {
			events = nil
			if triggerDeadline(execCancelTimeout) {
				return finish()
			}
			continue
		}
		if done, derr := drainQueued(); derr != nil {
			state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: derr.Error()})
			return finish()
		} else if done {
			return finish()
		}
		if hook := waitForAfterDrainHook; hook != nil {
			hook()
		}
		select {
		case <-changed:
		case <-c.doneCh:
			if done, derr := drainQueued(); derr != nil {
				state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: derr.Error()})
				return finish()
			} else if done {
				return finish()
			}
			if !state.cancelling && budget.kind == budgetDeadline && budget.expired() {
				// 截止与断线同时到达：先走超时分支（kill 写入会因断线失败并被
				// 记录为未发送/结果未知），保留 exitTimeout。
				if triggerDeadline(execCancelTimeout) {
					return finish()
				}
				continue
			}
			state, _ = reduceExec(state, execEvent{kind: execEvDisconnect})
		case ev, ok := <-events:
			if !ok || ev == "" {
				events = nil
				continue
			}
			if state.cancelling {
				events = nil
				continue
			}
			events = nil
			reason := execCancelTimeout
			if ev == "interrupt" {
				reason = execCancelInterrupt
			}
			// 终态/超时/中断同时到达：先进入取消阶段（发送唯一一次 kill），
			// 已入队或宽限内到达的可信终态随后由归并器确认为 cancelConfirmed，
			// 但退出码/状态保留原超时或中断语义。
			if triggerDeadline(reason) {
				return finish()
			}
		case <-graceC:
			if done, derr := drainQueued(); derr != nil {
				state, _ = reduceExec(state, execEvent{kind: execEvStreamFailed, text: derr.Error()})
				return finish()
			} else if done {
				return finish()
			}
			state, _ = reduceExec(state, execEvent{kind: execEvGraceExpired})
		}
	}
	return finish()
}
