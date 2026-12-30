package main

import (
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
	"shell":      "shell --unsafe            进入不安全 raw shell（需真实 TTY + 显式 --unsafe；无逐行门禁；脱敏录制；:quit / exit 返回）",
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
	c           *ctl
	ed          *lineEditor
	opts        *options
	shellOn     bool
	shellID     string
	shellRec    *shellRecorder
	shellTTY    func() bool
	prev        string
	quit        bool
	guidePrompt string
	mu          sync.Mutex
	keyLabels   []string
}

func runREPL(c *ctl, o *options) {
	r := &replState{c: c, opts: o}
	r.ed = newLineEditor(r.complete)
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

func (r *replState) confirmGateREPL(dec gateDecision, agentID string, autoYes bool, source string) (string, bool) {
	if source == "" {
		source = "repl"
	}
	switch dec.Tier {
	case tierAllow:
		return "auto_allow", true
	case tierDeny:
		fmt.Fprintf(console, "[gate: DENIED] rule=%s — %s\n", dec.Rule, dec.Reason)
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
		fmt.Fprintf(console, "[gate: confirm] target=%s action=%s rule=%s\n  reason: %s\n", agentID, dec.Action, dec.Rule, dec.Reason)
		if dec.Cmd != "" {
			fmt.Fprintf(console, "  cmd:    %s\n", dec.Cmd)
		}
		ans, err := r.ask("Proceed? [y/N]", "n")
		r.guidePrompt = ""
		if err != nil {
			fmt.Fprintf(console, "[gate: confirmation error: %v]\n", err)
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

func (r *replState) readLine() (string, error) {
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
		select {
		case res := <-ch:
			return res.line, res.err
		case m, ok := <-r.getC().msgCh:
			if !ok {
				return "", errConnClosed
			}
			r.asyncMsg(m)
		}
	}
}

func (r *replState) run() {
	defer r.finishRawShellReport("repl_exit", "REPL exited")
	fmt.Fprintln(console, "lyko REPL — 输入 menu 打开新手引导，help 查看全部命令")
	fmt.Fprintln(console, "提示: Tab 补全、Up/Down 历史、Ctrl-R 搜索历史、Ctrl-C 中断命令、Ctrl-D 退出")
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
			fmt.Fprintln(console, "\ninput error:", err)
			return
		}
		r.handleLine(line)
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
			nc.agents = nc.awaitAgents(2 * time.Second)
			fmt.Fprintln(console, "[reconnected]")
			r.ed.SetPrompt(r.prompt())
			return true
		}
		if manual {
			fmt.Fprintln(console, "reconnect:", err)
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
		c.agents = m.List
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
			r.finishRawShellReport("remote_error", m.Msg)
			r.ed.SetPrompt(r.prompt())
		}
		fmt.Fprintf(console, "\n[err] %s\n", m.Msg)
	case "msg":
		fmt.Fprintf(console, "\n[agent] %s\n", m.Msg)
	}
}

// ---------- 参数解析辅助 ----------

var (
	replBgSeq int32
	replBgRun int32
)

func (f replFlags) intVal(key string, def int) int {
	v := f.values[key]
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return def
	}
	return n
}

type replFlags struct {
	bools  map[string]bool
	values map[string]string
	lists  map[string][]string // 同名标志可重复（pf -L/-R/-D）
	args   []string
	raw    string // 原样剩余（用于 exec 等）
}

func parseREPLFlags(rest string, stopAtPositional bool) replFlags {
	f := replFlags{bools: map[string]bool{}, values: map[string]string{}, lists: map[string][]string{}}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return f
	}
	tokens := strings.Fields(rest)
	i := 0
	for i < len(tokens) {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") || (stopAtPositional && len(f.args) > 0) {
			if !stopAtPositional {
				for _, a := range tokens[i:] {
					f.args = append(f.args, strings.Trim(a, `"`))
				}
			} else {
				f.args = append(f.args, tokens[i:]...)
			}
			break
		}
		if k, v, ok := strings.Cut(t, "="); ok && strings.HasPrefix(k, "-") {
			f.values[strings.TrimLeft(k, "-")] = strings.Trim(v, `"`)
			i++
			continue
		}
		name := strings.TrimLeft(t, "-")
		switch name {
		case "r", "recursive", "resume", "hash", "follow", "async", "bg", "relay", "urelay",
			"compress", "gzip", "z", "tar", "sync", "checksum", "delete", "skip-existing", "overwrite", "progress", "y", "yes":
			f.bools[name] = true
			i++
		case "timeout", "rate", "parallel", "segments":
			if i+1 < len(tokens) {
				f.values[name] = tokens[i+1]
				i += 2
			} else {
				i++
			}
		case "l", "d", "fps", "q", "quality", "scale", "port":
			// 注意：小写 -r 是布尔（递归），-L/-R/-D 大写为 pf 转发参数
			key := name
			if name == "l" || name == "d" {
				key = strings.ToUpper(name)
			}
			if i+1 < len(tokens) {
				f.lists[key] = append(f.lists[key], strings.Trim(tokens[i+1], `"`))
				i += 2
			} else {
				i++
			}
		default:
			f.bools[name] = true
			i++
		}
	}
	f.raw = strings.Join(f.args, " ")
	return f
}

func flagDuration(f replFlags, name string, def time.Duration) time.Duration {
	if v, ok := f.values[name]; ok {
		if d, err := parseDur(v); err == nil {
			return d
		}
	}
	return def
}

func repError(errStr string, code int) bool {
	if code == exitOK && errStr == "" {
		return false
	}
	if errStr != "" {
		fmt.Fprintf(console, "[err] %s\n", errStr)
	} else {
		fmt.Fprintf(console, "[err] code %d\n", code)
	}
	return true
}

func (r *replState) handleLine(line string) {
	if r.shellOn {
		control := strings.TrimSpace(line)
		if control == ":quit" || control == ":q" || control == "exit" {
			c := r.getC()
			sid := r.shellID
			if stopErr := c.send(&wa.Msg{T: "shell_stop", Agent: c.cur, ID: sid}); stopErr != nil {
				fmt.Fprintf(console, "\n[shell stop send failed: %v]\n", stopErr)
				r.finishRawShellReportResult("local_quit", "left raw shell; shell_stop send failed: "+stopErr.Error(), false)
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
	cmd := fields[0]
	rest := strings.TrimSpace(line[len(cmd):])
	switch cmd {
	case "help", "?":
		r.printHelp(rest)
	case "menu", "wizard":
		r.runGuide()
	case "nodes", "agents", "list":
		c := r.getC()
		c.agents = c.awaitAgents(2 * time.Second)
		r.printAgents()
		r.ed.SetPrompt(r.prompt())
	case "use":
		r.cmdUse(strings.TrimSpace(rest))
		r.ed.SetPrompt(r.prompt())
	case "whoami", "status":
		c := r.getC()
		if c.cur == "" || c.agentByID(c.cur) == nil {
			fmt.Fprintln(console, "no active target; use <id> first")
			break
		}
		for _, a := range c.agents {
			if a.ID == c.cur {
				fmt.Fprintf(console, "id=%s user=%s host=%s arch=%s ver=%s elevated=%v integrity=%s adminGroup=%v elevType=%s\n",
					a.ID, a.User, a.Host, a.Arch, a.Ver, a.Elevated, a.Integrity, a.AdminGroup, a.ElevationType)
				break
			}
		}
	case "exec":
		f := parseREPLFlags(rest, true)
		if f.raw == "" {
			fmt.Fprintln(console, "usage: exec [--async] [--timeout 60s] [-y] <cmd>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateExec(f.raw)
		decision, ok := r.confirmGateREPL(dec, c.cur, f.bools["y"] || f.bools["yes"], "repl")
		if !ok {
			break
		}
		start := time.Now()
		if f.bools["async"] {
			res, code := c.execAsync(c.cur, f.raw)
			activeAudit.Log(clientAuditEntry{
				Source: "repl", Agent: c.cur, Action: "exec_async", Target: f.raw,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
				OK: code == exitOK, ExitCode: code, ElapsedMs: time.Since(start).Milliseconds(), Error: res.Error,
			})
			if !repError(res.Error, code) {
				fmt.Fprintf(console, "job %s started (%s)\n", res.Job, res.State)
			}
		} else {
			r.execStream(f.raw, flagDuration(f, "timeout", 60*time.Second))
			activeAudit.Log(clientAuditEntry{
				Source: "repl", Agent: c.cur, Action: "exec", Target: f.raw,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
				OK: true, ExitCode: exitOK, ElapsedMs: time.Since(start).Milliseconds(),
			})
		}
	case "shell":
		r.cmdRawShell(rest)
	case "ls":
		f := parseREPLFlags(rest, false)
		if !r.ensureAgent() {
			break
		}
		path := "."
		if len(f.args) > 0 {
			path = f.args[0]
		}
		c := r.getC()
		res, code := c.listDir(c.cur, path, f.bools["r"] || f.bools["recursive"], 30*time.Second)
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
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 || !r.ensureAgent() {
			if len(f.args) < 1 {
				fmt.Fprintln(console, "usage: stat [--hash] <path>")
			}
			break
		}
		res, code := r.getC().statPath(r.getC().cur, f.args[0], f.bools["hash"], 30*time.Second)
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "size=%d dir=%v mtime=%d sha256=%s\n", res.Size, res.Dir, res.MTime, res.SHA256)
		}
	case "get":
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 {
			fmt.Fprintln(console, "usage: get [-r] [--resume] [--bg] [--parallel N] <remote> [local]")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		aid, remote := c.cur, f.args[0]
		if f.bools["delete"] {
			dec := evaluateAction("sync-delete", remote)
			if _, ok := r.confirmGateREPL(dec, aid, f.bools["y"] || f.bools["yes"], "repl"); !ok {
				break
			}
		}
		local := ""
		if len(f.args) >= 2 {
			local = f.args[1]
		}
		nw := f.intVal("parallel", transferParallel)
		rec := f.bools["r"] || f.bools["recursive"]
		xopts := xferOpts{
			Resume: f.bools["resume"], Compress: f.bools["compress"] || f.bools["gzip"] || f.bools["z"],
			Segments: f.intVal("segments", 0), SkipExisting: f.bools["skip-existing"], Overwrite: f.bools["overwrite"],
			Tar: f.bools["tar"], Sync: f.bools["sync"], Checksum: f.bools["checksum"], Delete: f.bools["delete"],
			Parallel: nw,
		}
		runOne := func() string {
			if rec {
				res, _ := c.getTree(aid, remote, local, 0, 10*time.Minute, xopts)
				if !res.OK {
					return "[get FAILED] " + strings.Join(res.Errors, "; ")
				}
				return fmt.Sprintf("[downloaded %d files, %d bytes -> %s] skipped=%d", res.Files, res.Bytes, res.Local, res.Skipped)
			}
			loc := local
			if loc == "" {
				loc = baseName(remote)
			}
			off := int64(0)
			if f.bools["resume"] {
				if st, err := os.Stat(loc); err == nil {
					off = st.Size()
				}
			}
			res, _ := c.getJSON(aid, remote, loc, off, 0, 10*time.Minute, xopts)
			if !res.OK {
				return "[get FAILED] " + res.Error
			}
			return fmt.Sprintf("[downloaded %d bytes -> %s mode=%s elapsed=%dms]", res.Size, res.Local, res.Mode, res.ElapsedMs)
		}
		if f.bools["bg"] {
			id := atomic.AddInt32(&replBgSeq, 1)
			atomic.AddInt32(&replBgRun, 1)
			fmt.Fprintf(console, "[bg #%d started] get %s (提示符可继续输入其它命令，输入 tasks 查看后台数)\n", id, remote)
			go func() {
				defer atomic.AddInt32(&replBgRun, -1)
				msg := runOne()
				fmt.Fprintf(console, "\n[bg #%d done] %s\n", id, msg)
			}()
		} else {
			fmt.Fprintln(console, runOne())
		}
	case "put":
		f := parseREPLFlags(rest, false)
		if len(f.args) < 2 {
			fmt.Fprintln(console, "usage: put [-r] [--resume] [--bg] [--parallel N] <local> <remote>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		aid, loc, rem := c.cur, f.args[0], f.args[1]
		nw := f.intVal("parallel", transferParallel)
		rec := f.bools["r"] || f.bools["recursive"]
		xopts := xferOpts{
			Resume: f.bools["resume"], Compress: f.bools["compress"] || f.bools["gzip"] || f.bools["z"],
			Segments: f.intVal("segments", 0), SkipExisting: f.bools["skip-existing"], Overwrite: f.bools["overwrite"],
			Tar: f.bools["tar"], Sync: f.bools["sync"], Checksum: f.bools["checksum"], Delete: f.bools["delete"],
			Parallel: nw,
		}
		runOne := func() string {
			if rec {
				res, _ := c.putTree(aid, loc, rem, 0, 10*time.Minute, xopts)
				if !res.OK {
					return "[put FAILED] " + strings.Join(res.Errors, "; ")
				}
				return fmt.Sprintf("[uploaded %d files, %d bytes -> %s] skipped=%d", res.Files, res.Bytes, res.Remote, res.Skipped)
			}
			res, _ := c.putJSON(aid, loc, rem, 0, 10*time.Minute, xopts)
			if !res.OK {
				return "[put FAILED] " + res.Error
			}
			return fmt.Sprintf("[uploaded %d bytes -> %s mode=%s elapsed=%dms]", res.Size, res.Remote, res.Mode, res.ElapsedMs)
		}
		if f.bools["bg"] {
			id := atomic.AddInt32(&replBgSeq, 1)
			atomic.AddInt32(&replBgRun, 1)
			fmt.Fprintf(console, "[bg #%d started] put %s (提示符可继续输入其它命令)\n", id, loc)
			go func() {
				defer atomic.AddInt32(&replBgRun, -1)
				msg := runOne()
				fmt.Fprintf(console, "\n[bg #%d done] %s\n", id, msg)
			}()
		} else {
			fmt.Fprintln(console, runOne())
		}
	case "tasks":
		fmt.Fprintf(console, "[background transfers running: %d]\n", atomic.LoadInt32(&replBgRun))
	case "sysinfo":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.sysinfo(c.cur, 30*time.Second)
		if !repError(res.Error, code) {
			fmt.Fprintln(console, string(res.Sysinfo))
		}
	case "screenshot":
		f := parseREPLFlags(rest, false)
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.screenshot(c.cur, strings.Join(f.args, " "), flagDuration(f, "timeout", 60*time.Second))
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[screenshot] %s (%d bytes)\n", res.Path, res.Size)
		}
	case "pf":
		f := parseREPLFlags(rest, false)
		if len(f.args) >= 1 && (f.args[0] == "stop" || f.args[0] == "close") {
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
		for mode, list := range map[string][]string{"L": f.lists["L"], "R": f.lists["R"], "D": f.lists["D"]} {
			for _, s := range list {
				sp, err := parsePfSpec(mode, s)
				if err != nil {
					fmt.Fprintln(console, "error:", err)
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
				fmt.Fprintf(console, "\n[bg #%d pf FAILED] %v\n", id, err)
			} else {
				fmt.Fprintf(console, "\n[bg #%d pf 已结束]\n", id)
			}
		}()
	case "vnc":
		f := parseREPLFlags(rest, false)
		if len(f.args) >= 1 && f.args[0] == "stop" {
			if curVncViewer != nil {
				curVncViewer.stopOnce.Do(func() { close(curVncViewer.stop) })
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
			FPS:      f.intVal("fps", 10),
			Q:        f.intVal("q", f.intVal("quality", 45)),
			Scale:    0.6,
			ViewOnly: f.bools["view"],
			Port:     f.intVal("port", 0),
			Timeout:  flagDuration(f, "timeout", 2*time.Hour),
		}
		if s := f.values["scale"]; s != "" {
			if v, err := strconv.ParseFloat(s, 64); err == nil && v >= 0.25 && v <= 1 {
				opts.Scale = v
			}
		}
		id := atomic.AddInt32(&replBgSeq, 1)
		atomic.AddInt32(&replBgRun, 1)
		fmt.Fprintf(console, "[bg #%d started] vnc %s（浏览器将自动打开；关闭查看器页面或输入 vnc stop 结束）\n", id, c.cur)
		go func() {
			defer atomic.AddInt32(&replBgRun, -1)
			err := c.vncOpen(c.cur, opts, func(f2 string, a ...interface{}) {
				fmt.Fprintf(console, f2+"\n", a...)
			})
			if err != nil {
				fmt.Fprintf(console, "\n[bg #%d vnc FAILED] %v\n", id, err)
			} else {
				fmt.Fprintf(console, "\n[bg #%d vnc 会话结束]\n", id)
			}
		}()
	case "jobs":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.listJobs(c.cur, 15*time.Second)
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
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 {
			fmt.Fprintln(console, "usage: joblog <job> [--follow] [--timeout 60s]")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		overall := flagDuration(f, "timeout", 60*time.Second)
		if f.bools["follow"] {
			overall = 0 // follow 默认等到 job 结束
		}
		res, code := c.jobLog(c.cur, f.args[0], f.bools["follow"], overall, 1<<20)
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
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 {
			fmt.Fprintln(console, "usage: jobkill <job>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		res, code := c.jobKill(c.cur, f.args[0], 15*time.Second)
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "job %s: %s\n", res.Job, res.State)
		}
	case "clip":
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 || (f.args[0] != "get" && f.args[0] != "set") {
			fmt.Fprintln(console, "usage: clip get | clip set <文本>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		op := f.args[0]
		txt := strings.TrimSpace(strings.Join(f.args[1:], " "))
		res, code := r.getC().clipOp(r.getC().cur, op, txt, 15*time.Second)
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
		res, code := c.doPingJSON(c.cur, 5*time.Second)
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "%s rtt %dms\n", res.Agent, res.RttMs)
		}
	case "elevate":
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateAction("elevate", c.cur)
		decision, ok := r.confirmGateREPL(dec, c.cur, false, "repl")
		if !ok {
			break
		}
		res, code := c.doElevateJSON(c.cur, 10*time.Second)
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Agent: c.cur, Action: "elevate", GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[elevate] %s\n", res.Message)
		}
	case "update":
		f := parseREPLFlags(rest, false)
		if len(f.args) < 1 {
			fmt.Fprintln(console, "usage: update <本地 lykod.exe>")
			break
		}
		if !r.ensureAgent() {
			break
		}
		c := r.getC()
		dec := evaluateAction("update", f.args[0])
		decision, ok := r.confirmGateREPL(dec, c.cur, f.bools["y"] || f.bools["yes"], "repl")
		if !ok {
			break
		}
		res, code := c.doUpdate(c.cur, f.args[0], 3*time.Minute)
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Agent: c.cur, Action: "update", Target: f.args[0], GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if !repError(res.Error, code) {
			fmt.Fprintf(console, "[updated %s ver=%s staged=%d bytes]\n", res.Agent, res.Ver, res.Size)
		}
	case "keys":
		r.cmdKeys()
	case "revoke":
		target := strings.TrimSpace(rest)
		if target == "" {
			fmt.Fprintln(console, "usage: revoke <label或key前缀>")
			break
		}
		dec := evaluateAction("revoke", target)
		decision, ok := r.confirmGateREPL(dec, "", false, "repl")
		if !ok {
			break
		}
		r.cmdRevoke(target)
		activeAudit.Log(clientAuditEntry{
			Source: "repl", Action: "revoke", Target: target, GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: true, ExitCode: exitOK,
		})
	case "history":
		arg := strings.TrimSpace(rest)
		if arg == "clear" || arg == "-c" {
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
	case "clear", "cls":
		r.clearScreen()
	case "reconnect":
		r.reconnect(true)
	case "stop", "bye":
		c := r.getC()
		if c.cur == "" {
			fmt.Fprintln(console, "no target; use <id> first")
			break
		}
		dec := evaluateAction("stop", c.cur)
		decision, ok := r.confirmGateREPL(dec, c.cur, false, "repl")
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
			fmt.Fprintln(console, "stop:", res.Error)
		}
	case "quit", "exit":
		r.quit = true
	default:
		fmt.Fprintf(console, "unknown command %q (输入 menu 看引导，help 看命令)\n", cmd)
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
		if c.cur == "" {
			fmt.Fprintf(console, "current: (none)  online: %s\n", c.ids())
			return
		}
		st := "online"
		if c.agentByID(c.cur) == nil {
			st = "offline"
		}
		fmt.Fprintf(console, "current: %s (%s)  online: %s\n", c.cur, st, c.ids())
		return
	}
	var hit []string
	for _, a := range c.agents {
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
		fmt.Fprintf(console, "use: no online agent %q (online: %s; run 'agents' to refresh)\n", arg, c.ids())
	case 1:
		if c.cur != "" && c.cur != hit[0] {
			r.prev = c.cur
		}
		c.cur = hit[0]
		fmt.Fprintf(console, "using %s\n", c.cur)
	default:
		fmt.Fprintf(console, "use: %q is ambiguous: %s\n", arg, strings.Join(hit, ", "))
	}
}

func (r *replState) ensureAgent() bool {
	c := r.getC()
	if c.cur != "" {
		if c.agentByID(c.cur) != nil {
			return true
		}
		if len(c.agents) == 1 {
			fmt.Fprintf(console, "(%s is offline; switched to %s)\n", c.cur, c.agents[0].ID)
			c.cur = c.agents[0].ID
			r.ed.SetPrompt(r.prompt())
			return true
		}
		if len(c.agents) == 0 {
			fmt.Fprintf(console, "%s is offline and no agent is online\n", c.cur)
			return false
		}
		fmt.Fprintf(console, "%s is offline; pick one with: use <id>  (online: %s)\n", c.cur, c.ids())
		return false
	}
	if len(c.agents) == 1 {
		c.cur = c.agents[0].ID
		r.ed.SetPrompt(r.prompt())
		return true
	}
	if len(c.agents) == 0 {
		fmt.Fprintln(console, "no agent online")
		return false
	}
	fmt.Fprintf(console, "multiple agents online, pick one: use <id>  (online: %s)\n", c.ids())
	return false
}

func (r *replState) printAgents() {
	list := r.getC().agents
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
		fmt.Fprintf(console, "unknown command %q\n", arg)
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
		for _, a := range c.agents {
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

func (r *replState) execStream(cmd string, timeout time.Duration) {
	c := r.getC()
	id := c.nextID("e")
	agent := c.cur
	stop := r.watchCancel(agent, id, timeout)
	defer stop()
	c.send(&wa.Msg{T: "exec", Agent: agent, ID: id, Cmd: cmd})
	c.waitFor(id)
}

// watchCancel 在命令执行期间监听 Ctrl-C（及超时），向 agent 发 kill 并注入本地 cancel 帧让 waitFor 立刻返回；
// 其他按键退回行编辑器，不丢输入。
func (r *replState) watchCancel(agentID, execID string, timeout time.Duration) func() {
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	go func() {
		var timer <-chan time.Time
		if timeout > 0 {
			t := time.NewTimer(timeout)
			defer t.Stop()
			timer = t.C
		}
		c := r.getC()
		cancel := func(reason string) {
			c.send(&wa.Msg{T: "kill", Agent: agentID, ID: execID})
			select {
			case c.msgCh <- wa.Msg{T: "cancel_local", ID: execID}:
			default:
			}
			fmt.Fprintln(console, reason)
			stop()
		}
		for {
			select {
			case <-done:
				return
			case <-timer:
				cancel(fmt.Sprintf("[timeout %s; command killed]", timeout))
				return
			case b, ok := <-r.ed.inCh:
				if !ok {
					return
				}
				if b == 3 {
					cancel("^C [killed]")
					return
				}
				r.ed.unread(b)
			}
		}
	}()
	return stop
}

func (c *ctl) dispatch(m wa.Msg) {
	switch m.T {
	case "agents":
		c.agents = m.List
	case "cancel_local":
		// watchCancel 注入的本地取消标记，不打印
	case "out":
		fmt.Fprint(console, m.D)
	case "eout":
		fmt.Fprint(console, m.E)
	case "exit":
		fmt.Fprintf(console, "\n[exit %d]\n", m.Code)
	case "sout":
		// 非 raw Shell 等待流不接受 shell 输出；迟到消息由 REPL 主状态机按 shellID 过滤或丢弃。
	case "shell_exit":
		// 同上：避免已关闭会话的迟到退出消息污染后续 exec 输出。
	case "err":
		fmt.Fprintf(console, "\n[err] %s\n", m.Msg)
	case "msg":
		fmt.Fprintf(console, "\n[agent] %s\n", m.Msg)
	}
}

func (c *ctl) waitFor(id string) {
	for {
		m, ok := <-c.msgCh
		if !ok {
			return
		}
		c.dispatch(m)
		if m.ID == id && (m.T == "exit" || m.T == "fend" || m.T == "err" || m.T == "cancel_local") {
			return
		}
	}
}
