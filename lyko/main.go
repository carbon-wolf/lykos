package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

type options struct {
	agent      string
	json       bool
	text       bool
	timeout    time.Duration
	timeoutSet bool
	maxOut     int
	urls       []string
	ips        []string
	user       string
	pass       string
	tok        string
	tokSet     bool
	help       bool
	stdinCmd   bool
	async      bool
	resume     bool
	recursive  bool
	hash       bool
	follow     bool
	out        string
	rate       int // KB/s
	// generate 专用
	label        string
	dir          string
	goBin        string
	fast         bool
	relay        bool
	urelay       bool
	compress     bool
	segments     int
	skipExisting bool
	overwrite    bool
	tarMode      bool
	syncMode     bool
	checksum     bool
	deleteExtra  bool
	progress     bool
	watchCount   int
	watchAny     bool
	watchExec    string
	configSet    bool // 用户是否显式传了 generate 相关配置；false 且是终端时走交互向导
	// generate 写入 lykod 节点配置的独立 Basic 认证；与上面的控制端 user/pass 完全分离
	nodeUser string
	nodePass string
	// config / safety / audit
	configPath     string
	stun           string
	auditLog       string
	shellRecordDir string
	caCert         string
	insecure       bool
	insecureSet    bool
	yes            bool
	dryRun         bool
	// pf 端口转发
	pfL []string
	pfR []string
	pfD []string
	// vnc 查看器
	fps     int
	quality int
	scale   float64
	view    bool
	port    int
}

func buildXferOpts(o *options, jsonOut bool) xferOpts {
	x := xferOpts{
		Resume: o.resume, Compress: o.compress, Segments: o.segments,
		SkipExisting: o.skipExisting, Overwrite: o.overwrite,
		Tar: o.tarMode, Sync: o.syncMode, Checksum: o.checksum, Delete: o.deleteExtra,
		Parallel: transferParallel,
		Path:     pathPolicy{RelayOnly: o.relay, URelayOnly: o.urelay},
	}
	if jsonOut {
		x.Progress = false
	} else if os.Getenv("LYKO_PROGRESS") == "0" || os.Getenv("AGCTL_PROGRESS") == "0" {
		x.Progress = false
	} else if o.progress || os.Getenv("LYKO_PROGRESS") == "1" || os.Getenv("AGCTL_PROGRESS") == "1" || fileIsTTY(os.Stderr) {
		x.Progress = true
	}
	return x
}

// validateSyncDeleteCLI rejects unsafe/ambiguous --delete invocations before
// any dial or filesystem side effect. A deletion plan can only be built for a
// recursive sync with an explicit local root; --tar and omitted local are not
// accepted because they cannot bind the approved deletion target.
func validateSyncDeleteCLI(o *options, rest []string) error {
	if o == nil || !o.deleteExtra {
		return nil
	}
	if !o.recursive || !o.syncMode || o.tarMode {
		return fmt.Errorf("usage: get --delete requires -r --sync and an explicit non-current local directory (not --tar)")
	}
	if len(rest) < 2 || strings.TrimSpace(rest[1]) == "" {
		return fmt.Errorf("usage: get --delete requires an explicit local directory: lyko get -r --sync --delete <remote> <local>")
	}
	return nil
}

func newOptions() *options {
	return &options{
		timeout: 120 * time.Second, maxOut: 1 << 20,
	}
}

func splitCSV(s string) []string {
	out := make([]string, 0, 2)
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseArgs：标志可出现在子命令前后；除了 exec/run，标志在位置参数之后也能识别。
// exec/run 从第一个非标志参数起，其余全部原样作为命令文本（必要时用 -- 明确截断）。
func parseArgs(argv []string, o *options) (string, []string, error) {
	i := 0
	cmd := ""
	for i < len(argv) {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if len(a) > 1 && a[0] == '-' {
			n, err := takeFlag(argv, i, o)
			if err != nil {
				return "", nil, err
			}
			i += n
			continue
		}
		cmd = a
		i++
		break
	}
	rest := make([]string, 0, len(argv)-i)
	execLike := cmd == "exec" || cmd == "run" || cmd == "gate-check"
	for cmd != "" && i < len(argv) {
		a := argv[i]
		if a == "--" {
			rest = append(rest, argv[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' && (!execLike || len(rest) == 0) {
			n, err := takeFlag(argv, i, o)
			if err != nil {
				return "", nil, err
			}
			i += n
			continue
		}
		rest = append(rest, a)
		i++
	}
	return cmd, rest, nil
}

func takeFlag(argv []string, i int, o *options) (int, error) {
	a := argv[i]
	name, val, hasVal := a, "", false
	if k := strings.IndexByte(a, '='); k > 0 {
		name, val, hasVal = a[:k], a[k+1:], true
	}
	get := func() (string, int, error) {
		if hasVal {
			return val, 1, nil
		}
		if i+1 >= len(argv) {
			return "", 0, fmt.Errorf("flag %s requires a value", name)
		}
		return argv[i+1], 2, nil
	}
	switch name {
	case "-a", "--agent", "--id", "-o", "--out", "-u", "--url", "--ip", "--user", "--pass", "--tok",
		"--label", "--dir", "--go", "--fast", "--node-user", "--node-pass":
		o.configSet = true
	default:
	}
	switch name {
	case "-h", "--help":
		o.help = true
		return 1, nil
	case "-j", "--json":
		o.json = true
		return 1, nil
	case "--text":
		o.text = true
		return 1, nil
	case "--stdin":
		o.stdinCmd = true
		return 1, nil
	case "--async":
		o.async = true
		return 1, nil
	case "--resume":
		o.resume = true
		return 1, nil
	case "-r", "--recursive":
		o.recursive = true
		return 1, nil
	case "--hash":
		o.hash = true
		return 1, nil
	case "--follow", "-f":
		o.follow = true
		return 1, nil
	case "-a", "--agent", "--id":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.agent = v
		return n, nil
	case "-t", "--timeout":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		d, derr := parseDur(v)
		if derr != nil {
			return n, fmt.Errorf("bad --timeout %q: %v", v, derr)
		}
		o.timeout, o.timeoutSet = d, true
		return n, nil
	case "--max":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		m, merr := strconv.Atoi(v)
		if merr != nil || m < 0 {
			return n, fmt.Errorf("bad --max %q", v)
		}
		o.maxOut = m
		return n, nil
	case "--rate":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		r, rerr := strconv.Atoi(v)
		if rerr != nil || r < 0 {
			return n, fmt.Errorf("bad --rate %q", v)
		}
		o.rate = r
		return n, nil
	case "-o", "--out":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.out = v
		return n, nil
	case "-L", "--local":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.pfL = append(o.pfL, v)
		return n, nil
	case "-R", "--remote":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.pfR = append(o.pfR, v)
		return n, nil
	case "-D", "--socks", "--dynamic":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.pfD = append(o.pfD, v)
		return n, nil
	case "--fps":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		f, ferr := strconv.Atoi(v)
		if ferr != nil || f < 1 || f > 30 {
			return n, fmt.Errorf("bad --fps %q", v)
		}
		o.fps = f
		return n, nil
	case "--q", "--quality":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		q, qerr := strconv.Atoi(v)
		if qerr != nil || q < 10 || q > 95 {
			return n, fmt.Errorf("bad --q %q", v)
		}
		o.quality = q
		return n, nil
	case "--scale":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		s, serr := strconv.ParseFloat(v, 64)
		if serr != nil || s < 0.25 || s > 1 {
			return n, fmt.Errorf("bad --scale %q", v)
		}
		o.scale = s
		return n, nil
	case "--view":
		o.view = true
		return 1, nil
	case "--port":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		p, perr := strconv.Atoi(v)
		if perr != nil || p < 0 || p > 65535 {
			return n, fmt.Errorf("bad --port %q", v)
		}
		o.port = p
		return n, nil
	case "-u", "--url":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.urls = splitCSV(v)
		return n, nil
	case "--ip":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.ips = splitCSV(v)
		return n, nil
	case "--user":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.user = v
		return n, nil
	case "--pass":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.pass = v
		return n, nil
	case "--node-user":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.nodeUser = v
		return n, nil
	case "--node-pass":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.nodePass = v
		return n, nil
	case "--tok":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.tok = v
		o.tokSet = true
		return n, nil
	case "--label":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.label = v
		return n, nil
	case "--dir":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.dir = v
		return n, nil
	case "--go":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.goBin = v
		return n, nil
	case "--fast":
		o.fast = true
		o.configSet = true
		return 1, nil
	case "--relay":
		o.relay = true
		return 1, nil
	case "--urelay":
		o.urelay = true
		return 1, nil
	case "-z", "--compress", "--gzip":
		o.compress = true
		return 1, nil
	case "--segments":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		m, merr := strconv.Atoi(v)
		if merr != nil || m < 2 || m > 16 {
			return n, fmt.Errorf("bad --segments %q (2..16)", v)
		}
		o.segments = m
		return n, nil
	case "--skip-existing":
		o.skipExisting = true
		return 1, nil
	case "--overwrite":
		o.overwrite = true
		return 1, nil
	case "--tar":
		o.tarMode = true
		return 1, nil
	case "--sync":
		o.syncMode = true
		return 1, nil
	case "--checksum":
		o.checksum = true
		return 1, nil
	case "--delete":
		o.deleteExtra = true
		return 1, nil
	case "--progress":
		o.progress = true
		return 1, nil
	case "--parallel":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		m, merr := strconv.Atoi(v)
		if merr != nil || m < 1 || m > 32 {
			return n, fmt.Errorf("bad --parallel %q (1..32)", v)
		}
		transferParallel = m
		return n, nil
	case "--count":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		m, merr := strconv.Atoi(v)
		if merr != nil || m < 1 {
			return n, fmt.Errorf("bad --count %q", v)
		}
		o.watchCount = m
		return n, nil
	case "--any":
		o.watchAny = true
		return 1, nil
	case "-y", "--yes":
		o.yes = true
		return 1, nil
	case "--dry-run":
		o.dryRun = true
		return 1, nil
	case "--config":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.configPath = v
		return n, nil
	case "--stun":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.stun = v
		return n, nil
	case "--audit-log":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.auditLog = v
		return n, nil
	case "--shell-record-dir":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.shellRecordDir = v
		return n, nil
	case "--ca-cert":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.caCert = v
		return n, nil
	case "--insecure":
		if hasVal {
			b, berr := strconv.ParseBool(val)
			if berr != nil {
				return 0, fmt.Errorf("invalid --insecure value %q", val)
			}
			o.insecure = b
		} else {
			o.insecure = true
		}
		o.insecureSet = true
		return 1, nil
	case "--exec":
		v, n, err := get()
		if err != nil {
			return n, err
		}
		o.watchExec = v
		return n, nil
	default:
		return 0, fmt.Errorf("unknown flag %s", name)
	}
}

func parseDur(s string) (time.Duration, error) {
	if s == "0" {
		return 0, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(s)
}

const usageText = `lyko — terminal-first fleet ops shell

用法:
  lyko [全局标志] <子命令> [标志] [参数...]

子命令（节点与执行）:
  nodes | list | agents | status   列出在线节点（id/user/host/arch/ver/elevated/integrity/…）
  exec  [-a id] [-y|--yes] [--dry-run] [--timeout 30s] [--max 1048576] [--stdin] [--async] <命令>
                                   执行命令（经过三层确定性安全门禁并写入审计日志）
  gate-check [--dry-run] <命令>    本地预检命令门禁分级（allow / confirm / deny），不连接服务端
  jobs  [-a id]                    列出后台 job（含运行中/已结束）
  joblog [-a id] [--follow] [--timeout 60s] <job>
                                   取 job 输出（--follow 等到结束）
  jobkill [-a id] <job>            杀掉 job 及其子进程树
  ping  [-a id]                    往返延迟
  p2p-diag [-a id]                 P2P 打洞诊断

子命令（文件传输）:
  ls    [-a id] [-r] <远端路径>     列目录（-r 递归）
  stat  [-a id] [--hash] <远端路径> 文件信息（--hash 附带 sha256）
  get   [-a id] [-r] [--resume] [--rate KB/s] [--relay|--urelay] [--parallel N]
        [--progress] [-z|--compress] [--segments N] [--skip-existing] [--overwrite]
        [--tar] [--sync] [--checksum] [--delete] [-y|--yes] <远端> [本地]
                                      --delete 仅支持 -r --sync 且必须显式指定非当前目录本地根；
                                      先校验完整清单生成计划并门禁确认，下载校验后才删除计划项
  put   [-a id] [-r] [--resume] [--rate KB/s] [--relay|--urelay] [--parallel N]
        [--progress] [-z|--compress] [--skip-existing] [--overwrite]
        [--tar] [--sync] [--checksum] <本地> <远端>

子命令（系统与桌面）:
  sysinfo    [-a id]               主机 OS/CPU/内存/磁盘/网卡/权限状态
  screenshot [-a id] [-o 文件|目录] 截取主屏为 PNG
  vnc        [-a id] [--fps 10] [--q 45] [--scale 0.6] [--view] [--port P] [--timeout 2h]
                                   浏览器屏幕查看与操控
  clip       [-a id] get | set [--stdin] <文本>
                                   读取/写入目标剪贴板
  elevate    [-a id] [-y|--yes]    请求提权（需门禁确认）

子命令（网络）:
  pf         [-a id] -L 本地端口:host:端口 [-R 远端端口:host:端口] [-D 本地SOCKS5端口]
                                   端口转发（等价 ssh -L/-R/-D）

子命令（监控）:
  watch      [-a 前缀] [--any] [--count 1] [--timeout 30m] [--exec "命令"] [-y|--yes]
                                   监听节点上线事件（--exec 需门禁确认）
  wait       [-a id] [--timeout 60s]
                                   等待指定节点上线

子命令（凭据与维护）:
  generate   [-o lykod-node.json] [--label 标签] [-a 默认ID] [--node-user 用户名] [--node-pass 口令]
                                   在 lykohub 登记独立 agent key 并生成 lykod 运行时配置文件；
                                   节点配置的 user/pass 只取 --node-user/--node-pass（默认空），不继承控制端 --user/--pass
  keys                             列出服务端凭据注册表（只显示前缀）
  revoke     [-y|--yes] <label或key前缀>
  update     [-a id] [-y|--yes] <本地 lykod.exe>
  stop       [-a id] [-y|--yes]    优雅停止目标 lykod 进程
  help                             显示本帮助

全局标志:
  -a, --agent <id>     目标节点 ID（省略且仅在线 1 台时自动选中；支持 LYKO_AGENT）
  --config <path>      客户端配置 JSON（默认 ~/.lykos/config.json）
  -u, --url / --ip / --user / --pass / --tok / --stun
                       控制端连接与 STUN 参数（支持 LYKO_URL/IP/USER/PASS/TOKEN/STUN）；--user/--pass 仅用于控制端拨号
  --node-user <user> / --node-pass <pass>
                       仅 generate 写入 lykod 节点配置的独立 Basic 认证（默认空）；不继承控制端 --user/--pass
  --audit-log <path>   JSONL 审计日志路径（默认 ~/.lykos/audit.jsonl，设为 off 关闭）
  --shell-record-dir <path>
                       不安全 raw shell 的本地会话录制目录（默认 ~/.lykos/sessions；支持 LYKO_SHELL_RECORD_DIR）
  --ca-cert <path>     用指定 PEM 证书/私有 CA 校验 lykohub（默认使用系统根证书；支持 LYKO_CA_CERT）
  --insecure[=bool]    显式跳过服务端证书校验并允许明文 ws://（仅限调试；支持 LYKO_INSECURE=1）
  -y, --yes            自动确认 Tier 1 (confirm) 门禁操作（对 Tier 2 硬拒绝无效）
  --dry-run            仅对 exec/run 做本地门禁预检（输出决策，不拨号、不执行）；gate-check 本身即本地预检，可直接使用或加 --dry-run；
                       其它子命令（含别名、help、交互 REPL）传 --dry-run 返回用法错误 2
  --json / --text      强制 JSON 或人类可读文本（非终端默认 JSON）
  -t, --timeout <d>    超时，默认 120s；支持 30 / 30s / 2m；0 表示不限
  --max <n>            exec/joblog 单流字节上限（默认 1048576）

输出契约（--json）: 一律含 {"schema":"lyko.v1","ok":true/false,...}
退出码: 0 成功；1 远端/运行失败；2 用法错误；3 超时；4 连接失败或节点不在线；5 安全门禁拒绝或未确认
`

func mustDial(o *options, jsonOut bool) *ctl {
	if len(o.urls) == 0 {
		failOut(jsonOut, exitUsage, "no hub URL configured (set --url, LYKO_URL, or ~/.lykos/config.json)", o.agent)
	}
	c, err := dial(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure)
	if err != nil {
		failOut(jsonOut, exitNoAgent, "dial: "+err.Error(), "")
		return nil
	}
	c.awaitAgents(3 * time.Second)
	return c
}

func pickAgent(c *ctl, o *options, jsonOut bool) string {
	aid, err := c.pickAgent(o.agent)
	if err != nil {
		failOut(jsonOut, exitNoAgent, err.Error(), o.agent)
		return ""
	}
	return aid
}

func exitVal(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func main() {
	o := newOptions()
	cmd, rest, perr := parseArgs(os.Args[1:], o)
	jsonOut := o.json || (!o.text && !isTTY())
	if perr != nil {
		failOut(jsonOut, exitUsage, redactLongHexForDisplay(perr.Error()), o.agent)
	}
	// A1: reject unsupported --dry-run combinations before loading config,
	// creating an audit logger, dialing the hub or touching any local file.
	if derr := validateDryRun(cmd, o); derr != nil {
		failOut(jsonOut, exitUsage, redactLongHexForDisplay(derr.Error()), o.agent)
	}
	// B1: the CLI validates the same command/option table and path policy as
	// the REPL before config loading, audit logger creation, help output or any
	// dial/file side effect. This rejects unsupported per-command flags and
	// --relay+--urelay before any operation can start.
	if _, ierr := parseCLIIntent(os.Args[1:]); ierr != nil {
		failOut(jsonOut, exitUsage, redactLongHexForDisplay(ierr.Error()), o.agent)
	}
	if o.help || cmd == "help" {
		fmt.Print(usageText)
		return
	}
	if cerr := applyConfigAndEnv(o); cerr != nil {
		failOut(jsonOut, exitUsage, "config: "+cerr.Error(), o.agent)
	}
	activeAudit = newClientAuditLogger(o.auditLog)

	if cmd == "gate-check" {
		line := strings.TrimSpace(strings.Join(rest, " "))
		if o.stdinCmd {
			b, rerr := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			if rerr != nil {
				failOut(jsonOut, exitUsage, "read stdin: "+rerr.Error(), o.agent)
			}
			line = strings.TrimSpace(string(b))
		}
		if line == "" {
			failOut(jsonOut, exitUsage, "usage: lyko gate-check <command>", o.agent)
		}
		dec := evaluateExec(line)
		ok := dec.Tier != tierDeny
		if jsonOut {
			emit(struct {
				OK   bool         `json:"ok"`
				Gate gateDecision `json:"gate"`
			}{OK: ok, Gate: dec})
		} else {
			shown := RedactGateForOutput(dec)
			fmt.Printf("tier=%s rule=%s reason=%s\n", shown.Tier, shown.Rule, shown.Reason)
		}
		if !ok {
			os.Exit(exitDenied)
		}
		return
	}

	if cmd == "" {
		if len(o.urls) == 0 {
			fmt.Fprintln(os.Stderr, "error: no hub URL configured (set --url, LYKO_URL, or ~/.lykos/config.json)")
			os.Exit(exitUsage)
		}
		c, err := dial(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dial:", RedactForOutput(err.Error()))
			os.Exit(exitNoAgent)
		}
		c.awaitAgents(3 * time.Second)
		if o.agent != "" {
			c.setCurrentAgent(o.agent)
		}
		runREPL(c, o)
		return
	}

	switch cmd {
	case "nodes", "list", "agents", "status":
		c := mustDial(o, jsonOut)
		agents := c.awaitAgents(3 * time.Second)
		if jsonOut {
			emit(listOut{OK: true, Count: len(agents), Agents: toJAgents(agents)})
		} else {
			printAgentsTable(agents)
		}

	case "exec", "run":
		line := strings.TrimSpace(strings.Join(rest, " "))
		if o.stdinCmd {
			b, rerr := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			if rerr != nil {
				failOut(jsonOut, exitUsage, "read stdin: "+rerr.Error(), o.agent)
			}
			line = strings.TrimSpace(string(b))
		}
		if line == "" {
			failOut(jsonOut, exitUsage, "usage: lyko exec [-a id] [-y|--yes] [--dry-run] [--timeout 30s] [--async] <command>", o.agent)
		}
		dec := evaluateExec(line)
		if o.dryRun {
			ok := dec.Tier != tierDeny
			if jsonOut {
				emit(struct {
					OK     bool         `json:"ok"`
					DryRun bool         `json:"dryRun"`
					Gate   gateDecision `json:"gate"`
				}{OK: ok, DryRun: true, Gate: dec})
			} else {
				shown := RedactGateForOutput(dec)
				fmt.Printf("[dry-run] tier=%s rule=%s reason=%s\n", shown.Tier, shown.Rule, shown.Reason)
			}
			if !ok {
				os.Exit(exitDenied)
			}
			return
		}
		// Enforce safety gate BEFORE dialing hub if Tier 2 or unconfirmed non-interactive Tier 1.
		decision := enforceGateCLI(dec, o.agent, o, jsonOut, activeAudit)
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		start := time.Now()
		if o.async {
			res, code := c.execAsync(aid, line)
			activeAudit.Log(clientAuditEntry{
				Source: "cli", Agent: aid, Action: "exec_async", Target: line,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
				OK: code == exitOK, ExitCode: code, ElapsedMs: time.Since(start).Milliseconds(), Error: res.Error,
			})
			if jsonOut {
				emit(res)
			} else if code == exitOK {
				fmt.Printf("job %s started (state %s)\n", res.Job, res.State)
			} else {
				fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
			}
			os.Exit(code)
		}
		res, code := c.doExecJSON(aid, line, o.timeout, o.maxOut)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Agent: aid, Action: "exec", Target: line,
			GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
			OK: code == exitOK, ExitCode: code, ElapsedMs: res.ElapsedMs, Error: res.Error,
		})
		if jsonOut {
			emit(res)
		} else {
			if res.Stdout != "" {
				fmt.Print(res.Stdout)
			}
			if res.Stderr != "" {
				fmt.Fprint(os.Stderr, RedactForOutput(res.Stderr))
			}
			if res.Exit != nil && *res.Exit != 0 {
				fmt.Fprintf(os.Stderr, "\n[exit %d]\n", *res.Exit)
			}
			if res.Error != "" {
				fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
			}
		}
		os.Exit(code)

	case "jobs":
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.listJobs(aid, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			if len(res.Jobs) == 0 {
				fmt.Println("(no jobs)")
			} else {
				fmt.Printf("%-10s %-8s %-5s %-10s %9s %9s %s\n", "JOB", "STATE", "EXIT", "ELAPSED", "OUT", "ERR", "CMD")
				for _, j := range res.Jobs {
					fmt.Printf("%-10s %-8s %-5d %-10s %9d %9d %s\n", j.Job, j.State, j.Exit,
						(time.Duration(j.ElapsedMs) * time.Millisecond).String(), j.OutBytes, j.ErrBytes, j.Cmd)
				}
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "joblog", "log":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: agctl joblog [-a id] [--follow] [--timeout 60s] <job>", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		overall := o.timeout
		if o.follow && !o.timeoutSet {
			overall = 0 // follow 默认等到 job 结束
		}
		res, code := c.jobLog(aid, rest[0], o.follow, overall, o.maxOut)
		if jsonOut {
			emit(res)
		} else {
			if res.Stdout != "" {
				fmt.Print(res.Stdout)
			}
			if res.Stderr != "" {
				fmt.Fprint(os.Stderr, RedactForOutput(res.Stderr))
			}
			if res.Error != "" {
				fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
			} else {
				fmt.Fprintf(os.Stderr, "\n[job %s %s exit=%d]\n", res.Job, res.State, exitVal(res.Exit))
			}
		}
		os.Exit(code)

	case "jobkill":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: agctl jobkill [-a id] <job>", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.jobKill(aid, rest[0], o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("job %s: %s\n", res.Job, res.State)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "ls", "dir":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: agctl ls [-a id] [-r] <remote path>", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.listDir(aid, rest[0], o.recursive, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			for _, e := range res.Entries {
				kind := "FILE"
				if e.Dir {
					kind = "DIR "
				}
				ts := time.Unix(e.MTime, 0).Format("2006-01-02 15:04:05")
				fmt.Printf("%s %12d %s %s\n", kind, e.Size, ts, e.Name)
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "stat":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: agctl stat [-a id] [--hash] <remote path>", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.statPath(aid, rest[0], o.hash, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			kind := "file"
			if res.Dir {
				kind = "dir"
			}
			fmt.Printf("%s (%s, %d bytes, mtime %s)\n", res.Path, kind, res.Size, time.Unix(res.MTime, 0).Format("2006-01-02 15:04:05"))
			if res.SHA256 != "" {
				fmt.Println("sha256:", res.SHA256)
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "get", "download":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: lyko get [-a id] [-r] [--resume] [--rate KB/s] <remote> [local]", o.agent)
		}
		if o.deleteExtra {
			if verr := validateSyncDeleteCLI(o, rest); verr != nil {
				failOut(jsonOut, exitUsage, verr.Error(), o.agent)
			}
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		local := ""
		if len(rest) >= 2 {
			local = rest[1]
		}
		timeout := o.timeout
		if !o.timeoutSet {
			timeout = 30 * time.Minute
		}
		xopts := buildXferOpts(o, jsonOut)
		if o.recursive {
			if o.deleteExtra {
				plan, perr := c.planSyncDelete(aid, rest[0], local, timeout, xopts)
				if perr != nil {
					failOut(jsonOut, exitFailed, "sync-delete plan: "+perr.Error(), aid)
				}
				// The gate is enforced only after the remote manifest and local
				// tree have been validated and bound to a deterministic plan.
				dec := syncDeletePlanDecision(plan)
				xopts.DeletePlan = plan
				// Freeze plan identity, agent, connection, roots and options
				// before the approval prompt; execution revalidates the object
				// and the plan still separately checks digest+agent+roots.
				ap, aerr := newApproval(c, nil, aid, "sync-delete", rest[0], local, xopts)
				if aerr != nil {
					failOut(jsonOut, exitDenied, "sync-delete approval: "+aerr.Error(), aid)
				}
				enforceGateCLI(dec, aid, o, jsonOut, activeAudit)
				if verr := ap.validateFor("sync-delete", rest[0], local, xopts); verr != nil {
					failOut(jsonOut, exitDenied, "sync-delete approval invalid: "+verr.Error(), aid)
				}
				res, code := c.getTreeSyncDelete(aid, rest[0], local, o.rate*1024, timeout, xopts)
				if jsonOut {
					emit(res)
				} else if code == exitOK {
					fmt.Printf("[saved] %d files, %d bytes -> %s (local %s)", res.Files, res.Bytes, res.Remote, res.Local)
					if res.Skipped > 0 {
						fmt.Printf(" (skipped %d)", res.Skipped)
					}
					if res.Deleted > 0 {
						fmt.Printf(" (deleted %d)", res.Deleted)
					}
					fmt.Println()
				} else {
					for _, e := range res.Errors {
						fmt.Fprintln(os.Stderr, "error:", RedactForOutput(e))
					}
					if res.Error != "" {
						fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
					}
				}
				os.Exit(code)
			}
			if local == "" {
				local = "."
			}
			res, code := c.getTree(aid, rest[0], local, o.rate*1024, timeout, xopts)
			if jsonOut {
				emit(res)
			} else if code == exitOK {
				fmt.Printf("[saved] %d files, %d bytes -> %s", res.Files, res.Bytes, res.Remote)
				if res.Skipped > 0 {
					fmt.Printf(" (skipped %d)", res.Skipped)
				}
				if res.Deleted > 0 {
					fmt.Printf(" (deleted %d)", res.Deleted)
				}
				fmt.Println()
				if res.PathNote != "" {
					fmt.Fprintln(os.Stderr, "[path] "+RedactForOutput(res.PathNote))
				}
			} else {
				for _, e := range res.Errors {
					fmt.Fprintln(os.Stderr, "error:", RedactForOutput(e))
				}
				if res.Error != "" {
					fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
				}
			}
			os.Exit(code)
		}
		var off int64
		if o.resume {
			if fi, serr := os.Stat(resolveLocal(local, rest[0])); serr == nil && !fi.IsDir() {
				off = fi.Size()
			}
		}
		res, code := c.getJSON(aid, rest[0], local, off, o.rate*1024, timeout, xopts)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			switch {
			case res.Skipped:
				fmt.Printf("[skipped] %s (%d bytes, unchanged)\n", res.Local, res.Size)
			case res.ResumedFrom > 0:
				fmt.Printf("[saved] %s (%d bytes, resumed at %d)\n", res.Local, res.Size, res.ResumedFrom)
			default:
				fmt.Printf("[saved] %s (%d bytes)\n", res.Local, res.Size)
			}
			if strings.Contains(res.P2PNote, "--urelay skipped") {
				fmt.Fprintln(os.Stderr, "[path] "+RedactForOutput(res.P2PNote))
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "put", "upload":
		if len(rest) < 2 {
			failOut(jsonOut, exitUsage, "usage: agctl put [-a id] [-r] [--resume] [--rate KB/s] <local> <remote>", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		timeout := o.timeout
		if !o.timeoutSet {
			timeout = 30 * time.Minute
		}
		xopts := buildXferOpts(o, jsonOut)
		if o.recursive {
			res, code := c.putTree(aid, rest[0], rest[1], o.rate*1024, timeout, xopts)
			if jsonOut {
				emit(res)
			} else if code == exitOK {
				fmt.Printf("[uploaded] %d files, %d bytes -> %s", res.Files, res.Bytes, res.Remote)
				if res.Skipped > 0 {
					fmt.Printf(" (skipped %d)", res.Skipped)
				}
				fmt.Println()
				if res.PathNote != "" {
					fmt.Fprintln(os.Stderr, "[path] "+RedactForOutput(res.PathNote))
				}
			} else {
				for _, e := range res.Errors {
					fmt.Fprintln(os.Stderr, "error:", RedactForOutput(e))
				}
				if res.Error != "" {
					fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
				}
			}
			os.Exit(code)
		}
		res, code := c.putJSON(aid, rest[0], rest[1], o.rate*1024, timeout, xopts)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			switch {
			case res.Skipped:
				fmt.Printf("[skipped] %s (unchanged)\n", res.Remote)
			case res.ResumedFrom > 0:
				fmt.Printf("[uploaded] %d bytes -> %s (resumed at %d)\n", res.Size, res.Remote, res.ResumedFrom)
			default:
				fmt.Printf("[uploaded] %d bytes -> %s\n", res.Size, res.Remote)
			}
			if strings.Contains(res.P2PNote, "--urelay skipped") {
				fmt.Fprintln(os.Stderr, "[path] "+RedactForOutput(res.P2PNote))
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "sysinfo":
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.sysinfo(aid, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Println(string(res.Sysinfo))
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "screenshot":
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.screenshot(aid, o.out, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("[screenshot] %s (%d bytes)\n", res.Path, res.Size)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "pf":
		var specs []pfSpec
		for _, s := range o.pfL {
			sp, err := parsePfSpec("L", s)
			if err != nil {
				failOut(jsonOut, exitUsage, err.Error(), o.agent)
			}
			specs = append(specs, sp)
		}
		for _, s := range o.pfR {
			sp, err := parsePfSpec("R", s)
			if err != nil {
				failOut(jsonOut, exitUsage, err.Error(), o.agent)
			}
			specs = append(specs, sp)
		}
		for _, s := range o.pfD {
			sp, err := parsePfSpec("D", s)
			if err != nil {
				failOut(jsonOut, exitUsage, err.Error(), o.agent)
			}
			specs = append(specs, sp)
		}
		if len(specs) == 0 {
			failOut(jsonOut, exitUsage, "usage: lyko pf [-a id] -L local:host:port [-R remote:host:port] [-D localPort]", o.agent)
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		sess := newPfSess(c, aid, specs)
		activeAudit.Log(clientAuditEntry{Source: "cli", Agent: aid, Action: "pf", Target: sess.statusText(), GateTier: tierAllow, Decision: "auto_allow", OK: true})
		// Ctrl-C 清理远端监听
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt)
		go func() {
			<-sigCh
			fmt.Println("\n[pf] 退出，清理转发...")
			sess.close()
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}()
		if err := sess.run(func(f string, a ...interface{}) { fmt.Printf(f+"\n", a...) }); err != nil {
			failOut(jsonOut, exitFailed, err.Error(), aid)
		}
		fmt.Println("[pf] 已结束")
		os.Exit(0)

	case "vnc":
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		opts := vncOpts{
			FPS: o.fps, Q: o.quality, Scale: o.scale, ViewOnly: o.view, Port: o.port,
			Timeout: o.timeout,
		}
		if opts.FPS == 0 {
			opts.FPS = 10
		}
		if opts.Q == 0 {
			opts.Q = 45
		}
		if opts.Scale == 0 {
			opts.Scale = 0.6
		}
		activeAudit.Log(clientAuditEntry{Source: "cli", Agent: aid, Action: "vnc", GateTier: tierAllow, Decision: "auto_allow", OK: true})
		if err := c.vncOpen(aid, opts, func(f string, a ...interface{}) { fmt.Printf(f+"\n", a...) }); err != nil {
			failOut(jsonOut, exitFailed, err.Error(), aid)
		}
		os.Exit(0)

	case "clip":
		if len(rest) < 1 || (rest[0] != "get" && rest[0] != "set") {
			failOut(jsonOut, exitUsage, "usage: agctl clip [-a id] get | agctl clip [-a id] set [--stdin] <text>", o.agent)
		}
		op := rest[0]
		text := strings.Join(rest[1:], " ")
		if op == "set" && o.stdinCmd {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
			text = strings.TrimRight(string(b), "\r\n")
		}
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.clipOp(aid, op, text, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			if op == "get" {
				fmt.Println(res.Text)
			} else {
				fmt.Println("ok")
			}
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "ping":
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.doPingJSON(aid, o.timeout)
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("%s rtt %dms\n", res.Agent, res.RttMs)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "elevate":
		dec := evaluateAction("elevate", o.agent)
		decision := enforceGateCLI(dec, o.agent, o, jsonOut, activeAudit)
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.doElevateJSON(aid, o.timeout)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Agent: aid, Action: "elevate", GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("[agent] %s\n", res.Message)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "p2p-diag":
		os.Exit(runP2PDiag(o, jsonOut))
	case "watch":
		os.Exit(runWatch(o, jsonOut))
	case "wait":
		c := mustDial(o, jsonOut)
		a, err := c.waitAgent(o.agent, o.timeout)
		if err != nil {
			failOut(jsonOut, errCode(err), err.Error(), o.agent)
		}
		if jsonOut {
			emit(struct {
				OK    bool   `json:"ok"`
				Agent jAgent `json:"agent"`
			}{OK: true, Agent: toJAgent(*a)})
		} else {
			fmt.Printf("%s online (elevated=%v integrity=%s ver=%s)\n", a.ID, a.Elevated, a.Integrity, a.Ver)
		}

	case "generate", "gen":
		os.Exit(runGenerate(o, jsonOut))
	case "keys":
		os.Exit(runKeys(o, jsonOut, ""))
	case "revoke":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: lyko revoke [-y|--yes] <label或key前缀>", o.agent)
		}
		target := strings.Join(rest, " ")
		// The gate/audit/display copy is built for the revoke operation type;
		// the exact original target is still what runRevoke sends to the hub.
		shown := revokeDisplayTarget(target)
		dec := evaluateAction("revoke", shown)
		decision := enforceGateCLI(dec, "", o, jsonOut, activeAudit)
		code, errText := runRevoke(o, jsonOut, target)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Action: "revoke", Target: shown, GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: errText,
		})
		if code != exitOK {
			failOut(jsonOut, code, errText, "")
		}
		os.Exit(code)

	case "update":
		if len(rest) < 1 {
			failOut(jsonOut, exitUsage, "usage: lyko update [-a id] [-y|--yes] <local lykod.exe>", o.agent)
		}
		dec := evaluateAction("update", rest[0])
		decision := enforceGateCLI(dec, o.agent, o, jsonOut, activeAudit)
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.doUpdate(aid, rest[0], o.timeout)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Agent: aid, Action: "update", Target: rest[0], GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("[updated] %s now on ver=%s (since=%d)\n", res.Agent, res.Ver, res.Since)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	case "stop", "bye":
		dec := evaluateAction("stop", o.agent)
		decision := enforceGateCLI(dec, o.agent, o, jsonOut, activeAudit)
		c := mustDial(o, jsonOut)
		aid := pickAgent(c, o, jsonOut)
		res, code := c.doBye(aid)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Agent: aid, Action: "stop", GateTier: dec.Tier, GateRule: dec.Rule,
			Decision: decision, OK: code == exitOK, ExitCode: code, Error: res.Error,
		})
		if jsonOut {
			emit(res)
		} else if code == exitOK {
			fmt.Printf("[stop] %s is offline\n", aid)
		} else {
			fmt.Fprintln(os.Stderr, "error: "+RedactForOutput(res.Error))
		}
		os.Exit(code)

	default:
		failOut(jsonOut, exitUsage, fmt.Sprintf("unknown command %q (try: lyko help)", redactLongHexForDisplay(cmd)), o.agent)
	}
}
