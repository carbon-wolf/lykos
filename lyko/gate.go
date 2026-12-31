package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Three-tier deterministic command safety gate (tool-layer, model-independent).
//
//   - Tier 0 (allow):   Strictly read-only commands with no unsafe shell metacharacters
//                       and no sensitive credential path access. Auto-allowed.
//   - Tier 1 (confirm): Default fail-closed tier for mutations, scripts, pipes to
//                       non-read-only commands, redirections, sensitive reads, or
//                       destructive CLI operations. Requires interactive confirmation
//                       or explicit --yes.
//   - Tier 2 (deny):    Irreversible catastrophic commands (disk format, root wipe,
//                       shadow/event wipe, host shutdown/reboot). Hard-refused even
//                       when --yes is passed.
//
// The gate is lexical and evaluates the submitted command line(s), not a live shell
// session or script. It is a guardrail, not a sandbox for persistent cmd.exe state.

const (
	tierAllow   = "allow"
	tierConfirm = "confirm"
	tierDeny    = "deny"
)

type gateDecision struct {
	Tier   string `json:"tier"`
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	Action string `json:"action,omitempty"`
	Cmd    string `json:"cmd,omitempty"`
}

type denyRule struct {
	name   string
	reason string
	re     *regexp.Regexp
}

var hardDenyRules = []denyRule{
	{
		name:   "disk-format",
		reason: "disk/partition formatting or wiping is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(format(\.com|\.exe)?\s+[a-z]:|diskpart(\.exe)?\b|mkfs(\.[a-z0-9]+)?\b|wipefs\b|shred\b|cipher(\.exe)?\s+[^\r\n]*/w\b)`),
	},
	{
		name:   "raw-disk-dd",
		reason: "writing directly to a block device via dd is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])dd\s+[^\r\n]*\bof=/dev/`),
	},
	{
		name:   "rm-rf-root",
		reason: "recursive force deletion of root/home/system path is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])rm\s+[^\r\n]*-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(/\*?|~|"\s*/\s*"|'\s*/\s*'|\$home)\s*(?:$|[;&|])`),
	},
	{
		name:   "win-del-recursive-force",
		reason: "Windows recursive silent force deletion (del /f /s /q) is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])del(\.exe)?\s+[^\r\n]*(/f[^\r\n]*/s[^\r\n]*/q|/s[^\r\n]*/f[^\r\n]*/q|/q[^\r\n]*/f[^\r\n]*/s|/s[^\r\n]*/q[^\r\n]*/f)`),
	},
	{
		name:   "win-rd-system",
		reason: "recursive force removal of root drive or Windows system directory is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(rd|rmdir)(\.exe)?\s+[^\r\n]*/s[^\r\n]*([a-z]:\\?\s*$|c:\\windows|c:\\users|c:\\program)`),
	},
	{
		name:   "ps-remove-system",
		reason: "PowerShell recursive force removal of root/system path is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(remove-item|ri|rm|del)\s+[^\r\n]*(-recurse|-r)[^\r\n]*([a-z]:\\?\s*$|c:\\windows|/\s*$)`),
	},
	{
		name:   "boot-or-shadow-tamper",
		reason: "boot configuration, volume shadow copy, or event log destruction is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(bcdedit(\.exe)?\b|vssadmin(\.exe)?\s+delete\s+shadows|wbadmin(\.exe)?\s+delete\b|wevtutil(\.exe)?\s+cl\b)`),
	},
	{
		name:   "reg-delete-hklm",
		reason: "deleting HKLM registry hives is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])reg(\.exe)?\s+delete\s+["']?(hklm|hkey_local_machine)\\`),
	},
	{
		name:   "chmod-chown-root",
		reason: "recursive permission/ownership rewrite on root filesystem is permanently blocked",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(chmod|chown)\s+[^\r\n]*-r[^\r\n]*\s+/\s*(?:$|[;&|])`),
	},
	{
		name:   "host-power",
		reason: "shutting down or rebooting the remote host is permanently blocked via exec",
		re:     regexp.MustCompile(`(?i)(?:^|[\s;&|])(shutdown(\.exe)?\b|reboot\b|poweroff\b|halt\b|init\s+[06]\b|stop-computer\b|restart-computer\b)`),
	},
	{
		name:   "fork-bomb",
		reason: "shell fork bomb pattern is permanently blocked",
		re:     regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`),
	},
}

var sensitivePathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(^|[/\\~])\.ssh([/\\]|$)`),
	regexp.MustCompile(`(?i)\b(id_rsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)\b`),
	regexp.MustCompile(`(?i)(^|[/\\])(\.env(\.[a-z0-9_-]+)?|shadow|gshadow|master\.key|ntds\.dit|sam|security)$`),
	regexp.MustCompile(`(?i)\.(pem|key|pfx|p12|kdbx|jks)$`),
	regexp.MustCompile(`(?i)(/etc/shadow|/etc/gshadow|\\config\\sam|\\config\\security|\\credentials\\)`),
}

// evaluateExec classifies a shell command line into Tier 0 (allow), Tier 1 (confirm), or Tier 2 (deny).
func evaluateExec(cmd string) gateDecision {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return gateDecision{Tier: tierConfirm, Rule: "empty-cmd", Reason: "empty command", Action: "exec", Cmd: trimmed}
	}

	// 1. Tier 2 hard-deny always wins first (even if quoted/piped/chained).
	for _, r := range hardDenyRules {
		if r.re.MatchString(trimmed) {
			return gateDecision{
				Tier:   tierDeny,
				Rule:   r.name,
				Reason: r.reason,
				Action: "exec",
				Cmd:    trimmed,
			}
		}
	}

	// 2. Reject multi-line scripts or obfuscated/encoded shells from Tier 0.
	if strings.ContainsAny(trimmed, "\r\n") {
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "multiline-script",
			Reason: "multi-line command requires confirmation",
			Action: "exec",
			Cmd:    trimmed,
		}
	}

	// 3. Tokenize and check shell metacharacters.
	segments, unsafeMeta, parseErr := splitShellPipeline(trimmed)
	if parseErr != "" {
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "parse-ambiguous",
			Reason: parseErr,
			Action: "exec",
			Cmd:    trimmed,
		}
	}
	if unsafeMeta != "" {
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "shell-metachar",
			Reason: fmt.Sprintf("command uses shell operator %q (fail-closed)", unsafeMeta),
			Action: "exec",
			Cmd:    trimmed,
		}
	}
	if len(segments) == 0 {
		return gateDecision{Tier: tierConfirm, Rule: "empty-pipeline", Reason: "no command tokens", Action: "exec", Cmd: trimmed}
	}

	// 4. Every segment in a simple pipeline must be strictly read-only AND free of sensitive path reads.
	for i, seg := range segments {
		if reason := checkSensitiveArgs(seg); reason != "" {
			return gateDecision{
				Tier:   tierConfirm,
				Rule:   "sensitive-path",
				Reason: reason,
				Action: "exec",
				Cmd:    trimmed,
			}
		}
		if ok, reason := isReadOnlySegment(seg, i > 0); !ok {
			return gateDecision{
				Tier:   tierConfirm,
				Rule:   "non-readonly",
				Reason: reason,
				Action: "exec",
				Cmd:    trimmed,
			}
		}
	}

	return gateDecision{
		Tier:   tierAllow,
		Rule:   "readonly-allowlist",
		Reason: "all pipeline segments match read-only allowlist",
		Action: "exec",
		Cmd:    trimmed,
	}
}

// evaluateAction gates non-exec mutating CLI/REPL actions.
func evaluateAction(action, target string) gateDecision {
	switch action {
	case "sync-delete":
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "sync-delete",
			Reason: "sync --delete removes extra files on destination",
			Action: action,
			Cmd:    target,
		}
	case "update":
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "agent-update",
			Reason: "replacing remote lykod binary and restarting process",
			Action: action,
			Cmd:    target,
		}
	case "stop", "bye":
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "agent-stop",
			Reason: "stopping remote lykod process (agent will go offline)",
			Action: action,
			Cmd:    target,
		}
	case "elevate":
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "agent-elevate",
			Reason: "requesting elevated privileges on remote host",
			Action: action,
			Cmd:    target,
		}
	case "revoke":
		return gateDecision{
			Tier:   tierConfirm,
			Rule:   "key-revoke",
			Reason: "revoking authentication credential on hub",
			Action: action,
			Cmd:    target,
		}
	default:
		return gateDecision{
			Tier:   tierAllow,
			Rule:   "action-allow",
			Reason: "read-only or standard action",
			Action: action,
			Cmd:    target,
		}
	}
}

// splitShellPipeline splits a single-line command by '|' while keeping the gate fail-closed for
// both POSIX-ish and cmd.exe syntax. cmd.exe does NOT treat single quotes as quoting: operators,
// ^ and % expansion inside '...' are still detected and force Tier 1. % is rejected anywhere
// because cmd.exe expands %VAR% even inside single or double quotes. Double-quoted characters
// that cmd.exe does not treat as operators remain token data.
func splitShellPipeline(s string) (segments [][]string, unsafeMeta string, parseErr string) {
	var curSeg []string
	var tok strings.Builder
	inTok := false
	var quote rune

	flushTok := func() {
		if inTok {
			curSeg = append(curSeg, tok.String())
			tok.Reset()
			inTok = false
		}
	}
	flushSeg := func() {
		flushTok()
		if len(curSeg) > 0 {
			segments = append(segments, curSeg)
			curSeg = nil
		}
	}

	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			// cmd.exe expands %VAR% even inside single or double quotes.
			if c == '%' {
				return nil, "%", ""
			}
			// cmd.exe has no single-quote quoting: operators and ^ inside '...' remain active.
			if quote == '\'' {
				switch c {
				case '&', '|', '<', '>', ';', '^':
					return nil, string(c), ""
				}
			}
			// Command substitution still expands inside double quotes in bash/PS.
			if quote == '"' {
				if c == '`' {
					return nil, "`", ""
				}
				if c == '$' && i+1 < len(rs) && rs[i+1] == '(' {
					return nil, "$(", ""
				}
			}
			tok.WriteRune(c)
			inTok = true
			continue
		}

		switch c {
		case '\'', '"':
			quote = c
			inTok = true
		case '`':
			return nil, "`", ""
		case '$':
			if i+1 < len(rs) && rs[i+1] == '(' {
				return nil, "$(", ""
			}
			tok.WriteRune(c)
			inTok = true
		case '%':
			// cmd.exe expands %VAR% even when quoted; never auto-allow it.
			return nil, "%", ""
		case ';':
			return nil, ";", ""
		case '>':
			if i+1 < len(rs) && rs[i+1] == '>' {
				return nil, ">>", ""
			}
			return nil, ">", ""
		case '<':
			return nil, "<", ""
		case '&':
			if i+1 < len(rs) && rs[i+1] == '&' {
				return nil, "&&", ""
			}
			return nil, "&", ""
		case '|':
			if i+1 < len(rs) && rs[i+1] == '|' {
				return nil, "||", ""
			}
			flushSeg()
		case '^':
			// cmd.exe escape character can smuggle metacharacters
			return nil, "^", ""
		default:
			if unicode.IsSpace(c) {
				flushTok()
			} else {
				tok.WriteRune(c)
				inTok = true
			}
		}
	}
	if quote != 0 {
		return nil, "", "unclosed quote in command"
	}
	flushSeg()
	return segments, "", ""
}

func checkSensitiveArgs(args []string) string {
	for _, a := range args[1:] {
		clean := strings.Trim(a, `"'`)
		for _, re := range sensitivePathPatterns {
			if re.MatchString(clean) {
				return fmt.Sprintf("argument %q matches sensitive credential path", clean)
			}
		}
	}
	return ""
}

func normCmdName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, `"'`)
	// Strip path prefix (e.g. C:\Windows\System32\ipconfig.exe -> ipconfig)
	s = filepath.Base(strings.ReplaceAll(s, `\`, `/`))
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".cmd")
	s = strings.TrimSuffix(s, ".bat")
	return s
}

var simpleReadOnlyCmds = map[string]bool{
	// Cross-platform / Unix read-only inspection
	"ls": true, "cat": true, "head": true, "tail": true, "wc": true,
	"grep": true, "egrep": true, "fgrep": true,
	"stat": true, "file": true, "pwd": true, "whoami": true, "id": true,
	"uname": true, "hostname": true, "uptime": true, "date": true,
	"df": true, "du": true, "free": true, "ps": true, "ss": true,
	"netstat": true, "dig": true, "nslookup": true,
	"ping": true, "lsblk": true, "lscpu": true, "lspci": true, "lsusb": true,
	"dmesg": true, "journalctl": true, "which": true, "whereis": true,
	"readlink": true, "realpath": true, "basename": true, "dirname": true,
	"sort": true, "uniq": true, "cut": true, "tr": true, "echo": true,
	"md5sum": true, "sha256sum": true, "cksum": true,
	// Windows cmd read-only inspection
	"dir": true, "type": true, "ver": true, "vol": true,
	"systeminfo": true, "tasklist": true, "ipconfig": true, "getmac": true,
	"tracert": true, "pathping": true, "where": true, "findstr": true,
	"chcp": true, "driverquery": true, "quser": true, "qwinsta": true,
	"query": true, "tree": true, "more": true,
	// PowerShell strictly read-only Get-* / Test-* cmdlets
	"get-process": true, "get-service": true, "get-childitem": true,
	"get-content": true, "get-item": true, "get-itemproperty": true,
	"get-location": true, "get-date": true, "get-host": true,
	"get-computerinfo": true, "get-volume": true, "get-disk": true,
	"get-partition": true, "get-netipaddress": true, "get-netipconfiguration": true,
	"get-netroute": true, "get-nettcpconnection": true, "get-netudpendpoint": true,
	"get-netadapter": true, "get-dnsclientserveraddress": true,
	"get-eventlog": true, "get-winevent": true, "get-hotfix": true,
	"get-scheduledtask": true, "get-localuser": true, "get-localgroup": true,
	"select-string": true, "select-object": true, "where-object": true,
	"measure-object": true, "format-table": true, "format-list": true,
	"test-connection": true, "test-netconnection": true, "resolve-dnsname": true,
}

func isShellInterpreterName(cmd string) bool {
	switch cmd {
	case "cmd", "powershell", "powershell_ise", "pwsh", "sh", "bash", "zsh", "fish", "wsl",
		"py", "pyw", "pythonw", "jshell", "node", "nodejs", "deno", "bun",
		"wscript", "cscript", "mshta", "rundll32", "iex", "invoke-expression":
		return true
	}
	for _, prefix := range []string{"python", "lua", "php", "perl", "ruby"} {
		if strings.HasPrefix(cmd, prefix) {
			return true
		}
	}
	return false
}

func isReadOnlySegment(seg []string, hasPipedInput bool) (bool, string) {
	if len(seg) == 0 {
		return false, "empty segment"
	}
	cmd := normCmdName(seg[0])
	args := seg[1:]

	// Explicitly disallow shell wrappers / scripting engines from auto-allow.
	if isShellInterpreterName(cmd) {
		return false, fmt.Sprintf("shell/interpreter %q requires confirmation", cmd)
	}

	if simpleReadOnlyCmds[cmd] {
		// Guard against mutating flags on otherwise read-only tools.
		if ok, reason := simpleReadOnlyArgPolicy(cmd, args, hasPipedInput); !ok {
			return false, reason
		}
		return true, ""
	}

	// Subcommand-scoped read-only tools
	switch cmd {
	case "find":
		if !hasPipedInput && !findHasExplicitFileArg(args) {
			return false, "find requires an explicit search string and file/path argument"
		}
		// Windows `find` is string search; Unix `find` can mutate with -delete/-exec/-ok/-fprint.
		for _, a := range args {
			la := strings.ToLower(a)
			switch la {
			case "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls":
				return false, fmt.Sprintf("find %s can mutate or execute commands", a)
			}
		}
		return true, ""
	case "sc":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			if sub == "query" || sub == "queryex" || sub == "qc" || sub == "qdescription" || sub == "enumdepend" {
				return true, ""
			}
		}
		return false, "sc subcommand is not read-only"
	case "route":
		if len(args) >= 1 && strings.ToLower(args[0]) == "print" {
			return true, ""
		}
		return false, "route requires confirmation unless 'route print'"
	case "arp":
		if ok, reason := arpReadOnlyArgs(args); ok {
			return true, ""
		} else {
			return false, reason
		}
	case "ip":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			isReadObj := sub == "a" || sub == "addr" || sub == "address" || sub == "r" || sub == "route" || sub == "l" || sub == "link" || sub == "n" || sub == "neigh"
			if isReadObj && (len(args) == 1 || strings.ToLower(args[1]) == "show" || strings.ToLower(args[1]) == "list") {
				return true, ""
			}
		}
		return false, "ip command is not strictly read-only show/list"
	case "systemctl":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			if sub == "status" || sub == "is-active" || sub == "is-enabled" || sub == "is-failed" || sub == "list-units" || sub == "list-unit-files" || sub == "list-timers" || sub == "cat" {
				return true, ""
			}
		}
		return false, "systemctl subcommand modifies unit state"
	case "docker":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			if sub == "ps" || sub == "images" || sub == "logs" || sub == "inspect" || sub == "stats" || sub == "info" || sub == "version" {
				return true, ""
			}
		}
		return false, "docker subcommand requires confirmation"
	case "netsh":
		if len(args) >= 1 && strings.EqualFold(args[0], "show") {
			for _, a := range args[1:] {
				la := strings.ToLower(a)
				if la == "-f" || la == "/f" || strings.HasPrefix(la, "-f=") || strings.HasPrefix(la, "/f=") || la == "exec" {
					return false, fmt.Sprintf("netsh %s can execute a script", a)
				}
			}
			return true, ""
		}
		return false, "netsh requires confirmation unless the first command is 'show'"
	case "reg":
		if len(args) >= 1 && strings.ToLower(args[0]) == "query" {
			return true, ""
		}
		return false, "reg without 'query' requires confirmation"
	}

	return false, fmt.Sprintf("command %q is not in read-only allowlist", cmd)
}

func arpReadOnlyArgs(args []string) (bool, string) {
	if len(args) == 0 || len(args) > 2 {
		return false, "arp requires confirmation unless listing table (-a/-n) with at most one target"
	}
	switch strings.ToLower(args[0]) {
	case "-a", "-n", "-an":
	default:
		return false, "arp requires confirmation unless listing table (-a/-n)"
	}
	if len(args) == 2 && (strings.HasPrefix(args[1], "-") || strings.HasPrefix(args[1], "/")) {
		return false, "arp extra arguments are not a read-only target"
	}
	return true, ""
}

// ipconfigReadOnlyArgs 只允许无参数或明确的只读开关，避免继续维护不断增长的危险开关黑名单。
func ipconfigReadOnlyArgs(args []string) (bool, string) {
	if len(args) == 0 {
		return true, ""
	}
	hasSwitch, hasShowClassID := false, false
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			continue
		}
		switch strings.ToLower(a) {
		case "/all", "/allcompartments", "/displaydns":
			hasSwitch = true
		case "/showclassid":
			hasSwitch = true
			hasShowClassID = true
		default:
			return false, fmt.Sprintf("ipconfig %s is not an allowed read-only switch", a)
		}
	}
	if !hasSwitch {
		return false, "ipconfig requires an allowed read-only switch or no arguments"
	}
	if !hasShowClassID {
		for _, a := range args {
			if !strings.HasPrefix(a, "/") {
				return false, fmt.Sprintf("ipconfig unexpected argument %q", a)
			}
		}
	}
	return true, ""
}

func hasArgPrefix(args []string, prefixes string) bool {
	for _, a := range args {
		if a != "" && strings.ContainsRune(prefixes, rune(a[0])) {
			return true
		}
	}
	return false
}

func isWindowsFindSwitch(s string) bool {
	switch strings.ToLower(s) {
	case "/v", "/c", "/n", "/i":
		return true
	default:
		return false
	}
}

// findHasExplicitFileArg 只处理显式文件/路径形式：Windows find 的已知开关不计入，
// 至少还需搜索串与文件名两个参数；Unix find 的表达式参数同样计入，但单个路径（find .）转确认。
func findHasExplicitFileArg(args []string) bool {
	n := 0
	for _, a := range args {
		if isWindowsFindSwitch(a) {
			continue
		}
		n++
	}
	return n >= 2
}

// simpleReadOnlyArgPolicy 对参数面较宽、会写文件或会从 stdin 读数据的命令做保守白名单。
// hasPipedInput 表示该段位于管道 '|' 之后，stdin 来自上一命令，不会消费 raw Shell 的下一行。
// 未列出的 simpleReadOnlyCmds 继续由各自的既有守卫处理；git 与 rg 已整体移出 Tier 0。
func simpleReadOnlyArgPolicy(cmd string, args []string, hasPipedInput bool) (bool, string) {
	switch cmd {
	case "date":
		// Windows 的 date 无参会进入修改日期的交互提示；只读形式为 date /t。
		if len(args) == 1 && strings.EqualFold(args[0], "/t") {
			return true, ""
		}
		return false, "date requires confirmation unless used as 'date /t'"
	case "hostname", "dmesg", "journalctl":
		if len(args) == 0 {
			return true, ""
		}
		return false, fmt.Sprintf("%s with arguments requires confirmation", cmd)
	case "chcp":
		if len(args) == 0 {
			return true, ""
		}
		return false, "chcp with arguments modifies the console code page"
	case "nslookup":
		// 无参 nslookup 进入交互提示，会吞掉持久 raw shell 的下一条 sin。
		if len(args) > 0 {
			return true, ""
		}
		return false, "nslookup without arguments enters an interactive prompt"
	case "ipconfig":
		return ipconfigReadOnlyArgs(args)
	case "file":
		// file 的编译 magic 等选项会写文件；保守起见任何选项都需确认。
		if hasArgPrefix(args, "-") {
			return false, "file options require confirmation"
		}
		return true, ""
	case "sort":
		if hasArgPrefix(args, "-+/") {
			return false, "sort options require confirmation (only plain file arguments are auto-allowed)"
		}
		if len(args) == 0 && !hasPipedInput {
			return false, "sort without a file or piped input reads stdin"
		}
		return true, ""
	case "more":
		if hasArgPrefix(args, "-+/") {
			return false, "more options require confirmation (only plain file arguments are auto-allowed)"
		}
		if len(args) == 0 && !hasPipedInput {
			return false, "more without a file or piped input reads stdin"
		}
		return true, ""
	case "findstr":
		if hasArgPrefix(args, "/") {
			return false, "findstr options require confirmation"
		}
		if !hasPipedInput && len(args) < 2 {
			return false, "findstr requires an explicit search string and file, or piped input"
		}
		return true, ""
	case "uniq":
		if hasArgPrefix(args, "-+") {
			return false, "uniq options require confirmation"
		}
		// uniq [INPUT [OUTPUT]]：第二个位置参数是输出文件，绝不能自动放行。
		if len(args) >= 2 {
			return false, "uniq with an output file argument is not read-only"
		}
		if len(args) == 0 && !hasPipedInput {
			return false, "uniq without a file or piped input reads stdin"
		}
		return true, ""
	default:
		return true, ""
	}
}

// writeGateConfirmPrompt prints the interactive confirmation prompt using a
// redacted display copy of dec; dec itself is never modified, so audit and
// execution continue to use the original command line.
func writeGateConfirmPrompt(w io.Writer, dec gateDecision, agentID string) {
	shown := RedactGateForOutput(dec)
	fmt.Fprintf(w, "[gate: confirm] target=%s action=%s rule=%s\n", RedactForOutput(agentID), shown.Action, shown.Rule)
	fmt.Fprintf(w, "  reason: %s\n", shown.Reason)
	if shown.Cmd != "" {
		fmt.Fprintf(w, "  cmd:    %s\n", shown.Cmd)
	}
	fmt.Fprint(w, "Proceed? [y/N]: ")
}

// enforceGateCLI applies the 3-tier gate for one-shot CLI invocations.
// Returns (auditDecision, allowed). On denial, emits structured output and exits with exitDenied.
func enforceGateCLI(dec gateDecision, agentID string, o *options, jsonOut bool, audit *clientAuditLogger) string {
	switch dec.Tier {
	case tierAllow:
		return "auto_allow"
	case tierDeny:
		audit.Log(clientAuditEntry{
			Source: "cli", Agent: agentID, Action: dec.Action, Target: dec.Cmd,
			GateTier: dec.Tier, GateRule: dec.Rule, Decision: "denied",
			OK: false, ExitCode: exitDenied, Error: dec.Reason,
		})
		failOutGate(jsonOut, exitDenied, "denied", "blocked by safety gate: "+dec.Reason, agentID, &dec)
		return "denied"
	case tierConfirm:
		if o.yes {
			return "flag_yes"
		}
		if jsonOut || !isTTY() || !stdinIsTTY() {
			msg := "command requires confirmation (re-run interactively or with --yes after review): " + dec.Reason
			audit.Log(clientAuditEntry{
				Source: "cli", Agent: agentID, Action: dec.Action, Target: dec.Cmd,
				GateTier: dec.Tier, GateRule: dec.Rule, Decision: "confirm_required",
				OK: false, ExitCode: exitDenied, Error: msg,
			})
			failOutGate(jsonOut, exitDenied, "confirm_required", msg, agentID, &dec)
			return "confirm_required"
		}
		writeGateConfirmPrompt(os.Stderr, dec, agentID)
		rd := bufio.NewReader(os.Stdin)
		ans, _ := rd.ReadString('\n')
		ans = strings.TrimSpace(strings.ToLower(ans))
		if ans == "y" || ans == "yes" {
			return "user_confirmed"
		}
		audit.Log(clientAuditEntry{
			Source: "cli", Agent: agentID, Action: dec.Action, Target: dec.Cmd,
			GateTier: dec.Tier, GateRule: dec.Rule, Decision: "user_declined",
			OK: false, ExitCode: exitDenied, Error: "cancelled by user",
		})
		failOutGate(jsonOut, exitDenied, "denied", "cancelled by user", agentID, &dec)
		return "user_declined"
	default:
		failOutGate(jsonOut, exitDenied, "denied", "unknown gate decision", agentID, &dec)
		return "denied"
	}
}

func stdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
