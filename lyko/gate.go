package main

import (
	"bufio"
	"fmt"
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
	for _, seg := range segments {
		if reason := checkSensitiveArgs(seg); reason != "" {
			return gateDecision{
				Tier:   tierConfirm,
				Rule:   "sensitive-path",
				Reason: reason,
				Action: "exec",
				Cmd:    trimmed,
			}
		}
		if ok, reason := isReadOnlySegment(seg); !ok {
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

// splitShellPipeline splits a single-line command by '|' while respecting single/double quotes.
// Any redirection (>, <), chaining (&&, ||, ;, &), or command substitution (`...`, $(...), %...%)
// sets unsafeMeta so the caller fails closed to Tier 1.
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
	"grep": true, "egrep": true, "fgrep": true, "rg": true,
	"stat": true, "file": true, "pwd": true, "whoami": true, "id": true,
	"uname": true, "hostname": true, "uptime": true, "date": true,
	"df": true, "du": true, "free": true, "ps": true, "ss": true,
	"netstat": true, "ifconfig": true, "dig": true, "nslookup": true,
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

func isReadOnlySegment(seg []string) (bool, string) {
	if len(seg) == 0 {
		return false, "empty segment"
	}
	cmd := normCmdName(seg[0])
	args := seg[1:]

	// Explicitly disallow shell wrappers / scripting engines from auto-allow.
	switch cmd {
	case "cmd", "powershell", "pwsh", "sh", "bash", "zsh", "fish", "python", "python3", "perl", "ruby", "node", "wscript", "cscript", "mshta", "rundll32", "iex", "invoke-expression":
		return false, fmt.Sprintf("shell/interpreter %q requires confirmation", cmd)
	}

	if simpleReadOnlyCmds[cmd] {
		// Guard against mutating flags on otherwise read-only tools.
		if cmd == "ipconfig" {
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "/release" || la == "/renew" || la == "/flushdns" || la == "/registerdns" {
					return false, fmt.Sprintf("ipconfig %s modifies network state", a)
				}
			}
		}
		if cmd == "sort" {
			for _, a := range args {
				if a == "-o" || strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "--output") {
					return false, "sort -o writes to file"
				}
			}
		}
		return true, ""
	}

	// Subcommand-scoped read-only tools
	switch cmd {
	case "find":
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
		if len(args) >= 1 && (strings.ToLower(args[0]) == "-a" || strings.ToLower(args[0]) == "-n" || strings.ToLower(args[0]) == "-an") {
			return true, ""
		}
		return false, "arp requires confirmation unless listing table (-a/-n)"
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
	case "git":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			if sub == "status" || sub == "log" || sub == "diff" || sub == "branch" || sub == "rev-parse" || sub == "show" {
				for _, a := range args[1:] {
					if a == "-d" || a == "-D" || a == "-m" || a == "-M" || a == "--delete" {
						return false, "git branch mutation flag requires confirmation"
					}
				}
				return true, ""
			}
		}
		return false, "git subcommand requires confirmation"
	case "docker":
		if len(args) >= 1 {
			sub := strings.ToLower(args[0])
			if sub == "ps" || sub == "images" || sub == "logs" || sub == "inspect" || sub == "stats" || sub == "info" || sub == "version" {
				return true, ""
			}
		}
		return false, "docker subcommand requires confirmation"
	case "netsh":
		for _, a := range args {
			if strings.ToLower(a) == "show" {
				return true, ""
			}
		}
		return false, "netsh without 'show' requires confirmation"
	case "reg":
		if len(args) >= 1 && strings.ToLower(args[0]) == "query" {
			return true, ""
		}
		return false, "reg without 'query' requires confirmation"
	}

	return false, fmt.Sprintf("command %q is not in read-only allowlist", cmd)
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
		fmt.Fprintf(os.Stderr, "[gate: confirm] target=%s action=%s rule=%s\n", agentID, dec.Action, dec.Rule)
		fmt.Fprintf(os.Stderr, "  reason: %s\n", dec.Reason)
		if dec.Cmd != "" {
			fmt.Fprintf(os.Stderr, "  cmd:    %s\n", dec.Cmd)
		}
		fmt.Fprint(os.Stderr, "Proceed? [y/N]: ")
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
