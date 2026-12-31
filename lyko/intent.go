package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// This file introduces a small, read-only command intent parser for the REPL.
// It deliberately lives in front of dispatch: every local option is resolved
// against the option table for the canonical command before ensureAgent,
// background task creation, dialing or any audit write can happen.
//
// The table is also the intended single source for the later CLI/REPL intent
// parity work (REFACTOR-N1.1 §4): command aliases are normalized first, local
// options are classified as boolean/value/list flags, and exec-like commands
// treat the first positional argument (or "--") as the start of the remote
// body, which is never scanned for local options.

type intentFlagKind int

const (
	intentBool intentFlagKind = iota
	intentValue
	intentList
	intentOptBool // boolean flag that also accepts =true/false (CLI --insecure)
)

type intentFlagSpec struct {
	Canon string
	Kind  intentFlagKind
}

type intentCommandSpec struct {
	Canon       string
	Implemented bool
	ExecLike    bool
	Flags       map[string]intentFlagSpec
}

// pathPolicy is the single read-only data-path policy bound to one operation.
// It is copied into xferOpts so concurrent operations cannot affect each other.
type pathPolicy struct {
	RelayOnly  bool // --relay: WSS relay only; no UDP, STUN or reuse of UDP links
	URelayOnly bool // --urelay: skip direct punch; only use/reuse UDP relay
}

func (p pathPolicy) isZero() bool { return !p.RelayOnly && !p.URelayOnly }

func (p pathPolicy) validate() error {
	if p.RelayOnly && p.URelayOnly {
		return fmt.Errorf("--relay and --urelay cannot be used together; choose one path policy before any dial")
	}
	return nil
}

// p2pAllowed reports whether P2P (direct or UDP relay) may be attempted at all.
func (p pathPolicy) p2pAllowed() bool { return !p.RelayOnly }

// allowDirect reports whether direct punching is allowed.
func (p pathPolicy) allowDirect() bool { return !p.URelayOnly && !p.RelayOnly }

type intentSpan struct {
	start int
	end   int
}

type intentToken struct {
	text       string
	start, end int
}

// parsedIntent is a read-only description of one submitted REPL command.
// Body is the untouched remote command text for exec-like commands. RawTarget
// preserves the exact revoke target (minus local options) for the actual
// request; display copies are built separately by revoke_display.go.
type parsedIntent struct {
	Action      string
	InvokedAs   string
	Source      string // "cli" | "repl"
	Known       bool
	Implemented bool
	ExecLike    bool
	Bools       map[string]bool
	Values      map[string]string
	Lists       map[string][]string
	Args        []string
	RawTarget   string
	Body        string
	Path        pathPolicy
}

var intentCommandAliases = map[string]string{
	"nodes": "nodes", "agents": "nodes", "list": "nodes",
	"use":  "use",
	"exec": "exec", "run": "exec",
	"get": "get", "download": "get",
	"put": "put", "upload": "put",
	"ls": "ls", "dir": "ls",
	"stat":   "stat",
	"jobs":   "jobs",
	"joblog": "joblog", "log": "joblog",
	"jobkill":    "jobkill",
	"sysinfo":    "sysinfo",
	"screenshot": "screenshot",
	"clip":       "clip",
	"ping":       "ping",
	"elevate":    "elevate",
	"pf":         "pf",
	"vnc":        "vnc",
	"update":     "update",
	"keys":       "keys",
	"revoke":     "revoke",
	"stop":       "stop", "bye": "stop",
	"whoami": "whoami", "status": "whoami",
	"tasks":   "tasks",
	"history": "history",
	"menu":    "menu", "wizard": "menu",
	"clear": "clear", "cls": "clear",
	"reconnect": "reconnect",
	"help":      "help", "?": "help",
	"quit": "quit", "exit": "quit",
	// Standalone-only commands are recognized so --dry-run and unknown
	// options are rejected explicitly instead of falling through to dispatch.
	"generate": "generate", "gen": "generate",
	"watch": "watch", "wait": "wait", "p2p-diag": "p2p-diag",
	"gate-check": "gate-check",
}

var intentCommandSpecs = buildIntentCommandSpecs()

func newIntentFlagSet() map[string]intentFlagSpec {
	return map[string]intentFlagSpec{}
}

func addIntentBool(m map[string]intentFlagSpec, canon string, names ...string) {
	for _, n := range names {
		m[n] = intentFlagSpec{Canon: canon, Kind: intentBool}
	}
}

func addIntentValue(m map[string]intentFlagSpec, canon string, names ...string) {
	for _, n := range names {
		m[n] = intentFlagSpec{Canon: canon, Kind: intentValue}
	}
}

func addIntentList(m map[string]intentFlagSpec, canon string, names ...string) {
	for _, n := range names {
		m[n] = intentFlagSpec{Canon: canon, Kind: intentList}
	}
}

func buildIntentCommandSpecs() map[string]*intentCommandSpec {
	specs := map[string]*intentCommandSpec{}
	add := func(canon string, execLike, implemented bool, flags map[string]intentFlagSpec) {
		if flags == nil {
			flags = newIntentFlagSet()
		}
		specs[canon] = &intentCommandSpec{Canon: canon, ExecLike: execLike, Implemented: implemented, Flags: flags}
	}

	add("exec", true, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "async", "async")
		addIntentValue(m, "timeout", "timeout")
		addIntentBool(m, "yes", "y", "yes")
		return m
	}())

	for _, canon := range []string{"nodes", "use", "whoami", "tasks", "menu", "clear", "reconnect", "help", "quit"} {
		add(canon, false, true, nil)
	}

	add("history", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "c", "c")
		return m
	}())

	add("get", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "recursive", "r", "recursive")
		addIntentBool(m, "resume", "resume")
		addIntentBool(m, "bg", "bg")
		addIntentValue(m, "parallel", "parallel")
		addIntentBool(m, "compress", "compress", "gzip", "z")
		addIntentValue(m, "segments", "segments")
		addIntentBool(m, "skip-existing", "skip-existing")
		addIntentBool(m, "overwrite", "overwrite")
		addIntentBool(m, "tar", "tar")
		addIntentBool(m, "sync", "sync")
		addIntentBool(m, "checksum", "checksum")
		addIntentBool(m, "delete", "delete")
		addIntentBool(m, "relay", "relay")
		addIntentBool(m, "urelay", "urelay")
		addIntentBool(m, "yes", "y", "yes")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())

	add("put", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "recursive", "r", "recursive")
		addIntentBool(m, "resume", "resume")
		addIntentBool(m, "bg", "bg")
		addIntentValue(m, "parallel", "parallel")
		addIntentBool(m, "compress", "compress", "gzip", "z")
		addIntentValue(m, "segments", "segments")
		addIntentBool(m, "skip-existing", "skip-existing")
		addIntentBool(m, "overwrite", "overwrite")
		addIntentBool(m, "tar", "tar")
		addIntentBool(m, "sync", "sync")
		addIntentBool(m, "checksum", "checksum")
		addIntentBool(m, "relay", "relay")
		addIntentBool(m, "urelay", "urelay")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())

	add("ls", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "recursive", "r", "recursive")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	add("stat", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "hash", "hash")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	for _, canon := range []string{"keys"} {
		add(canon, false, true, nil)
	}
	for _, canon := range []string{"jobs", "jobkill", "sysinfo", "screenshot", "clip", "ping"} {
		add(canon, false, true, func() map[string]intentFlagSpec {
			m := newIntentFlagSet()
			addIntentValue(m, "timeout", "timeout")
			return m
		}())
	}
	add("joblog", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "follow", "follow", "f")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	add("elevate", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "yes", "y", "yes")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	add("pf", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentList(m, "L", "L", "local")
		addIntentList(m, "R", "R", "remote")
		addIntentList(m, "D", "D", "socks", "dynamic")
		return m
	}())
	add("vnc", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentValue(m, "fps", "fps")
		addIntentValue(m, "quality", "q", "quality")
		addIntentValue(m, "scale", "scale")
		addIntentBool(m, "view", "view")
		addIntentValue(m, "port", "port")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	add("update", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "yes", "y", "yes")
		addIntentValue(m, "timeout", "timeout")
		return m
	}())
	add("revoke", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "yes", "y", "yes")
		return m
	}())
	add("stop", false, true, func() map[string]intentFlagSpec {
		m := newIntentFlagSet()
		addIntentBool(m, "yes", "y", "yes")
		return m
	}())
	for _, canon := range []string{"generate", "watch", "wait", "p2p-diag"} {
		add(canon, false, false, nil)
	}
	add("gate-check", true, false, nil)
	return specs
}

func canonicalIntentCommand(raw string) (string, bool) {
	canon, ok := intentCommandAliases[raw]
	if !ok {
		return raw, false
	}
	return canon, true
}

func (in parsedIntent) boolVal(name string) bool { return in.Bools[name] }

func (in parsedIntent) intVal(name string, def int) int {
	if v, ok := in.Values[name]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (in parsedIntent) durationVal(name string, def time.Duration) time.Duration {
	if v, ok := in.Values[name]; ok {
		if d, err := parseDur(v); err == nil {
			return d
		}
	}
	return def
}

func scanIntentTokens(rest string) []intentToken {
	var out []intentToken
	i := 0
	for i < len(rest) {
		r, sz := utf8.DecodeRuneInString(rest[i:])
		if unicode.IsSpace(r) {
			i += sz
			continue
		}
		start := i
		for i < len(rest) {
			r, sz = utf8.DecodeRuneInString(rest[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += sz
		}
		out = append(out, intentToken{text: rest[start:i], start: start, end: i})
	}
	return out
}

func rawAfterIntentExclusions(rest string, excluded []intentSpan) string {
	if len(excluded) == 0 {
		return strings.TrimSpace(rest)
	}
	var chunks []string
	last := 0
	for _, sp := range excluded {
		if sp.start < last || sp.end > len(rest) {
			continue
		}
		if c := strings.TrimSpace(rest[last:sp.start]); c != "" {
			chunks = append(chunks, c)
		}
		last = sp.end
	}
	if c := strings.TrimSpace(rest[last:]); c != "" {
		chunks = append(chunks, c)
	}
	return strings.Join(chunks, " ")
}

func dryRunIntentError(invoked string) error {
	return fmt.Errorf("--dry-run is not supported in the interactive REPL (command %q was not executed); use the standalone CLI instead: lyko exec --dry-run \"<command>\" or lyko gate-check \"<command>\"", invoked)
}

// hasDryRunOption is used only for standalone-only/unknown command names where
// no REPL flag table exists; it scans option-looking tokens before "--".
func hasDryRunOption(rest string) bool {
	for _, tok := range scanIntentTokens(rest) {
		if tok.text == "--" {
			return false
		}
		if len(tok.text) > 1 && tok.text[0] == '-' {
			name := tok.text
			if k := strings.IndexByte(name, '='); k > 1 {
				name = name[:k]
			}
			if strings.TrimLeft(name, "-") == "dry-run" {
				return true
			}
		}
	}
	return false
}

func validateIntentFlagValue(command, canon, val string) error {
	switch canon {
	case "timeout":
		if _, err := parseDur(val); err != nil {
			return fmt.Errorf("bad --timeout %q: %v", val, err)
		}
	case "parallel":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 32 {
			return fmt.Errorf("bad --parallel %q (1..32)", val)
		}
	case "segments":
		n, err := strconv.Atoi(val)
		if err != nil || n < 2 || n > 16 {
			return fmt.Errorf("bad --segments %q (2..16)", val)
		}
	case "fps":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 30 {
			return fmt.Errorf("bad --fps %q", val)
		}
	case "quality":
		n, err := strconv.Atoi(val)
		if err != nil || n < 10 || n > 95 {
			return fmt.Errorf("bad --q %q", val)
		}
	case "scale":
		f, err := strconv.ParseFloat(val, 64)
		if err != nil || f < 0.25 || f > 1 {
			return fmt.Errorf("bad --scale %q", val)
		}
	case "port":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("bad --port %q", val)
		}
	case "rate", "max":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return fmt.Errorf("bad --%s %q", canon, val)
		}
	case "count":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 {
			return fmt.Errorf("bad --count %q", val)
		}
	case "insecure":
		if _, err := strconv.ParseBool(val); err != nil {
			return fmt.Errorf("invalid --insecure value %q", val)
		}
	}
	return nil
}

// parseREPLIntent resolves command aliases and validates every local option
// before dispatch. Unknown/unsupported options, missing or malformed values,
// options attached with "=value" to boolean flags and --dry-run are all
// rejected here, before ensureAgent or any network/background/audit action.
func parseREPLIntent(rawCmd, rest string) (parsedIntent, error) {
	in := parsedIntent{
		InvokedAs: rawCmd,
		Source:    "repl",
		Bools:     map[string]bool{},
		Values:    map[string]string{},
		Lists:     map[string][]string{},
	}
	canon, known := canonicalIntentCommand(rawCmd)
	in.Action = canon
	in.Known = known
	spec := intentCommandSpecs[canon]
	if !known || spec == nil {
		if hasDryRunOption(rest) {
			return parsedIntent{}, dryRunIntentError(rawCmd)
		}
		return in, nil
	}
	in.ExecLike = spec.ExecLike
	in.Implemented = spec.Implemented
	if !spec.Implemented {
		if hasDryRunOption(rest) {
			return parsedIntent{}, dryRunIntentError(rawCmd)
		}
		return in, nil
	}

	rawTokens := scanIntentTokens(rest)
	var args []string
	var excluded []intentSpan

	for i := 0; i < len(rawTokens); i++ {
		tok := rawTokens[i]
		if tok.text == "--" {
			excluded = append(excluded, intentSpan{tok.start, tok.end})
			if spec.ExecLike {
				in.Body = strings.TrimSpace(rest[tok.end:])
				break
			}
			// Non-exec: everything after "--" is positional data, never an option.
			for j := i + 1; j < len(rawTokens); j++ {
				args = append(args, strings.Trim(rawTokens[j].text, `"`))
			}
			break
		}
		isOption := len(tok.text) > 1 && tok.text[0] == '-'
		if !isOption {
			if spec.ExecLike {
				in.Body = strings.TrimSpace(rest[tok.start:])
				break
			}
			args = append(args, strings.Trim(tok.text, `"`))
			continue
		}

		name := tok.text
		val := ""
		hasVal := false
		if k := strings.IndexByte(name, '='); k > 1 {
			name, val, hasVal = name[:k], name[k+1:], true
		}
		flagName := strings.TrimLeft(name, "-")
		if flagName == "dry-run" {
			return parsedIntent{}, dryRunIntentError(rawCmd)
		}
		fspec, ok := spec.Flags[flagName]
		if !ok {
			return parsedIntent{}, fmt.Errorf("unknown or unsupported option %q for REPL command %q; nothing was executed (use -- to pass dash-leading arguments)", name, canon)
		}
		switch fspec.Kind {
		case intentBool:
			if hasVal {
				return parsedIntent{}, fmt.Errorf("option %s for REPL command %q does not take a value", name, canon)
			}
			in.Bools[fspec.Canon] = true
			excluded = append(excluded, intentSpan{tok.start, tok.end})
		case intentValue, intentList:
			value := val
			valueSpan := intentSpan{tok.start, tok.end}
			if !hasVal {
				if i+1 >= len(rawTokens) {
					return parsedIntent{}, fmt.Errorf("option %s for REPL command %q requires a value", name, canon)
				}
				i++
				value = strings.Trim(rawTokens[i].text, `"`)
				valueSpan = intentSpan{rawTokens[i].start, rawTokens[i].end}
				excluded = append(excluded, intentSpan{tok.start, tok.end}, valueSpan)
			} else {
				excluded = append(excluded, intentSpan{tok.start, tok.end})
			}
			if fspec.Kind == intentValue {
				if err := validateIntentFlagValue(canon, fspec.Canon, value); err != nil {
					return parsedIntent{}, err
				}
				in.Values[fspec.Canon] = value
			} else {
				in.Lists[fspec.Canon] = append(in.Lists[fspec.Canon], value)
			}
		}
	}
	in.Args = args
	in.Path = pathPolicy{RelayOnly: in.Bools["relay"], URelayOnly: in.Bools["urelay"]}
	if err := in.Path.validate(); err != nil {
		return parsedIntent{}, err
	}
	if !spec.ExecLike && canon == "revoke" {
		in.RawTarget = rawAfterIntentExclusions(rest, excluded)
	}
	return in, nil
}

// ---------- CLI intent (same command table and parsedIntent as REPL) ----------

type cliIntentTables struct {
	all     map[string]intentFlagSpec
	global  map[string]bool
	allowed map[string]map[string]bool
}

var intentCLITables = buildCLIIntentTables()

func buildCLIIntentTables() cliIntentTables {
	t := cliIntentTables{
		all:     newIntentFlagSet(),
		global:  map[string]bool{},
		allowed: map[string]map[string]bool{},
	}
	add := func(cmd, canon string, kind intentFlagKind, names ...string) {
		for _, n := range names {
			t.all[n] = intentFlagSpec{Canon: canon, Kind: kind}
		}
		if cmd == "" {
			t.global[canon] = true
			return
		}
		if t.allowed[cmd] == nil {
			t.allowed[cmd] = map[string]bool{}
		}
		t.allowed[cmd][canon] = true
	}
	// Flags accepted by every CLI command (connection/config/output/gate
	// infrastructure plus values each command may consume).
	add("", "agent", intentValue, "a", "agent", "id")
	add("", "json", intentBool, "j", "json")
	add("", "text", intentBool, "text")
	add("", "help", intentBool, "h", "help")
	add("", "timeout", intentValue, "t", "timeout")
	add("", "url", intentValue, "u", "url")
	add("", "ip", intentValue, "ip")
	add("", "user", intentValue, "user")
	add("", "pass", intentValue, "pass")
	add("", "tok", intentValue, "tok")
	add("", "config", intentValue, "config")
	add("", "stun", intentValue, "stun")
	add("", "audit-log", intentValue, "audit-log")
	add("", "shell-record-dir", intentValue, "shell-record-dir")
	add("", "ca-cert", intentValue, "ca-cert")
	add("", "insecure", intentOptBool, "insecure")
	add("", "max", intentValue, "max")
	add("", "yes", intentBool, "y", "yes")

	add("exec", "async", intentBool, "async")
	add("exec", "stdin", intentBool, "stdin")
	add("exec", "max", intentValue, "max")
	add("exec", "yes", intentBool, "y", "yes")
	add("exec", "dry-run", intentBool, "dry-run")
	add("gate-check", "stdin", intentBool, "stdin")
	add("gate-check", "dry-run", intentBool, "dry-run")

	add("get", "recursive", intentBool, "r", "recursive")
	add("get", "resume", intentBool, "resume")
	add("get", "rate", intentValue, "rate")
	add("get", "relay", intentBool, "relay")
	add("get", "urelay", intentBool, "urelay")
	add("get", "parallel", intentValue, "parallel")
	add("get", "progress", intentBool, "progress")
	add("get", "compress", intentBool, "z", "compress", "gzip")
	add("get", "segments", intentValue, "segments")
	add("get", "skip-existing", intentBool, "skip-existing")
	add("get", "overwrite", intentBool, "overwrite")
	add("get", "tar", intentBool, "tar")
	add("get", "sync", intentBool, "sync")
	add("get", "checksum", intentBool, "checksum")
	add("get", "delete", intentBool, "delete")
	add("get", "yes", intentBool, "y", "yes")

	add("put", "recursive", intentBool, "r", "recursive")
	add("put", "resume", intentBool, "resume")
	add("put", "rate", intentValue, "rate")
	add("put", "relay", intentBool, "relay")
	add("put", "urelay", intentBool, "urelay")
	add("put", "parallel", intentValue, "parallel")
	add("put", "progress", intentBool, "progress")
	add("put", "compress", intentBool, "z", "compress", "gzip")
	add("put", "segments", intentValue, "segments")
	add("put", "skip-existing", intentBool, "skip-existing")
	add("put", "overwrite", intentBool, "overwrite")
	add("put", "tar", intentBool, "tar")
	add("put", "sync", intentBool, "sync")
	add("put", "checksum", intentBool, "checksum")

	add("ls", "recursive", intentBool, "r", "recursive")
	add("stat", "hash", intentBool, "hash")
	add("joblog", "follow", intentBool, "follow", "f")
	add("joblog", "max", intentValue, "max")
	add("update", "yes", intentBool, "y", "yes")
	add("stop", "yes", intentBool, "y", "yes")
	add("revoke", "yes", intentBool, "y", "yes")
	add("elevate", "yes", intentBool, "y", "yes")
	add("watch", "any", intentBool, "any")
	add("watch", "count", intentValue, "count")
	add("watch", "exec", intentValue, "exec")
	add("watch", "yes", intentBool, "y", "yes")
	add("screenshot", "out", intentValue, "o", "out")
	add("generate", "out", intentValue, "o", "out")
	add("generate", "label", intentValue, "label")
	add("generate", "dir", intentValue, "dir")
	add("generate", "go", intentValue, "go")
	add("generate", "fast", intentBool, "fast")
	add("generate", "node-user", intentValue, "node-user")
	add("generate", "node-pass", intentValue, "node-pass")
	add("vnc", "fps", intentValue, "fps")
	add("vnc", "quality", intentValue, "q", "quality")
	add("vnc", "scale", intentValue, "scale")
	add("vnc", "view", intentBool, "view")
	add("vnc", "port", intentValue, "port")
	add("pf", "L", intentList, "L", "local")
	add("pf", "R", intentList, "R", "remote")
	add("pf", "D", intentList, "D", "socks", "dynamic")
	add("clip", "stdin", intentBool, "stdin")

	// Every known command (including commands with no command-specific flags
	// such as nodes/keys/help/wait) accepts the complete global flag set.
	for cmd := range intentCommandSpecs {
		if t.allowed[cmd] == nil {
			t.allowed[cmd] = map[string]bool{}
		}
		for canon := range t.global {
			t.allowed[cmd][canon] = true
		}
	}
	return t
}

type cliParsedFlag struct {
	name   string
	spec   intentFlagSpec
	value  string
	hasVal bool
}

func parseCLIFlagToken(argv []string, i int) (cliParsedFlag, int, error) {
	a := argv[i]
	name, val, hasVal := a, "", false
	if k := strings.IndexByte(a, '='); k > 1 {
		name, val, hasVal = a[:k], a[k+1:], true
	}
	spec, ok := intentCLITables.all[strings.TrimLeft(name, "-")]
	if !ok {
		return cliParsedFlag{}, 0, fmt.Errorf("unknown flag %s", name)
	}
	ev := cliParsedFlag{name: name, spec: spec, value: val, hasVal: hasVal}
	switch spec.Kind {
	case intentBool:
		if hasVal {
			return cliParsedFlag{}, 0, fmt.Errorf("option %s does not take a value", name)
		}
		return ev, 1, nil
	case intentOptBool:
		if hasVal {
			if err := validateIntentFlagValue("", spec.Canon, val); err != nil {
				return cliParsedFlag{}, 0, err
			}
		}
		return ev, 1, nil
	case intentValue, intentList:
		if !hasVal {
			if i+1 >= len(argv) {
				return cliParsedFlag{}, 0, fmt.Errorf("flag %s requires a value", name)
			}
			ev.value = argv[i+1]
			ev.hasVal = true
			if spec.Kind == intentValue {
				if err := validateIntentFlagValue("", spec.Canon, ev.value); err != nil {
					return cliParsedFlag{}, 0, err
				}
			}
			return ev, 2, nil
		}
		if spec.Kind == intentValue {
			if err := validateIntentFlagValue("", spec.Canon, ev.value); err != nil {
				return cliParsedFlag{}, 0, err
			}
		}
		return ev, 1, nil
	}
	return ev, 1, nil
}

// parseCLIIntent is the CLI counterpart of parseREPLIntent: same canonical
// command table, same flag aliases/kinds/canonical names, same value
// validation and same path policy, while preserving the existing argv body
// rules (flags may appear before/after non-exec positionals; exec/run/
// gate-check stop scanning local options at the first positional/--).
func parseCLIIntent(argv []string) (parsedIntent, error) {
	in := parsedIntent{
		Source: "cli",
		Bools:  map[string]bool{},
		Values: map[string]string{},
		Lists:  map[string][]string{},
	}
	var flags []cliParsedFlag
	cmdRaw := ""
	i := 0
	for i < len(argv) {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if len(a) > 1 && a[0] == '-' {
			ev, n, err := parseCLIFlagToken(argv, i)
			if err != nil {
				return parsedIntent{}, err
			}
			flags = append(flags, ev)
			i += n
			continue
		}
		cmdRaw = a
		i++
		break
	}
	canon, known := canonicalIntentCommand(cmdRaw)
	in.Action = canon
	in.InvokedAs = cmdRaw
	in.Known = known
	in.ExecLike = canon == "exec" || canon == "gate-check"
	in.Implemented = known && intentCommandSpecs[canon] != nil

	var rest []string
	for cmdRaw != "" && i < len(argv) {
		a := argv[i]
		if a == "--" {
			rest = append(rest, argv[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' && (!in.ExecLike || len(rest) == 0) {
			ev, n, err := parseCLIFlagToken(argv, i)
			if err != nil {
				return parsedIntent{}, err
			}
			flags = append(flags, ev)
			i += n
			continue
		}
		rest = append(rest, a)
		i++
	}
	if in.Known && intentCommandSpecs[canon] != nil {
		allowed := intentCLITables.allowed[canon]
		for _, ev := range flags {
			if allowed == nil || !allowed[ev.spec.Canon] {
				return parsedIntent{}, fmt.Errorf("option %s is not supported by command %q; nothing was executed", ev.name, canon)
			}
		}
	}
	for _, ev := range flags {
		switch ev.spec.Kind {
		case intentBool:
			in.Bools[ev.spec.Canon] = true
		case intentOptBool:
			if ev.hasVal {
				b, _ := strconv.ParseBool(ev.value)
				in.Bools[ev.spec.Canon] = b
			} else {
				in.Bools[ev.spec.Canon] = true
			}
		case intentValue:
			in.Values[ev.spec.Canon] = ev.value
		case intentList:
			in.Lists[ev.spec.Canon] = append(in.Lists[ev.spec.Canon], ev.value)
		}
	}
	in.Args = rest
	if canon == "screenshot" {
		// CLI's -o/--out names the same optional path that REPL accepts as
		// a positional argument; normalize both syntaxes to one intent.
		if out, ok := in.Values["out"]; ok {
			in.Args = []string{out}
			delete(in.Values, "out")
		}
	}
	if in.ExecLike {
		in.Body = strings.TrimSpace(strings.Join(rest, " "))
		// Body is the only positional payload for exec-like commands; Args is
		// reserved for non-exec positionals so CLI/REPL intents compare equal.
		in.Args = nil
	}
	if !in.ExecLike && canon == "revoke" {
		in.RawTarget = strings.TrimSpace(strings.Join(rest, " "))
	}
	in.Path = pathPolicy{RelayOnly: in.Bools["relay"], URelayOnly: in.Bools["urelay"]}
	if err := in.Path.validate(); err != nil {
		return parsedIntent{}, err
	}
	return in, nil
}
