package main

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// clientAuditEntry is one JSONL record written by lyko for every gated or mutating operation.
// Secrets and credentials are automatically redacted before hitting disk.
type clientAuditEntry struct {
	TS        string `json:"ts"`
	Source    string `json:"source"` // cli | repl | repl-shell | watch
	Actor     string `json:"actor"`
	Agent     string `json:"agent,omitempty"`
	Action    string `json:"action"`
	Target    string `json:"target,omitempty"`
	Session   string `json:"session,omitempty"`
	Recording string `json:"recording,omitempty"`
	GateTier  string `json:"gateTier,omitempty"`
	GateRule  string `json:"gateRule,omitempty"`
	Decision  string `json:"decision,omitempty"` // auto_allow | flag_yes | user_confirmed | user_declined | confirm_required | denied | unsafe_flag | unsafe_send | error
	OK        bool   `json:"ok"`
	ExitCode  int    `json:"exitCode"`
	ElapsedMs int64  `json:"elapsedMs,omitempty"`
	Error     string `json:"error,omitempty"`
}

type clientAuditLogger struct {
	mu    sync.Mutex
	path  string
	actor string
}

var activeAudit *clientAuditLogger

func defaultAuditLogPath() string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return "lyko-audit.jsonl"
	}
	return filepath.Join(h, ".lykos", "audit.jsonl")
}

func currentActor() string {
	uname := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		uname = u.Username
	} else if v := os.Getenv("USERNAME"); v != "" {
		uname = v
	} else if v := os.Getenv("USER"); v != "" {
		uname = v
	}
	host, _ := os.Hostname()
	if host != "" {
		return uname + "@" + host
	}
	return uname
}

func newClientAuditLogger(path string) *clientAuditLogger {
	path = strings.TrimSpace(path)
	if path == "" || strings.EqualFold(path, "off") || strings.EqualFold(path, "none") {
		return nil
	}
	return &clientAuditLogger{path: path, actor: currentActor()}
}

func (l *clientAuditLogger) Log(e clientAuditEntry) {
	if l == nil {
		return
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if e.Actor == "" {
		e.Actor = l.actor
	}
	if e.Target != "" {
		e.Target = redactSecrets(e.Target)
	}
	if e.Error != "" {
		e.Error = redactSecrets(e.Error)
	}
	if e.Recording != "" {
		e.Recording = redactSecrets(e.Recording)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if dir := filepath.Dir(l.path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(b)
}

type secretRedactRule struct {
	re   *regexp.Regexp
	repl string
}

var secretRedactRules = []secretRedactRule{
	// PEM 私钥块（可跨行）；先替换完整块，再兜底未闭合的 BEGIN 块。
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`), `[REDACTED]`},
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*`), `[REDACTED]`},
	// URL 内嵌 userinfo（user:pass@host / token@host）。
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s@]+@`), `${1}[REDACTED]@`},
	// Authorization: Basic <base64>。
	{regexp.MustCompile(`(?i)(authorization\s*:\s*basic\s+)([A-Za-z0-9+/=]+)`), `${1}[REDACTED]`},
	// mysql/mariadb 的 -p<password> 与 sshpass -p <password>。
	{regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\r\n]*?\s-p\s*['"]?)([^\s'"]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\bsshpass\b[^\r\n]*?\s-p\s*['"]?)([^\s'"]+)`), `${1}[REDACTED]`},
	// 通用口令/令牌/密钥键值与命令行开关。
	{regexp.MustCompile(`(?i)(--?(?:pass|password|tok|token|secret|key|auth)\s*[=\s]\s*)([^\s'"]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._\-+/=]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)((?:api[_-]?key|secret|token|password|passwd|pwd)\s*[=:]\s*)([^\s'",;]+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b`), `[REDACTED]`},
}

func redactSecrets(s string) string {
	s = redactSecretPatterns(s)
	const maxLen = 1024
	if len(s) > maxLen {
		s = s[:maxLen] + "...(truncated)"
	}
	return s
}

// redactSecretPatterns applies secret redaction without the audit length cap.
// Session recordings use this so terminal input/output is redacted without truncating chunks.
func redactSecretPatterns(s string) string {
	for _, rule := range secretRedactRules {
		s = rule.re.ReplaceAllString(s, rule.repl)
	}
	return s
}
