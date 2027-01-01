package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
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
	// warn receives audit write/encode failures. nil means os.Stderr, so a
	// failure to persist an audit record is always observable, never silent.
	warn io.Writer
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

// warnf reports an audit persistence problem on stderr (or the configured test
// writer). It must never include the entry body, which may contain secrets.
func (l *clientAuditLogger) warnf(format string, args ...any) {
	w := l.warn
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintln(w, "lyko: warning: audit log:", redactSecretPatterns(fmt.Sprintf(format, args...)))
}

// Log writes one redacted JSONL record. Every string field except TS is passed
// through the shared credential patterns, and any write/encode failure is
// reported on stderr rather than silently ignored.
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
	e.Source = redactSecrets(e.Source)
	e.Actor = redactSecrets(e.Actor)
	e.Agent = redactSecrets(e.Agent)
	e.Action = redactSecrets(e.Action)
	e.Target = redactSecrets(e.Target)
	e.Session = redactSecrets(e.Session)
	e.Recording = redactSecrets(e.Recording)
	e.GateTier = redactSecrets(e.GateTier)
	e.GateRule = redactSecrets(e.GateRule)
	e.Decision = redactSecrets(e.Decision)
	e.Error = redactSecrets(e.Error)
	b, err := json.Marshal(e)
	if err != nil {
		l.warnf("encode failed: %v", err)
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if dir := filepath.Dir(l.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			l.warnf("directory error: %v", err)
			return
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		l.warnf("open error: %v", err)
		return
	}
	n, werr := f.Write(b)
	if werr == nil && n != len(b) {
		werr = io.ErrShortWrite
	}
	cerr := f.Close()
	if werr != nil {
		l.warnf("write error: %v", werr)
	}
	if cerr != nil {
		l.warnf("close error: %v", cerr)
	}
}

// redactSecrets applies the shared credential rules and the audit length cap.
func redactSecrets(s string) string {
	return wa.RedactSecrets(s)
}

// redactSecretPatterns applies shared credential redaction without the audit
// length cap. Session recordings use this so terminal streams are not truncated.
func redactSecretPatterns(s string) string {
	return wa.RedactSecretPatterns(s)
}
