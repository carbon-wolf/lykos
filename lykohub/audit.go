package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// hubAuditEntry is one JSONL record written by lykohub's centralized audit log.
// It never stores raw keys, passwords, tokens, or file contents.
type hubAuditEntry struct {
	TS       string `json:"ts"`
	Event    string `json:"event"`
	Role     string `json:"role,omitempty"`
	Actor    string `json:"actor,omitempty"`
	ClientIP string `json:"clientIp,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Action   string `json:"action,omitempty"`
	ReqID    string `json:"reqId,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type hubAuditLogger struct {
	mu   sync.Mutex
	path string
}

func newHubAuditLogger(path string) *hubAuditLogger {
	path = strings.TrimSpace(path)
	if path == "" || strings.EqualFold(path, "off") || strings.EqualFold(path, "none") {
		return nil
	}
	return &hubAuditLogger{path: path}
}

func (l *hubAuditLogger) Log(e hubAuditEntry) {
	if l == nil {
		return
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if e.Summary != "" {
		e.Summary = redactAuditSummary(e.Summary)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if dir := filepath.Dir(l.path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("audit log write error (%s): %v", l.path, err)
		return
	}
	defer f.Close()
	_, _ = f.Write(b)
}

var hubSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(--?(?:pass|password|tok|token|secret|key|auth)\s*[=\s]\s*)([^\s'"]+)`),
	regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._\-+/=]+)`),
	regexp.MustCompile(`(?i)((?:api[_-]?key|secret|token|password)\s*[=:]\s*)([^\s'",;]+)`),
	regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`),
}

func redactAuditSummary(s string) string {
	s = strings.TrimSpace(s)
	for _, re := range hubSecretPatterns {
		if re.NumSubexp() >= 2 {
			s = re.ReplaceAllString(s, `${1}[REDACTED]`)
		} else {
			s = re.ReplaceAllString(s, `[REDACTED]`)
		}
	}
	const maxLen = 512
	if len(s) > maxLen {
		s = s[:maxLen] + "...(truncated)"
	}
	return s
}
