package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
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

// Sync requests durable storage for the audit file currently at the configured path.
func (l *hubAuditLogger) Sync() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil // No audit file to sync.
	}
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (l *hubAuditLogger) Log(e hubAuditEntry) {
	if l == nil {
		return
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	// Every free-form field is a display/audit copy: redact all of them with the
	// shared rules. Summary keeps its historical trim + 512-byte cap.
	action := e.Action
	e.Event = redactAuditField(e.Event)
	e.Role = redactAuditField(e.Role)
	e.Actor = redactAuditField(e.Actor)
	e.ClientIP = redactAuditField(e.ClientIP)
	e.Agent = redactAuditField(e.Agent)
	e.Action = redactAuditField(e.Action)
	e.ReqID = redactAuditField(e.ReqID)
	e.Summary = redactHubAuditSummaryForAction(action, e.Summary)
	e.Reason = redactAuditField(e.Reason)
	b, err := json.Marshal(e)
	if err != nil {
		log.Printf("audit log encode error: %s", wa.RedactSecretPatterns(err.Error()))
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if dir := filepath.Dir(l.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			log.Printf("audit log directory error: %s", wa.RedactSecretPatterns(err.Error()))
			return
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("audit log open error: %s", wa.RedactSecretPatterns(err.Error()))
		return
	}
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err != nil {
		log.Printf("audit log write error: %s", wa.RedactSecretPatterns(err.Error()))
	}
	if err := f.Close(); err != nil {
		log.Printf("audit log close error: %s", wa.RedactSecretPatterns(err.Error()))
	}
}

// redactAuditField applies the shared credential rules and default audit cap.
func redactAuditField(s string) string {
	return wa.RedactSecrets(s)
}

// redactAuditSummary redacts a command/path summary using the shared rules and
// keeps the summary's historical trim + 512-byte cap.
func redactAuditSummary(s string) string {
	s = strings.TrimSpace(s)
	s = wa.RedactSecretPatterns(s)
	return wa.TruncateForLog(s, 512)
}
