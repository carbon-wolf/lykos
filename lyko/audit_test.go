package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	in := `curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc" --tok deadbeef12345678 --pass mySecret123 api_key=sk-1234567890abcdef123456 ghp_1234567890abcdefghij123456 AKIAIOSFODNN7EXAMPLE`
	out := redactSecrets(in)
	for _, leak := range []string{"eyJhbGciOiJIUzI1NiJ9", "deadbeef12345678", "mySecret123", "sk-1234567890abcdef123456", "ghp_1234567890abcdefghij123456", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(out, leak) {
			t.Errorf("secret leaked in redacted output: %q -> %q", leak, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("expected [REDACTED] placeholder in %q", out)
	}
}

func TestClientAuditLoggerJSONL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := newClientAuditLogger(path)
	if l == nil {
		t.Fatal("expected logger")
	}
	l.Log(clientAuditEntry{
		Source:   "cli",
		Agent:    "node-1",
		Action:   "exec",
		Target:   "echo --pass supersecret",
		GateTier: tierConfirm,
		GateRule: "non-readonly",
		Decision: "flag_yes",
		OK:       true,
		ExitCode: 0,
	})

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	var got clientAuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("invalid jsonl: %v", err)
	}
	if got.Agent != "node-1" || got.GateTier != tierConfirm || got.Decision != "flag_yes" {
		t.Fatalf("unexpected audit entry: %+v", got)
	}
	if strings.Contains(got.Target, "supersecret") {
		t.Fatalf("secret leaked to audit log: %q", got.Target)
	}
	if newClientAuditLogger("off") != nil || newClientAuditLogger("") != nil {
		t.Fatal("expected nil logger when disabled")
	}
}
