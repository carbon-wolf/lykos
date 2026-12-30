package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactSecretsExpandedPatterns(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		leaks   []string
		wantSub string
	}{
		{
			name:    "pem-private-key-block",
			in:      "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
			leaks:   []string{"b3BlbnNzaC1rZXktdjEAAAAA"},
			wantSub: "[REDACTED]",
		},
		{
			name:    "pem-unterminated",
			in:      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtruncated",
			leaks:   []string{"MIIEowIBAAKCAQEA"},
			wantSub: "[REDACTED]",
		},
		{
			name:    "basic-auth",
			in:      "Authorization: Basic dXNlcjpwYXNzd29yZA==",
			leaks:   []string{"dXNlcjpwYXNzd29yZA=="},
			wantSub: "[REDACTED]",
		},
		{
			name:    "url-userinfo",
			in:      "curl https://alice:s3cr3t@example.com/path",
			leaks:   []string{"alice", "s3cr3t"},
			wantSub: "https://[REDACTED]@example.com/path",
		},
		{
			name:    "mysql-password-attached",
			in:      "mysql -uroot -pSuperSecret db",
			leaks:   []string{"SuperSecret"},
			wantSub: "[REDACTED]",
		},
		{
			name:    "mysql-password-space",
			in:      "mysql -u root -p SuperSecret db",
			leaks:   []string{"SuperSecret"},
			wantSub: "[REDACTED]",
		},
		{
			name:    "mysql-long-password",
			in:      "mysql --password secretpw db",
			leaks:   []string{"secretpw"},
			wantSub: "[REDACTED]",
		},
		{
			name:    "sshpass-password",
			in:      "sshpass -p 'hunter2' ssh ops@host",
			leaks:   []string{"hunter2"},
			wantSub: "[REDACTED]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := redactSecrets(tc.in)
			for _, leak := range tc.leaks {
				if strings.Contains(out, leak) {
					t.Fatalf("secret %q leaked in %q", leak, out)
				}
			}
			if !strings.Contains(out, tc.wantSub) {
				t.Fatalf("expected %q in redacted output %q", tc.wantSub, out)
			}
		})
	}
}

func TestShellRecorderRedactsPEMAcrossChunks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	rec, err := newShellRecorder(dir, "node1", "sh-redact-chunks")
	if err != nil {
		t.Fatalf("newShellRecorder: %v", err)
	}
	chunks := []string{
		"before -----BEGIN RSA PRIV",
		"ATE KEY-----\nMIIEsecretKEYDATA\n",
		"-----END RSA ",
		"PRIVATE KEY-----\nafter",
	}
	for _, c := range chunks {
		if err := rec.recordOutput("stdout", c); err != nil {
			t.Fatalf("recordOutput: %v", err)
		}
	}
	path := rec.Path()
	if err := rec.close("done", ""); err != nil {
		t.Fatalf("close recorder: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(b)
	for _, leak := range []string{"MIIEsecretKEYDATA", "BEGIN RSA PRIV", "PRIVATE KEY-----"} {
		if strings.Contains(content, leak) {
			t.Fatalf("PEM fragment %q leaked into recording: %s", leak, content)
		}
	}
	var out strings.Builder
	for _, ev := range readShellRecord(t, path) {
		if ev.Event == "output" {
			out.WriteString(ev.Data)
		}
	}
	got := out.String()
	if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "before ") || !strings.Contains(got, "after") {
		t.Fatalf("unexpected redacted output stream: %q", got)
	}
}

func TestShellRecorderFlushesPartialTokenTailOnClose(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	rec, err := newShellRecorder(dir, "node1", "sh-flush-tail")
	if err != nil {
		t.Fatalf("newShellRecorder: %v", err)
	}
	chunk := "visible-----BEGIN RSA"
	if err := rec.recordOutput("stdout", chunk); err != nil {
		t.Fatalf("recordOutput: %v", err)
	}
	path := rec.Path()
	if err := rec.close("done", ""); err != nil {
		t.Fatalf("close: %v", err)
	}
	var out strings.Builder
	for _, ev := range readShellRecord(t, path) {
		if ev.Event == "output" && ev.Stream == "stdout" {
			out.WriteString(ev.Data)
		}
	}
	if got := out.String(); got != chunk {
		t.Fatalf("close() dropped or duplicated pending tail: got %q, want %q", got, chunk)
	}
}

func TestShellRecorderPEMStateIndependentPerStream(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	rec, err := newShellRecorder(dir, "node1", "sh-streams")
	if err != nil {
		t.Fatalf("newShellRecorder: %v", err)
	}
	writes := []struct{ stream, data string }{
		{"stdout", "out1 -----BEGIN RSA PRIV"},
		{"stderr", "err1\n"},
		{"stdout", "ATE KEY-----\nsecretSTDOUT\n"},
		{"stderr", "err2-----END "},
		{"stdout", "-----END RSA PRIVATE KEY-----\nout2\n"},
	}
	for _, w := range writes {
		if err := rec.recordOutput(w.stream, w.data); err != nil {
			t.Fatalf("recordOutput(%s): %v", w.stream, err)
		}
	}
	path := rec.Path()
	if err := rec.close("done", ""); err != nil {
		t.Fatalf("close: %v", err)
	}
	var stdout, stderr strings.Builder
	for _, ev := range readShellRecord(t, path) {
		if ev.Event != "output" {
			continue
		}
		switch ev.Stream {
		case "stdout":
			stdout.WriteString(ev.Data)
		case "stderr":
			stderr.WriteString(ev.Data)
		}
	}
	if strings.Contains(stdout.String(), "secretSTDOUT") || !strings.Contains(stdout.String(), "[REDACTED]") {
		t.Fatalf("stdout PEM was not redacted across chunks: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "out1") || !strings.Contains(stdout.String(), "out2") {
		t.Fatalf("stdout non-secret content lost: %q", stdout.String())
	}
	if got := stderr.String(); got != "err1\nerr2-----END " {
		t.Fatalf("stderr must be redacted independently of stdout PEM state: got %q", got)
	}
}
