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
			name:    "mysql-password",
			in:      "mysql -uroot -pSuperSecret db",
			leaks:   []string{"SuperSecret"},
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
