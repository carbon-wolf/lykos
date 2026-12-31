package common

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactionSamplesShared(t *testing.T) {
	samples := RedactionSamples()
	if len(samples) < 12 {
		t.Fatalf("expected a broad shared sample set, got %d", len(samples))
	}
	seen := map[string]bool{}
	for _, tc := range samples {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Name == "" || tc.Input == "" || len(tc.Secrets) == 0 {
				t.Fatalf("incomplete sample: %+v", tc)
			}
			if seen[tc.Name] {
				t.Fatalf("duplicate sample name %q", tc.Name)
			}
			seen[tc.Name] = true
			for _, secret := range tc.Secrets {
				if secret == "" || !strings.Contains(tc.Input, secret) {
					t.Fatalf("sample secret %q not present in input %q", secret, tc.Input)
				}
			}
			for label, out := range map[string]string{
				"patterns": RedactSecretPatterns(tc.Input),
				"capped":   RedactSecrets(tc.Input),
			} {
				for _, secret := range tc.Secrets {
					if strings.Contains(out, secret) {
						t.Errorf("%s: secret %q leaked in %q", label, secret, out)
					}
				}
				if !strings.Contains(out, "[REDACTED]") {
					t.Errorf("%s: expected [REDACTED] placeholder in %q", label, out)
				}
				if again := RedactSecretPatterns(out); again != out {
					t.Errorf("%s: redaction is not idempotent: %q -> %q", label, out, again)
				}
			}
		})
	}
}

func TestRedactSecretPatternsKeepsNonSecrets(t *testing.T) {
	cases := []string{
		"echo hello world && ls -la",
		"dir C:\\Users",
		"systemctl status sshd",
		"password policy reviewed",
		"https://example.test/path?page=2",
		"https://example.test?email=ops@example.test",
		"net user alice /add",
	}
	for _, in := range cases {
		if out := RedactSecretPatterns(in); out != in {
			t.Errorf("non-secret text changed: %q -> %q", in, out)
		}
	}
}

func TestRedactSecretsLengthCap(t *testing.T) {
	long := strings.Repeat("x", 4096)
	if got := RedactSecretPatterns(long); len(got) != len(long) {
		t.Fatalf("pattern redaction must not truncate streams: len=%d", len(got))
	}
	got := RedactSecrets(long)
	want := 1024 + len("...(truncated)")
	if len(got) != want || !strings.HasSuffix(got, "...(truncated)") {
		t.Fatalf("RedactSecrets cap: len=%d suffix=%q", len(got), got[len(got)-20:])
	}
	if got := TruncateForLog("short", 512); got != "short" {
		t.Fatalf("TruncateForLog changed short input: %q", got)
	}
	if got := TruncateForLog(long, 512); len(got) != 512+len("...(truncated)") {
		t.Fatalf("TruncateForLog len=%d", len(got))
	}
}

func TestSecretStreamRedactorPEMAcrossChunks(t *testing.T) {
	r := NewSecretStreamRedactor()
	chunks := []string{
		"before -----BEGIN RSA PRIV",
		"ATE KEY-----\nMIIEsecretKEYDATA\n",
		"-----END RSA ",
		"PRIVATE KEY-----\nafter",
	}
	var out strings.Builder
	for _, c := range chunks {
		out.WriteString(r.Redact("stdout", c))
	}
	out.WriteString(r.Flush("stdout"))
	got := out.String()
	for _, leak := range []string{"MIIEsecretKEYDATA", "BEGIN RSA PRIV", "PRIVATE KEY-----"} {
		if strings.Contains(got, leak) {
			t.Fatalf("PEM fragment %q leaked: %q", leak, got)
		}
	}
	if !strings.Contains(got, "before ") || !strings.Contains(got, "after") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("unexpected redacted stream: %q", got)
	}
}

func TestSecretStreamRedactorIndependentStreamsAndFlush(t *testing.T) {
	r := NewSecretStreamRedactor()
	var queue []string
	queue = append(queue, r.Redact("stdout", "out1 -----BEGIN RSA PRIV"))
	queue = append(queue, r.Redact("stderr", "err1\n"))
	queue = append(queue, r.Redact("stdout", "ATE KEY-----\nsecretSTDOUT\n"))
	queue = append(queue, r.Redact("stderr", "err2-----END "))
	queue = append(queue, r.Redact("stdout", "-----END RSA PRIVATE KEY-----\nout2\n"))
	stderrGot := queue[1] + queue[3] + r.Flush("stderr")
	if stderrGot != "err1\nerr2-----END " {
		t.Fatalf("stderr must not share stdout PEM state: %q", stderrGot)
	}
	stdoutGot := queue[0] + queue[2] + queue[4] + r.Flush("stdout")
	if strings.Contains(stdoutGot, "secretSTDOUT") || !strings.Contains(stdoutGot, "[REDACTED]") ||
		!strings.Contains(stdoutGot, "out1") || !strings.Contains(stdoutGot, "out2") {
		t.Fatalf("unexpected stdout redaction: %q", stdoutGot)
	}

	r2 := NewSecretStreamRedactor()
	if got := r2.Redact("stdout", "visible-----BEGIN RSA"); got != "" {
		t.Fatalf("line buffering must hold a partial marker line until more data/Flush: %q", got)
	}
	if got := r2.Flush("stdout"); got != "visible-----BEGIN RSA" {
		t.Fatalf("Flush must return the pending non-marker tail: %q", got)
	}
	if got := r2.Flush("stdout"); got != "" {
		t.Fatalf("second Flush must be empty: %q", got)
	}
	streams := r2.Streams()
	if len(streams) != 1 || streams[0] != "stdout" {
		t.Fatalf("unexpected streams: %v", streams)
	}
}

func TestSecretStreamRedactorEveryByteSharedSamples(t *testing.T) {
	for _, tc := range RedactionSamples() {
		t.Run(tc.Name, func(t *testing.T) {
			r := NewSecretStreamRedactor()
			var out strings.Builder
			for i := 0; i < len(tc.Input); i++ {
				out.WriteString(r.Redact("stdout", tc.Input[i:i+1]))
			}
			out.WriteString(r.Flush("stdout"))
			got := out.String()
			for _, secret := range tc.Secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("secret %q leaked with every-byte chunking: %q", secret, got)
				}
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("missing [REDACTED] placeholder: %q", got)
			}
		})
	}
}

func TestSecretStreamRedactorAdversarialSplits(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signatureValue123"
	longHeader := strings.Repeat("A", 400)
	longToken := strings.Repeat("t", 4000)
	longQuoted := strings.Repeat("q", 4000)
	cases := []struct {
		name    string
		input   string
		secrets []string
	}{
		{"jwt-split-at-30", "curl -H 'Authorization: Bearer " + jwt + "' https://example.test/", []string{jwt}},
		{"basic-split", "Authorization: Basic dXNlcjpwYXNzd29yZA==", []string{"dXNlcjpwYXNzd29yZA=="}},
		{"mysql-quoted-split", "mysql -u root -p 'Super Secret' db", []string{"Super Secret"}},
		{"mysql-shell-escaped", `mysql -u root -p 'it'\''s Secret' db`, []string{`it'\''s`, "s Secret"}},
		{"long-pem-header-split", "-----BEGIN " + longHeader + "PRIVATE KEY-----\nPEMBODYSECRET\n-----END " + longHeader + "PRIVATE KEY-----\n", []string{"PEMBODYSECRET"}},
		{"long-unquoted-token", "tool --token '" + longQuoted + "' --tail", []string{longQuoted}},
		{"long-bearer", "Authorization: Bearer " + longToken + " tail", []string{longToken}},
		{"long-quoted-password", "deploy --password=\"" + longQuoted + "\" --tail", []string{longQuoted}},
		{"unclosed-quote", "mysql -u root -p 'Unclosed Secret", []string{"Unclosed Secret"}},
		{"unclosed-pem-block", "-----BEGIN RSA PRIVATE KEY-----\nBODYsecretWITHOUTEND", []string{"BODYsecretWITHOUTEND"}},
		{"unclosed-bearer", "Authorization: Bearer unclosedBearerToken", []string{"unclosedBearerToken"}},
		{"unclosed-long-quote", "deploy --password=\"" + longQuoted, []string{longQuoted}},
	}
	for _, tc := range cases {
		for _, chunkSize := range []int{1, 2, 7, 31, 97} {
			if len(tc.input) > 1000 && chunkSize == 1 && tc.name != "long-pem-header-split" && tc.name != "unclosed-long-quote" {
				// Keep the table fast; the long cases still get every-byte coverage.
				continue
			}
			t.Run(fmt.Sprintf("%s/chunk-%d", tc.name, chunkSize), func(t *testing.T) {
				r := NewSecretStreamRedactor()
				var out strings.Builder
				for i := 0; i < len(tc.input); i += chunkSize {
					end := i + chunkSize
					if end > len(tc.input) {
						end = len(tc.input)
					}
					out.WriteString(r.Redact("stdout", tc.input[i:end]))
				}
				out.WriteString(r.Flush("stdout"))
				got := out.String()
				for _, secret := range tc.secrets {
					if strings.Contains(got, secret) {
						t.Fatalf("secret %q leaked: %q", secret, got)
					}
				}
				if !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("missing [REDACTED] placeholder: %q", got)
				}
			})
		}
	}
}

func TestSecretStreamRedactorBoundedForcedFlush(t *testing.T) {
	type tc struct {
		name   string
		prefix string
		value  string
		suffix string
		check  string
	}
	cases := []tc{
		{"unquoted-token", "tool --token ", strings.Repeat("x", 200000), " tail-marker\n", strings.Repeat("x", 100)},
		{"double-quoted", "deploy --password=\"", strings.Repeat("y", 200000), "\" tail-marker\n", strings.Repeat("y", 100)},
		{"single-quoted", "mysql -u root -p '", strings.Repeat("z", 200000), "' tail-marker\n", strings.Repeat("z", 100)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := c.prefix + c.value + c.suffix
			r := NewSecretStreamRedactor()
			var out strings.Builder
			for i := 0; i < len(input); i += 4096 {
				end := i + 4096
				if end > len(input) {
					end = len(input)
				}
				out.WriteString(r.Redact("stdout", input[i:end]))
				if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
					t.Fatalf("pending buffer exceeded bound: %d > %d", len(st.pending), maxStreamPending)
				}
			}
			out.WriteString(r.Flush("stdout"))
			got := out.String()
			if strings.Contains(got, c.check) {
				t.Fatalf("long secret leaked: %q", got[:min(len(got), 200)])
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("missing placeholder: %q", got[:min(len(got), 200)])
			}
			if !strings.Contains(got, "tail-marker") {
				t.Fatalf("text after the long secret was lost: %q", got)
			}
		})
	}
}

func TestSecretStreamRedactorForcedFlushUnclosed(t *testing.T) {
	for _, input := range []string{
		"mysql -u root -p '" + strings.Repeat("q", 200000),
		"Authorization: Bearer " + strings.Repeat("b", 200000),
		"tool --token '" + strings.Repeat("t", 200000),
	} {
		r := NewSecretStreamRedactor()
		var out strings.Builder
		for i := 0; i < len(input); i += 4096 {
			end := i + 4096
			if end > len(input) {
				end = len(input)
			}
			out.WriteString(r.Redact("stdout", input[i:end]))
		}
		out.WriteString(r.Flush("stdout"))
		got := out.String()
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("missing placeholder for unclosed long secret: %q", got[:min(len(got), 120)])
		}
		for _, c := range []string{"q", "b", "t"} {
			if strings.Contains(got, strings.Repeat(c, 100)) {
				t.Fatalf("unclosed long secret leaked (%s): %q", c, got[:min(len(got), 160)])
			}
		}
	}
}

func TestSecretStreamRedactorLargeNormalOutputUnchanged(t *testing.T) {
	input := strings.Repeat("normal-output-0123456789 ", 30000) // ~780 KiB, no newline
	r := NewSecretStreamRedactor()
	var out strings.Builder
	for i := 0; i < len(input); i += 4096 {
		end := i + 4096
		if end > len(input) {
			end = len(input)
		}
		out.WriteString(r.Redact("stdout", input[i:end]))
		if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
			t.Fatalf("pending buffer exceeded bound: %d > %d", len(st.pending), maxStreamPending)
		}
	}
	out.WriteString(r.Flush("stdout"))
	if out.String() != input {
		t.Fatalf("normal large output changed: got %d bytes, want %d", out.Len(), len(input))
	}
}

// feedAcrossBoundary feeds pre bytes for the first pending flush boundary in
// one call, then feeds the remainder in chunkSize pieces so the flush happens
// with the pending buffer ending at boundary (inside the token under test).
func previewForTest(s string) string {
	if len(s) > 140 {
		return s[:60] + "..." + s[len(s)-60:]
	}
	return s
}

func feedAcrossBoundary(t *testing.T, r *SecretStreamRedactor, input string, chunkSize int) string {
	t.Helper()
	boundary := (maxStreamPending/chunkSize + 1) * chunkSize
	pre := boundary - 2*chunkSize
	if pre < 0 {
		pre = 0
	}
	if pre > len(input) {
		pre = len(input)
	}
	var out strings.Builder
	out.WriteString(r.Redact("stdout", input[:pre]))
	for i := pre; i < len(input); i += chunkSize {
		end := i + chunkSize
		if end > len(input) {
			end = len(input)
		}
		out.WriteString(r.Redact("stdout", input[i:end]))
		if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
			t.Fatalf("pending exceeded maxStreamPending: %d > %d", len(st.pending), maxStreamPending)
		}
	}
	out.WriteString(r.Flush("stdout"))
	return out.String()
}

func TestSecretStreamRedactorTokenAcrossMaxPendingBoundary(t *testing.T) {
	tokens := []struct {
		name      string
		token     string
		fragments []string
	}{
		{
			name:      "jwt",
			token:     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signatureValue123",
			fragments: []string{"eyJ", "eyJhbGciOiJIUzI1NiJ9", "signatureValue123"},
		},
		{
			name:      "ghp",
			token:     "ghp_1234567890abcdefghij123456",
			fragments: []string{"ghp_", "ghp_1234567890", "1234567890abcdefghij"},
		},
	}
	for _, chunkSize := range []int{1, 64} {
		boundary := (maxStreamPending/chunkSize + 1) * chunkSize
		for _, tt := range tokens {
			tokLen := len(tt.token)
			offsets := []int{
				-tokLen / 2, -3, -1,
				-(512 + tokLen/2), -512,
			}
			for _, off := range offsets {
				tokenStart := boundary + off
				if tokenStart < 1 {
					continue
				}
				name := fmt.Sprintf("%s/chunk-%d/offset-%d", tt.name, chunkSize, off)
				t.Run(name, func(t *testing.T) {
					prefix := strings.Repeat("~", tokenStart)
					suffix := " " + strings.Repeat("z", 800) + " tail-marker"
					input := prefix + tt.token + suffix
					r := NewSecretStreamRedactor()
					got := feedAcrossBoundary(t, r, input, chunkSize)
					for _, frag := range tt.fragments {
						if strings.Contains(got, frag) {
							t.Fatalf("token fragment %q leaked across maxStreamPending boundary: %q", frag, previewForTest(got))
						}
					}
					if !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("missing [REDACTED] placeholder: %q", previewForTest(got))
					}
					if strings.Count(got, "~") != tokenStart {
						t.Fatalf("normal prefix bytes changed: got %d tilde, want %d", strings.Count(got, "~"), tokenStart)
					}
					if strings.Count(got, "z") != 800 || !strings.Contains(got, "tail-marker") {
						t.Fatalf("normal suffix bytes lost or delayed: z=%d tail=%v", strings.Count(got, "z"), strings.Contains(got, "tail-marker"))
					}
				})
			}
		}
	}
}

func TestSecretStreamRedactorNormalLargeLineNotDelayedOrTruncated(t *testing.T) {
	input := strings.Repeat("normal text 0123456789 ", 5000)
	r := NewSecretStreamRedactor()
	first := input[:maxStreamPending+4096]
	got := r.Redact("stdout", first)
	if len(got) < len(first)-512-16 {
		t.Fatalf("normal output delayed: emitted %d of %d bytes on first oversized chunk", len(got), len(first))
	}
	if len(got) > len(first) {
		t.Fatalf("normal output duplicated: emitted %d bytes for %d input bytes", len(got), len(first))
	}
	if st := r.states["stdout"]; st == nil || len(st.pending) > maxStreamPending {
		t.Fatalf("pending buffer unbounded after first chunk: %+v", r.states["stdout"])
	}
	var out strings.Builder
	out.WriteString(got)
	for i := len(first); i < len(input); i += 4096 {
		end := i + 4096
		if end > len(input) {
			end = len(input)
		}
		out.WriteString(r.Redact("stdout", input[i:end]))
		if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
			t.Fatalf("pending buffer unbounded: %d > %d", len(st.pending), maxStreamPending)
		}
	}
	out.WriteString(r.Flush("stdout"))
	if out.String() != input {
		t.Fatalf("normal large line truncated or changed: got %d bytes, want %d", out.Len(), len(input))
	}
}

// buildSweepInput places core so that the forced-flush cut (= totalLen-512) is
// off bytes before the end of core. Total input length is exactly totalLen.
func buildSweepInput(core string, totalLen, off int) (input string, prefixLen, suffixLen int) {
	cut := totalLen - 512
	L := len(core)
	prefixLen = cut - L + off
	// A single space after core terminates unquoted values so trailing filler
	// bytes are not legitimately part of a redacted value.
	suffixLen = totalLen - prefixLen - L - 1
	if prefixLen < 0 {
		prefixLen = 0
	}
	if suffixLen < 0 {
		suffixLen = 0
	}
	return strings.Repeat("~", prefixLen) + core + " " + strings.Repeat("#", suffixLen), prefixLen, suffixLen
}

func TestSecretStreamRedactorBoundaryCommonSecrets(t *testing.T) {
	cases := []struct {
		name    string
		core    string
		secrets []string
	}{
		{
			name:    "token-space-form",
			core:    " --token supersecret123456 ",
			secrets: []string{"supersecret123456"},
		},
		{
			name:    "password-quoted",
			core:    `--password "hunter2secret"`,
			secrets: []string{"hunter2secret"},
		},
		{
			name:    "authorization-basic",
			core:    "Authorization: Basic dXNlcjpwYXNzd29yZA==",
			secrets: []string{"dXNlcjpwYXNzd29yZA=="},
		},
		{
			name:    "mysql-quoted",
			core:    "mysql -u root -p 'SuperSecretPass'",
			secrets: []string{"SuperSecretPass"},
		},
		{
			name:    "url-userinfo",
			core:    "https://alice:s3cr3tpass@db.example.test/app",
			secrets: []string{"alice", "s3cr3tpass"},
		},
	}
	modes := []struct {
		name      string
		totalLen  int
		chunkSize int
	}{
		{name: "single", totalLen: maxStreamPending + 1, chunkSize: 0},
		{name: "chunk-8192", totalLen: 9 * 8192, chunkSize: 8192},
	}
	for _, mode := range modes {
		for _, tc := range cases {
			L := len(tc.core)
			offsets := []int{0, 1, 2, 12, L / 4, L / 2, 3 * L / 4, L - 2, L - 1, L}
			seen := map[int]bool{}
			for _, off := range offsets {
				if off < 0 || off > L || seen[off] {
					continue
				}
				seen[off] = true
				name := fmt.Sprintf("%s/%s/off-%d", mode.name, tc.name, off)
				t.Run(name, func(t *testing.T) {
					input, prefixLen, suffixLen := buildSweepInput(tc.core, mode.totalLen, off)
					r := NewSecretStreamRedactor()
					var out strings.Builder
					if mode.chunkSize == 0 {
						out.WriteString(r.Redact("stdout", input))
						if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
							t.Fatalf("pending exceeded bound after single call: %d > %d", len(st.pending), maxStreamPending)
						}
					} else {
						for i := 0; i < len(input); i += mode.chunkSize {
							end := i + mode.chunkSize
							if end > len(input) {
								end = len(input)
							}
							out.WriteString(r.Redact("stdout", input[i:end]))
							if st := r.states["stdout"]; st != nil && len(st.pending) > maxStreamPending {
								t.Fatalf("pending exceeded bound at chunk %d: %d > %d", i, len(st.pending), maxStreamPending)
							}
						}
					}
					out.WriteString(r.Flush("stdout"))
					got := out.String()
					for _, secret := range tc.secrets {
						if strings.Contains(got, secret) {
							t.Fatalf("secret %q leaked: %q", secret, previewForTest(got))
						}
					}
					if !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("missing redaction placeholder: %q", previewForTest(got))
					}
					if strings.Count(got, "~") != prefixLen {
						t.Fatalf("normal prefix bytes changed: got %d, want %d", strings.Count(got, "~"), prefixLen)
					}
					if strings.Count(got, "#") != suffixLen {
						t.Fatalf("normal suffix bytes changed: got %d, want %d", strings.Count(got, "#"), suffixLen)
					}
				})
			}
		}
	}
}
