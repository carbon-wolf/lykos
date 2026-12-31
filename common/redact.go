package common

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// RedactedPlaceholder is the marker substituted for every secret value.
const RedactedPlaceholder = "[REDACTED]"

// DefaultRedactMaxLen bounds a single redacted log field. Pattern-only redaction
// (RedactSecretPatterns) never truncates and is safe for streamed recordings.
const DefaultRedactMaxLen = 1024

const (
	// Closed quoted values, shell-escaped single quotes ('it'\''s Secret') and
	// backslash escapes are recognized.
	secretDQClosed = `"(?:[^"\\]|\\.)*"`
	secretSQClosed = `'(?:'\\''|\\.|[^'])*'`
	// Unterminated quoted values consume the remainder so stream Flush and
	// split-chunk line buffering never leak the tail of a truncated secret.
	secretDQOpen = `"(?:[^"\\]|\\.)*`
	secretSQOpen = `'(?:'\\''|\\.|[^'])*`
	// secretQuotedOrToken matches one quoted-or-bare argument value, including
	// spaces and escaped quotes inside single/double quoted values.
	secretQuotedOrToken = `(?:` + secretDQClosed + `|` + secretSQClosed + `|` + secretDQOpen + `|` + secretSQOpen + `|[^\s'"]+)`
	// secretQuotedOrTokenStop matches an unquoted key=value field, stopping at
	// separators that commonly delimit URL query parameters or assignments.
	secretQuotedOrTokenStop = `(?:` + secretDQClosed + `|` + secretSQClosed + `|` + secretDQOpen + `|` + secretSQOpen + `|[^\s'",&;]+)`
	// secretQuotedOrTokenNoSlash is used for positional account passwords such
	// as "net user alice <password>" where options begin with "/".
	secretQuotedOrTokenNoSlash = `(?:` + secretDQClosed + `|` + secretSQClosed + `|` + secretDQOpen + `|` + secretSQOpen + `|[^/\s'"][^\s'"]*)`
)

type secretRedactRule struct {
	re           *regexp.Regexp
	repl         string
	needles      []string // case-sensitive literals that must be present for the rule to match
	lowerNeedles []string // lowercase literals checked against strings.ToLower(input)
}

func (r secretRedactRule) mayMatch(s, lower string) bool {
	if len(r.needles) == 0 && len(r.lowerNeedles) == 0 {
		return true
	}
	for _, n := range r.needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	for _, n := range r.lowerNeedles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// secretRedactRules is the single source of truth for credential redaction on
// both control-plane and hub audit/display copies. Rules operate on whole
// strings, so PEM blocks may span lines; SecretStreamRedactor additionally
// handles PEM blocks split across output chunks.
var secretRedactRules = []secretRedactRule{
	// Complete private-key PEM blocks (possibly multiple, possibly multiline).
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`), RedactedPlaceholder, []string{"-----BEGIN "}, nil},
	// Unterminated private-key PEM block: redact from BEGIN to end of input.
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*`), RedactedPlaceholder, []string{"-----BEGIN "}, nil},
	// URL userinfo (user:pass@host or token@host). Greedy up to the last "@"
	// before path/query/fragment/whitespace so passwords containing raw "@" are
	// fully masked without swallowing query strings that contain "@".
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s?#]+@`), `${1}` + RedactedPlaceholder + `@`, []string{"://"}, nil},
	// Authorization / Proxy-Authorization Basic credentials.
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*[:=]\s*basic\s+)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"authorization"}},
	// curl/wget userinfo flags.
	{regexp.MustCompile(`(?i)(\b(?:curl|wget)\b[^\r\n]*?\s(?:-u|--user|--http-user|--ftp-user)\s*(?:=\s*)?)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"curl", "wget"}},
	// sshpass -p <password> (attached, spaced, single/double quoted, spaces inside quotes).
	{regexp.MustCompile(`(?i)(\bsshpass\b[^\r\n]*?\s-p\s*)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"sshpass"}},
	// mysql/mariadb -p<password> and -p <password>.
	{regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\r\n]*?\s-p\s*)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"mysql", "mariadb", "mysqldump", "mysqladmin"}},
	// docker login -p <password>, redis-cli -a <password>, sqlcmd -P <password>.
	{regexp.MustCompile(`(?i)(\bdocker\s+login\b[^\r\n]*?\s-p\s*(?:=\s*)?)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"docker"}},
	{regexp.MustCompile(`(?i)(\bredis-cli\b[^\r\n]*?\s-a\s*(?:=\s*)?)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"redis-cli"}},
	{regexp.MustCompile(`(?i)(\bsqlcmd\b[^\r\n]*?\s-P\s*(?:=\s*)?)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"sqlcmd"}},
	// net user <account> <password> /add: positional password (skip options such as /delete).
	{regexp.MustCompile(`(?i)(\bnet\s+user\s+[^\s'"]+\s+)` + secretQuotedOrTokenNoSlash), `${1}` + RedactedPlaceholder, nil, []string{"net"}},
	// Generic secret command-line flags: --pass, --password, --token, --tok,
	// --secret, --key, --auth, --api-key, --client-secret, ... with = or space.
	{regexp.MustCompile(`(?i)(--?(?:password|passphrase|passwd|pass|pwd|token|tok|secret|key|apikey|api[-_]?key|auth|authorization|credential|credentials|client[-_]?secret|access[-_]?token|refresh[-_]?token|session[-_]?token)\b\s*(?:[=:]\s*|\s+))` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, []string{"-"}, nil},
	// Generic key=value / key: value pairs (including env vars and JSON fields),
	// covering quoted keys/values and common *_token/_password prefixes.
	{regexp.MustCompile(`(?i)(["']?(?:[A-Za-z0-9]+[_-]){0,3}(?:secret[-_]?access[-_]?key|private[-_]?key|api[-_]?key|access[-_]?key|credential|credentials|password|passphrase|passwd|pwd|pass|apikey|token|secret)["']?\s*[=:]\s*)` + secretQuotedOrTokenStop), `${1}` + RedactedPlaceholder, []string{"=", ":"}, nil},
	// Bearer tokens.
	{regexp.MustCompile(`(?i)(\bbearer\s+)` + secretQuotedOrToken), `${1}` + RedactedPlaceholder, nil, []string{"bearer"}},
	// Common token prefixes and JWTs.
	{regexp.MustCompile(`\b(?:sk-(?:live-|test-)?[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b`), RedactedPlaceholder, []string{"sk-", "sk_live_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "AKIA", "AIza", "npm_", "eyJ"}, nil},
}

// RedactSecretPatterns applies every shared secret rule without truncation.
// It never mutates the caller's data (strings are immutable); callers must use
// the returned value only for display, audit, or recording copies.
func RedactSecretPatterns(s string) string {
	lower := strings.ToLower(s)
	for _, rule := range secretRedactRules {
		if !rule.mayMatch(s, lower) {
			continue
		}
		s = rule.re.ReplaceAllString(s, rule.repl)
	}
	return s
}

// RedactSecrets applies the shared secret rules and bounds the result to
// DefaultRedactMaxLen bytes for a single audit/display field.
func RedactSecrets(s string) string {
	return TruncateForLog(RedactSecretPatterns(s), DefaultRedactMaxLen)
}

// TruncateForLog bounds s to max bytes, appending a truncation marker. It keeps
// the cut on a UTF-8 rune boundary when possible. max <= 0 disables the cap.
func TruncateForLog(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// ---------- Operation-typed display copies (shared by control and hub) ----------

// RevokeLongHexRunMin is the shortest contiguous hex run treated as a complete
// revocation key (16-byte keys are 32 hex chars; 32-byte keys are 64).
const RevokeLongHexRunMin = 32

// AllHexDigits reports whether s is non-empty and consists only of hex digits
// (either case).
func AllHexDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isHexDigitByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// ShortRevokePrefix returns the short display prefix (8 chars) + "...".
func ShortRevokePrefix(s string) string {
	if len(s) > 8 {
		s = s[:8]
	}
	return s + "..."
}

// MaskLongHexRuns replaces every standalone hex run of at least minRun chars
// with its first 8 chars + "...". It is idempotent for already masked runs
// because the dot terminates the run.
func MaskLongHexRuns(s string, minRun int) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if !isHexDigitByte(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		start := i
		for i < len(s) && isHexDigitByte(s[i]) {
			i++
		}
		run := s[start:i]
		if len(run) >= minRun {
			b.WriteString(ShortRevokePrefix(run))
		} else {
			b.WriteString(run)
		}
	}
	return b.String()
}

// HasLongHexRun reports whether s contains a contiguous hex run of at least
// minLen characters.
func HasLongHexRun(s string, minLen int) bool {
	for i := 0; i < len(s); {
		if !isHexDigitByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < len(s) && isHexDigitByte(s[i]) {
			i++
		}
		if i-start >= minLen {
			return true
		}
	}
	return false
}

// RevokeHexTarget reports whether target (after trimming whitespace/matching
// outer quotes) is a pure hex key or prefix of at least 8 chars.
func RevokeHexTarget(target string) (string, bool) {
	s := strings.TrimSpace(target)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	if len(s) < 8 || !AllHexDigits(s) {
		return "", false
	}
	return s, true
}

// RevokeDisplayTarget builds the display-only copy for one revoke target:
// pure hex becomes short prefix; otherwise shared credential redaction runs
// first and complete-key-sized (>=32 hex chars) runs are shortened while label
// text, 0x prefixes and trailing text remain visible. Never use for requests.
func RevokeDisplayTarget(target string) string {
	if s, ok := RevokeHexTarget(target); ok {
		return ShortRevokePrefix(s)
	}
	return MaskLongHexRuns(RedactSecretPatterns(target), RevokeLongHexRunMin)
}

// RevokeDisplayText builds a display/error copy for a revoke operation. Pure
// hex targets mask all >=8 hex runs in the message; mixed targets carrying a
// long hex run mask complete-key-sized runs; plain labels only pass through
// shared credential redaction.
func RevokeDisplayText(msg, target string) string {
	safe := RedactSecretPatterns(msg)
	if _, ok := RevokeHexTarget(target); ok {
		return MaskLongHexRuns(safe, 8)
	}
	if HasLongHexRun(target, RevokeLongHexRunMin) {
		return MaskLongHexRuns(safe, RevokeLongHexRunMin)
	}
	return safe
}

// RedactLongHexForDisplay returns a generic display-only copy: shared
// credential redaction followed by shortening every >=32-char hex run. Used
// for errors/async display text; never for actual requests/business fields.
func RedactLongHexForDisplay(s string) string {
	return MaskLongHexRuns(RedactSecretPatterns(s), RevokeLongHexRunMin)
}

// RedactionSample is a fictional credential sample shared by common, lyko and
// lykohub regression tests so both endpoints are verified against one corpus.
type RedactionSample struct {
	Name    string
	Input   string
	Secrets []string
}

var redactionSamples = []RedactionSample{
	{
		Name:    "basic-auth-header",
		Input:   `curl -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" https://example.test/api`,
		Secrets: []string{"dXNlcjpwYXNzd29yZA=="},
	},
	{
		Name:    "proxy-basic-auth",
		Input:   `Proxy-Authorization: Basic cHJveHl1c2VyOnByb3h5cGFzcw==`,
		Secrets: []string{"cHJveHl1c2VyOnByb3h5cGFzcw=="},
	},
	{
		Name:    "url-userinfo",
		Input:   `psql postgres://alice:s3cr3t@db.example.test/app`,
		Secrets: []string{"alice", "s3cr3t"},
	},
	{
		Name:    "url-userinfo-token",
		Input:   `git clone https://x-access-token:ghp_1234567890abcdefghij123456@github.example.test/org/repo.git`,
		Secrets: []string{"x-access-token", "ghp_1234567890abcdefghij123456"},
	},
	{
		Name:    "pem-rsa-block",
		Input:   "-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretKEYDATA\n-----END RSA PRIVATE KEY-----",
		Secrets: []string{"MIIEsecretKEYDATA"},
	},
	{
		Name:    "pem-openssh-block",
		Input:   "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
		Secrets: []string{"b3BlbnNzaC1rZXktdjEAAAAA"},
	},
	{
		Name:    "pem-unterminated",
		Input:   "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEItruncatedSecret",
		Secrets: []string{"MHcCAQEEItruncatedSecret"},
	},
	{
		Name:    "pem-multiple-blocks",
		Input:   "a\n-----BEGIN PRIVATE KEY-----\nFIRSTsecretBLOCK\n-----END PRIVATE KEY-----\nb\n-----BEGIN RSA PRIVATE KEY-----\nSECONDsecretBLOCK\n-----END RSA PRIVATE KEY-----\nc",
		Secrets: []string{"FIRSTsecretBLOCK", "SECONDsecretBLOCK"},
	},
	{
		Name:    "quoted-password-space",
		Input:   `sshpass -p 'hunter2 with space' ssh ops@host`,
		Secrets: []string{"hunter2 with space"},
	},
	{
		Name:    "double-quoted-password-space",
		Input:   `deploy --password="correct horse battery" --verbose`,
		Secrets: []string{"correct horse battery"},
	},
	{
		Name:    "quoted-token-space",
		Input:   `tool --token 'tok en 12345' --quiet`,
		Secrets: []string{"tok en 12345"},
	},
	{
		Name:    "env-quoted-password",
		Input:   `DB_PASSWORD="correct horse battery staple" ./run`,
		Secrets: []string{"correct horse battery staple"},
	},
	{
		Name:    "mysql-attached-password",
		Input:   `mysql -uroot -pSuperSecret db`,
		Secrets: []string{"SuperSecret"},
	},
	{
		Name:    "mysql-space-password",
		Input:   `mysql -u root -p SuperSecret db`,
		Secrets: []string{"SuperSecret"},
	},
	{
		Name:    "mysql-quoted-password-space",
		Input:   `mysql -u root -p 'Super Secret' db`,
		Secrets: []string{"Super Secret"},
	},
	{
		Name:    "mysql-shell-escaped-single-quote",
		Input:   `mysql -u root -p 'it'\''s Secret' db`,
		Secrets: []string{`it'\''s`, "s Secret"},
	},
	{
		Name:    "url-userinfo-multiple-at",
		Input:   `psql postgres://alice:p@ss@db.example.test/app`,
		Secrets: []string{"alice", "p@ss"},
	},
	{
		Name:    "docker-login-password",
		Input:   `docker login -p 'hunter two' registry.example.test`,
		Secrets: []string{"hunter two"},
	},
	{
		Name:    "redis-cli-password",
		Input:   `redis-cli -a 'redis secret' -h cache.example.test`,
		Secrets: []string{"redis secret"},
	},
	{
		Name:    "sqlcmd-password",
		Input:   `sqlcmd -S db.example.test -U sa -P 'Sql Secret!'`,
		Secrets: []string{"Sql Secret!"},
	},
	{
		Name:    "net-user-password",
		Input:   `net user alice 'Net User Secret' /add`,
		Secrets: []string{"Net User Secret"},
	},
	{
		Name:    "json-access-token",
		Input:   `{"access_token":"tok-secret-value","note":"keep"}`,
		Secrets: []string{"tok-secret-value"},
	},
	{
		Name:    "api-key-sk",
		Input:   `api_key=sk-1234567890abcdef123456`,
		Secrets: []string{"sk-1234567890abcdef123456"},
	},
	{
		Name:    "github-fine-grained-pat",
		Input:   `github_pat_1234567890abcdefghij_1234567890`,
		Secrets: []string{"github_pat_1234567890abcdefghij_1234567890"},
	},
	{
		Name:    "github-classic-token",
		Input:   `export GH_TOKEN=ghp_1234567890abcdefghij123456`,
		Secrets: []string{"ghp_1234567890abcdefghij123456"},
	},
	{
		Name:    "aws-access-key",
		Input:   `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`,
		Secrets: []string{"AKIAIOSFODNN7EXAMPLE"},
	},
	{
		Name:    "curl-userinfo-flag",
		Input:   `curl -u alice:s3cr3t https://example.test/`,
		Secrets: []string{"alice", "s3cr3t"},
	},
	{
		Name:    "bearer-jwt",
		Input:   `curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signatureValue123" https://example.test/`,
		Secrets: []string{"eyJhbGciOiJIUzI1NiJ9", "signatureValue123"},
	},
	{
		Name:    "sshpass-double-quoted-password",
		Input:   `sshpass -p "pass word two" ssh ops@host`,
		Secrets: []string{"pass word two"},
	},
}

// RedactionSamples returns the shared fictional credential corpus. Callers get
// a defensive copy so tests cannot mutate the canonical sample set.
func RedactionSamples() []RedactionSample {
	out := make([]RedactionSample, len(redactionSamples))
	for i, s := range redactionSamples {
		out[i] = s
		out[i].Secrets = append([]string(nil), s.Secrets...)
	}
	return out
}

// SecretStreamRedactor redacts streamed output chunks per stream. It keeps a
// bounded line buffer so secrets split across chunks (Basic/Bearer tokens,
// quoted passwords, long PEM headers) are redacted as a unit, tracks private-key
// PEM blocks through the matching END marker, and applies the shared patterns to
// every emitted display/recording copy. It is not safe for concurrent use;
// callers serialize access (shellRecorder holds its mutex).
type SecretStreamRedactor struct {
	states map[string]*secretStreamState
}

type streamSuppressMode int

const (
	suppressNone streamSuppressMode = iota
	suppressToken
	suppressSingle
	suppressDouble
)

type secretStreamState struct {
	pending       string
	inPEM         bool
	suppress      streamSuppressMode
	suppressCarry string // partial quote/escape lookahead while suppressing
	suppressEsc   bool   // previous byte inside a double-quoted secret was '\'
}

const (
	// maxStreamPending bounds buffered un-emitted text per stream. Normal
	// newline-terminated output flushes line by line; only giant lines without
	// delimiters reach the forced-flush path.
	maxStreamPending = 64 << 10
	// streamPEMTail keeps enough tail while inside a PEM block to recognize an
	// END marker split across chunks without retaining the key body.
	streamPEMTail = 64 << 10
	// oversizedTailKeep is the minimum tail retained in pending when a giant
	// single-line buffer is force-flushed. Keeping it lets prefix-complete tokens
	// (JWT, ghp_, sk-, github_pat_, ...) be completed and matched by the next
	// chunk instead of being split across the flush boundary.
	oversizedTailKeep = 512
	// maxOversizedTokenRetain bounds how far back the cut may move to keep a
	// token that straddles the tail boundary in pending. Longer tokens use the
	// fail-closed suppression path instead of unbounded buffering.
	maxOversizedTokenRetain = 4 << 10
	// triggerInspectWindow bounds suffix inspection for dangling triggers,
	// Authorization headers and URL prefixes so normal large lines stay fast.
	triggerInspectWindow = 4 << 10
)

var (
	pemPrivateKeyBeginRE = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`)
	pemPrivateKeyEndRE   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`)
	tokenStarterRE       = regexp.MustCompile(`sk-(?:live-|test-)?|sk_live_|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AKIA|AIza|npm_|eyJ`)
)

// tokenStarters lists the prefix-complete token families that must not be cut
// across a force-flush boundary. Partial starter literals are checked byte by
// byte when a cut falls inside e.g. "eyJ" or "ghp_".
var tokenStarters = []string{
	"sk-", "sk_live_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"github_pat_", "glpat-", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
	"AKIA", "AIza", "npm_", "eyJ",
}

// triggerSuffixREs match a secret trigger at the end of a string with its value
// still missing (e.g. "--pass ", "password=", "mysql -p ", "Bearer "). Keeping
// that suffix in pending lets the next chunk supply and redact the value.
var triggerSuffixREs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(--?(?:password|passphrase|passwd|pass|pwd|token|tok|secret|key|apikey|api[-_]?key|auth|authorization|credential|credentials|client[-_]?secret|access[-_]?token|refresh[-_]?token|session[-_]?token)\s*(?:[=:]\s*|\s+)?)$`),
	regexp.MustCompile(`(?i)(["']?(?:[A-Za-z0-9]+[_-]){0,3}(?:secret[-_]?access[-_]?key|private[-_]?key|api[-_]?key|access[-_]?key|credential|credentials|password|passphrase|passwd|pwd|pass|apikey|token|secret)["']?\s*[=:]\s*)$`),
	regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mariadb|mysqladmin|sshpass)\b[^\r\n]*?\s-p\s*)$`),
	regexp.MustCompile(`(?i)(\bdocker\s+login\b[^\r\n]*?\s-p\s*(?:=\s*)?)$`),
	regexp.MustCompile(`(?i)(\bredis-cli\b[^\r\n]*?\s-a\s*(?:=\s*)?)$`),
	regexp.MustCompile(`(?i)(\bsqlcmd\b[^\r\n]*?\s-P\s*(?:=\s*)?)$`),
	regexp.MustCompile(`(?i)(\bnet\s+user\s+[^\s'"]+\s*)$`),
	regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*[:=]\s*basic\s+)$`),
	regexp.MustCompile(`(?i)(\bbearer\s+)$`),
	regexp.MustCompile(`(?i)(\b(?:curl|wget)\b[^\r\n]*?\s(?:-u|--user|--http-user|--ftp-user)\s*(?:=\s*)?)$`),
}

var triggerWords = []string{
	"password", "passphrase", "passwd", "pass", "pwd", "token", "tok", "secret",
	"key", "apikey", "api_key", "api-key", "authorization", "proxy-authorization",
	"bearer", "basic", "credential", "credentials", "client-secret", "client_secret",
	"access-token", "access_token", "refresh-token", "refresh_token",
	"session-token", "session_token", "private-key", "private_key",
	"sshpass", "mysql", "mysqldump", "mariadb", "mysqladmin", "docker",
	"redis-cli", "sqlcmd",
}

var urlSchemePrefixes = []string{
	"http", "https", "ftp", "ftps", "ssh", "sftp", "postgres", "postgresql",
	"mysql", "mariadb", "redis", "rediss", "mongodb", "amqp", "amqps",
	"ws", "wss", "ldap", "ldaps", "git", "file",
}

// NewSecretStreamRedactor creates an incremental PEM-aware output redactor.
func NewSecretStreamRedactor() *SecretStreamRedactor {
	return &SecretStreamRedactor{states: map[string]*secretStreamState{}}
}

func (r *SecretStreamRedactor) state(stream string) *secretStreamState {
	if r.states == nil {
		r.states = map[string]*secretStreamState{}
	}
	st := r.states[stream]
	if st == nil {
		st = &secretStreamState{}
		r.states[stream] = st
	}
	return st
}

// trailingOpenQuote reports whether s ends inside a single- or double-quoted
// value, accounting for backslash escapes and shell-escaped single quotes.
func trailingOpenQuote(s string) streamSuppressMode {
	mode := suppressNone
	for i := 0; i < len(s); {
		c := s[i]
		switch mode {
		case suppressNone:
			switch c {
			case '"':
				mode = suppressDouble
			case '\'':
				mode = suppressSingle
			}
			i++
		case suppressDouble:
			if c == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if c == '"' {
				mode = suppressNone
			}
			i++
		case suppressSingle:
			if c == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if i+4 <= len(s) && s[i:i+4] == `'\''` {
				i += 4
				continue
			}
			if c == '\'' {
				mode = suppressNone
			}
			i++
		}
	}
	return mode
}

func isWordByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		return true
	}
	return false
}

func isTokenRunByte(c byte) bool {
	if isWordByte(c) {
		return true
	}
	switch c {
	case '-', '.', '+', '/', '=':
		return true
	}
	return false
}

// trailingTriggerPrefixStart detects a partial secret keyword/flag at the end
// of s (for example "--pa" or "DB_PASS") so it can be retained until the next
// chunk completes it.
func trailingTriggerPrefixStart(s string) int {
	ws := strings.LastIndexAny(s, " \t\r\n") + 1
	if ws >= len(s) {
		return -1
	}
	tok := s[ws:]
	if len(tok) > 64 {
		return -1
	}
	lower := strings.ToLower(tok)
	trimmed := strings.TrimLeft(lower, "-")
	if trimmed == "" {
		return -1
	}
	for _, word := range triggerWords {
		if strings.HasPrefix(word, trimmed) {
			return ws
		}
	}
	for i := 0; i < len(lower); i++ {
		if i != 0 && lower[i-1] != '_' && lower[i-1] != '-' {
			continue
		}
		sub := lower[i:]
		for _, word := range triggerWords {
			if strings.HasPrefix(word, sub) {
				return ws
			}
		}
	}
	return -1
}

// trailingTriggerStart returns the earliest start of a secret trigger whose
// value is still missing at the end of s, or -1.
func trailingTriggerStart(s string) int {
	base := 0
	if len(s) > triggerInspectWindow {
		base = len(s) - triggerInspectWindow
		s = s[base:]
	}
	best := -1
	for _, re := range triggerSuffixREs {
		loc := re.FindStringSubmatchIndex(s)
		if loc == nil || loc[2] < 0 {
			continue
		}
		if best < 0 || loc[2] < best {
			best = loc[2]
		}
	}
	if p := trailingTriggerPrefixStart(s); p >= 0 && (best < 0 || p < best) {
		best = p
	}
	if best >= 0 {
		return base + best
	}
	return -1
}

func validURLScheme(s string) bool {
	if s == "" || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// trailingURLStart detects an incomplete URL prefix (scheme, partial scheme, or
// URL userinfo not yet terminated) at the end of s (including a cut inside the
// scheme literal or before its "@").
func trailingURLStart(s string) int {
	base := 0
	if len(s) > triggerInspectWindow {
		base = len(s) - triggerInspectWindow
		s = s[base:]
	}
	ts := strings.LastIndexAny(s, " \t\r\n\"'") + 1
	if ts >= len(s) {
		return -1
	}
	tok := s[ts:]
	if len(tok) > 2048 {
		return -1
	}
	if i := strings.Index(tok, "://"); i > 0 && validURLScheme(tok[:i]) {
		return base + ts
	}
	lower := strings.ToLower(tok)
	trimmed := strings.TrimRight(lower, "/")
	if strings.HasSuffix(trimmed, ":") && validURLScheme(strings.TrimSuffix(trimmed, ":")) {
		return base + ts
	}
	// Cut inside a well-known scheme literal (e.g. "htt|ps://").
	if len(lower) <= 12 {
		alphaOnly := true
		for i := 0; i < len(lower); i++ {
			if lower[i] < 'a' || lower[i] > 'z' {
				alphaOnly = false
				break
			}
		}
		if alphaOnly {
			for _, scheme := range urlSchemePrefixes {
				if strings.HasPrefix(scheme, lower) {
					return base + ts
				}
			}
		}
	}
	return -1
}

// trailingAuthHeaderStart detects an Authorization/Proxy-Authorization header
// that is incomplete at the end of s (including a cut inside the header word,
// scheme word, or credential value).
func trailingAuthHeaderStart(s string) int {
	base := 0
	if len(s) > triggerInspectWindow {
		base = len(s) - triggerInspectWindow
		s = s[base:]
	}
	lower := strings.ToLower(s)
	idx := strings.LastIndex(lower, "authorization")
	if idx < 0 {
		return -1
	}
	if idx >= len("proxy-") && lower[idx-len("proxy-"):idx] == "proxy-" {
		idx -= len("proxy-")
	}
	if idx > 0 {
		c := lower[idx-1]
		if isWordByte(c) {
			return -1
		}
	}
	return base + idx
}

// danglingSensitiveStart returns the earliest start of a trigger, auth header or
// URL prefix that is still incomplete at the end of s, or -1.
func danglingSensitiveStart(s string) int {
	best := trailingTriggerStart(s)
	for _, fn := range []func(string) int{trailingAuthHeaderStart, trailingURLStart} {
		if p := fn(s); p >= 0 && (best < 0 || p < best) {
			best = p
		}
	}
	return best
}

// matchIntervalStart returns the earliest start of a shared-rule match that
// strictly contains cut, or -1. Used when full redaction differs from the input
// so a flush can never cut through a complete matched secret interval.
func matchIntervalStart(s string, cut int) int {
	best := -1
	lower := strings.ToLower(s)
	for _, rule := range secretRedactRules {
		if !rule.mayMatch(s, lower) {
			continue
		}
		for _, loc := range rule.re.FindAllStringIndex(s, -1) {
			if loc[0] < cut && cut < loc[1] {
				if best < 0 || loc[0] < best {
					best = loc[0]
				}
			}
		}
	}
	return best
}

// splitTokenStart reports whether a prefix-complete token (JWT/ghp/sk/...) is
// split by cut. It returns the token's start index so the cut can move before
// the whole token (keeping it in pending for the next chunk). huge reports a
// token run longer than maxOversizedTokenRetain, which is handled fail-closed.
func splitTokenStart(s string, cut int) (start int, huge bool) {
	if cut <= 0 || cut >= len(s) {
		return -1, false
	}
	// Cut inside the literal token starter itself, e.g. "ey|J..." or "gh|p_...".
	best := -1
	for _, starter := range tokenStarters {
		maxK := len(starter) - 1
		if maxK > cut {
			maxK = cut
		}
		for k := 1; k <= maxK; k++ {
			if s[cut-k:cut] == starter[:k] && strings.HasPrefix(s[cut:], starter[k:]) {
				if cand := cut - k; best < 0 || cand < best {
					best = cand
				}
			}
		}
	}
	// A complete starter before cut whose token run continues at cut. Consider
	// every match (JWTs contain further "eyJ" segments) and keep the earliest
	// qualifying start so the whole token is retained.
	matches := tokenStarterRE.FindAllStringIndex(s[:cut], -1)
	for _, m := range matches {
		st, end := m[0], m[1]
		if st > 0 && isWordByte(s[st-1]) {
			continue
		}
		ok := true
		for j := end; j < cut; j++ {
			if !isTokenRunByte(s[j]) {
				ok = false
				break
			}
		}
		if !ok || !isTokenRunByte(s[cut]) {
			continue
		}
		if best < 0 || st < best {
			best = st
		}
	}
	if best < 0 {
		return -1, false
	}
	if cut-best > maxOversizedTokenRetain {
		return best, true
	}
	return best, false
}

// trailingSecretSuffixStart returns the start of the unfinished secret token or
// trigger suffix at the end of s (or len(s) if none). Used as a fail-safe when
// an arbitrary cut cannot avoid splitting a secret.
func trailingSecretSuffixStart(s string) int {
	start := -1
	matches := tokenStarterRE.FindAllStringIndex(s, -1)
	for i := len(matches) - 1; i >= 0; i-- {
		st, end := matches[i][0], matches[i][1]
		if st > 0 && isWordByte(s[st-1]) {
			continue
		}
		ok := true
		for j := end; j < len(s); j++ {
			if !isTokenRunByte(s[j]) {
				ok = false
				break
			}
		}
		if ok && (start < 0 || st < start) {
			start = st
		}
	}
	for _, starter := range tokenStarters {
		maxK := len(starter)
		if maxK > len(s) {
			maxK = len(s)
		}
		for k := maxK; k >= 1; k-- {
			if strings.HasSuffix(s, starter[:k]) {
				if cand := len(s) - k; start < 0 || cand < start {
					start = cand
				}
				break
			}
		}
	}
	if tr := danglingSensitiveStart(s); tr >= 0 && (start < 0 || tr < start) {
		start = tr
	}
	if start < 0 {
		return len(s)
	}
	return start
}

// flushOversized flushes a giant no-newline pending buffer. It emits only a
// prefix that cannot contain a split secret and retains at least
// oversizedTailKeep bytes (or more when a token straddles the cut) in pending
// so the next chunk completes and redacts it. When the redaction already ends
// in an open secret value, it keeps the fail-closed suppression behavior for
// arbitrarily long values.
func (st *secretStreamState) flushOversized(out *strings.Builder) {
	s := st.pending
	if s == "" {
		st.pending = ""
		return
	}
	full := RedactSecretPatterns(s)
	if strings.HasSuffix(full, RedactedPlaceholder) {
		st.pending = ""
		if q := trailingOpenQuote(s); q == suppressSingle || q == suppressDouble {
			st.suppress = q
		} else {
			st.suppress = suppressToken
		}
		out.WriteString(full)
		return
	}
	noMatch := full == s
	cut := len(s) - oversizedTailKeep
	if cut < 0 {
		cut = 0
	}
	if cut > 0 {
		if start, huge := splitTokenStart(s, cut); start >= 0 {
			if huge {
				out.WriteString(RedactSecretPatterns(s[:start]))
				out.WriteString(RedactedPlaceholder)
				st.pending = ""
				st.suppress = suppressToken
				if rem := st.consumeSuppressed(s[start:]); rem != "" {
					st.pending = rem
				}
				return
			}
			cut = start
		}
	}
	if cut <= 0 {
		cut = trailingSecretSuffixStart(s)
		out.WriteString(RedactSecretPatterns(s[:cut]))
		st.pending = s[cut:]
		return
	}
	if !noMatch {
		for i := 0; i < 16; i++ {
			start := matchIntervalStart(s, cut)
			if start < 0 {
				break
			}
			if cut-start > maxOversizedTokenRetain {
				cut = -1
				break
			}
			cut = start
			if cut <= 0 {
				break
			}
		}
		if cut <= 0 {
			cut = trailingSecretSuffixStart(s)
			out.WriteString(RedactSecretPatterns(s[:cut]))
			st.pending = s[cut:]
			return
		}
	}
	if noMatch {
		// Nothing in the buffer matched a complete rule, so only an incomplete
		// trigger/Authorization header/URL prefix can straddle the cut.
		for tries := 0; cut > 0 && tries < 32; tries++ {
			dang := danglingSensitiveStart(s[:cut])
			if dang < 0 || dang >= cut {
				break
			}
			if cut-dang > maxOversizedTokenRetain {
				cut = -1
				break
			}
			cut = dang
		}
		if cut <= 0 {
			cut = trailingSecretSuffixStart(s)
			out.WriteString(RedactSecretPatterns(s[:cut]))
			st.pending = s[cut:]
			return
		}
		out.WriteString(s[:cut])
		st.pending = s[cut:]
		return
	}
	for tries := 0; cut > 0; tries++ {
		prefix := s[:cut]
		prefixRed := RedactSecretPatterns(prefix)
		dang := danglingSensitiveStart(prefix)
		redacted := prefixRed != prefix
		hold := redacted && trailingOpenQuote(prefix) != suppressNone
		if !strings.HasSuffix(prefixRed, RedactedPlaceholder) && !hold && dang < 0 {
			break
		}
		if tries >= 32 {
			cut = -1
			break
		}
		if dang >= 0 && dang < cut {
			if cut-dang > maxOversizedTokenRetain {
				cut = -1
				break
			}
			cut = dang
			continue
		}
		prev := strings.LastIndexAny(prefix, " \t\r\n")
		if prev < 0 {
			cut = -1
			break
		}
		cut = prev + 1
	}
	if cut <= 0 {
		cut = trailingSecretSuffixStart(s)
		out.WriteString(RedactSecretPatterns(s[:cut]))
		st.pending = s[cut:]
		return
	}
	out.WriteString(RedactSecretPatterns(s[:cut]))
	st.pending = s[cut:]
}

// consumeSuppressed drops the continuation of an over-long secret value and
// returns the remaining data starting at its delimiter/closing quote.
func (st *secretStreamState) consumeSuppressed(data string) string {
outer:
	for len(data) > 0 {
		switch st.suppress {
		case suppressNone:
			return data
		case suppressToken:
			for i := 0; i < len(data); i++ {
				switch data[i] {
				case ' ', '\t', '\n', '\r':
					st.suppress = suppressNone
					return data[i:]
				case '"':
					st.suppress = suppressDouble
					st.suppressEsc = false
					data = data[i+1:]
					continue outer
				case '\'':
					st.suppress = suppressSingle
					st.suppressCarry = ""
					data = data[i+1:]
					continue outer
				}
			}
			return ""
		case suppressDouble:
			for i := 0; i < len(data); i++ {
				if st.suppressEsc {
					st.suppressEsc = false
					continue
				}
				switch data[i] {
				case '\\':
					st.suppressEsc = true
				case '"':
					st.suppress = suppressNone
					return data[i+1:]
				}
			}
			return ""
		case suppressSingle:
			s := st.suppressCarry + data
			st.suppressCarry = ""
			for i := 0; i < len(s); {
				c := s[i]
				if c == '\\' {
					if i+1 >= len(s) {
						st.suppressCarry = s[i:]
						return ""
					}
					i += 2
					continue
				}
				if c == '\'' {
					if i+4 <= len(s) && s[i:i+4] == `'\''` {
						i += 4
						continue
					}
					if i+4 > len(s) && strings.HasPrefix(`'\''`, s[i:]) {
						st.suppressCarry = s[i:]
						return ""
					}
					st.suppress = suppressNone
					return s[i+1:]
				}
				i++
			}
			return ""
		default:
			return data
		}
	}
	return ""
}

// shouldHoldOpenSecret reports whether s ends inside a quoted value that the
// shared rules had to redact, so the rest of that value must not be emitted on a
// later line without context.
func shouldHoldOpenSecret(s string) bool {
	return trailingOpenQuote(s) != suppressNone && RedactSecretPatterns(s) != s
}

// Redact returns the display/recording copy for one chunk of stream. Non-PEM
// text is line buffered (bounded) so credentials split across chunks are
// redacted together; PEM BEGIN/END blocks suppress all key material even across
// chunks. Flush releases the final buffered fragment.
func (r *SecretStreamRedactor) Redact(stream, data string) string {
	if r == nil {
		return RedactSecretPatterns(data)
	}
	st := r.state(stream)
	var out strings.Builder
	if st.suppress != suppressNone {
		data = st.consumeSuppressed(data)
		if data == "" {
			return ""
		}
	}
	st.pending += data
	for {
		if st.inPEM {
			if loc := pemPrivateKeyEndRE.FindStringIndex(st.pending); loc != nil {
				st.pending = st.pending[loc[1]:]
				st.inPEM = false
				continue
			}
			if len(st.pending) > streamPEMTail {
				st.pending = st.pending[len(st.pending)-streamPEMTail:]
			}
			return out.String()
		}
		if loc := pemPrivateKeyBeginRE.FindStringIndex(st.pending); loc != nil {
			out.WriteString(RedactSecretPatterns(st.pending[:loc[0]]))
			out.WriteString(RedactedPlaceholder)
			st.pending = st.pending[loc[1]:]
			st.inPEM = true
			continue
		}
		if idx := strings.LastIndex(st.pending, "-----BEGIN "); idx >= 0 {
			if nl := strings.IndexByte(st.pending[idx:], '\n'); nl >= 0 {
				end := idx + nl + 1
				prefix := st.pending[:end]
				if shouldHoldOpenSecret(prefix) {
					if len(st.pending) > maxStreamPending {
						st.flushOversized(&out)
					}
					return out.String()
				}
				out.WriteString(RedactSecretPatterns(prefix))
				st.pending = st.pending[end:]
				continue
			}
			// Candidate header is still on an incomplete line. Emit only complete
			// lines strictly before the candidate's line so secret flags on that
			// line stay with their values for redaction.
			lineStart := strings.LastIndexByte(st.pending[:idx], '\n') + 1
			if lineStart > 0 {
				prefix := st.pending[:lineStart]
				if shouldHoldOpenSecret(prefix) {
					if len(st.pending) > maxStreamPending {
						st.flushOversized(&out)
					}
					return out.String()
				}
				out.WriteString(RedactSecretPatterns(prefix))
				st.pending = st.pending[lineStart:]
			}
			if len(st.pending) > maxStreamPending {
				// An unbounded, unterminated PEM-like header: fail closed and
				// suppress through the matching END marker (or Flush).
				st.pending = ""
				st.inPEM = true
				out.WriteString(RedactedPlaceholder)
			}
			return out.String()
		}
		if nl := strings.LastIndexByte(st.pending, '\n'); nl >= 0 {
			prefix := st.pending[:nl+1]
			if shouldHoldOpenSecret(prefix) {
				if len(st.pending) > maxStreamPending {
					st.flushOversized(&out)
				}
				return out.String()
			}
			out.WriteString(RedactSecretPatterns(prefix))
			st.pending = st.pending[nl+1:]
			continue
		}
		if len(st.pending) > maxStreamPending {
			st.flushOversized(&out)
		}
		return out.String()
	}
}

// Flush releases any pending buffered text for stream at end of output. If the
// stream ended inside an unterminated PEM block, pending bytes are dropped
// rather than leaked. Unclosed quoted values are redacted by the shared rules.
func (r *SecretStreamRedactor) Flush(stream string) string {
	if r == nil {
		return ""
	}
	st := r.states[stream]
	if st == nil {
		return ""
	}
	st.suppress = suppressNone
	st.suppressCarry = ""
	st.suppressEsc = false
	if st.inPEM {
		st.pending = ""
		return ""
	}
	data := st.pending
	st.pending = ""
	if data == "" {
		return ""
	}
	return RedactSecretPatterns(data)
}

// Streams returns the stream names seen so far in deterministic order.
func (r *SecretStreamRedactor) Streams() []string {
	if r == nil || len(r.states) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.states))
	for name := range r.states {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
