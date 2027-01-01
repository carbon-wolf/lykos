package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// n1HelperArgsEnv turns the test binary into a real `lyko` process for CLI
// exit-code/output tests. TestMain handles the child before the testing
// framework parses its own flags.
const n1HelperArgsEnv = "LYKO_N1_CLI_HELPER_ARGS"

func TestMain(m *testing.M) {
	if raw := os.Getenv(n1HelperArgsEnv); raw != "" {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			fmt.Fprintln(os.Stderr, "n1 helper: bad args:", err)
			os.Exit(exitUsage)
		}
		os.Args = append([]string{"lyko"}, args...)
		main()
		os.Exit(exitOK)
	}
	os.Exit(m.Run())
}

// n1BaseEnv isolates child processes from the operator's real LYKO_* settings,
// home directory, config file and audit log.
func n1BaseEnv(t *testing.T, home string) []string {
	t.Helper()
	env := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		up := strings.ToUpper(k)
		if strings.HasPrefix(up, "LYKO_") || strings.HasPrefix(up, "AGCTL_") || up == "HOME" || up == "USERPROFILE" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+home,
		"USERPROFILE="+home,
		"LYKO_NO_PROMPT=1",
		"LYKO_CONFIG="+filepath.Join(home, "absent-config.json"),
	)
	return env
}

func runCLI(t *testing.T, workDir string, env []string, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal helper args: %v", err)
	}
	cmd := exec.Command(exe)
	cmd.Dir = workDir
	cmd.Env = append(append([]string(nil), env...), n1HelperArgsEnv+"="+string(raw))
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run lyko helper: %v", err)
		}
		code = ee.ExitCode()
	}
	return out.String(), errb.String(), code
}

func decodeJSONObject(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(s)), &m); err != nil {
		t.Fatalf("output is not a single JSON object: %v\noutput: %s", err, s)
	}
	return m
}

func jsonGate(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	g, ok := m["gate"].(map[string]any)
	if !ok {
		t.Fatalf("missing gate object in %v", m)
	}
	return g
}

func n1AssertNoSecret(t *testing.T, where, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Errorf("%s leaked a full secret (len=%d)", where, len(s))
		}
	}
}

func n1ReadAuditEntries(t *testing.T, path string) []clientAuditEntry {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []clientAuditEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		var e clientAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode audit line %q: %v", ln, err)
		}
		out = append(out, e)
	}
	return out
}

// ---------- isolated TLS mock hub ----------

type n1AddKeyCall struct {
	Key   string
	Label string
	Agent string
}

type n1Hub struct {
	t     *testing.T
	mu    sync.Mutex
	url   string
	caPEM string
	caDir string

	conns          int
	authHeaders    []string
	authorizations []string
	roles          []string
	addKeys        []n1AddKeyCall
	revokes        []string
	execs          []string
	agents         []wa.AgentInfo
	replyExec      bool

	// addkey behaviours for adversarial hub tests.
	returnLabel     string
	dropAfterAddKey bool
	noAddKeyReply   bool
}

func newN1Hub(t *testing.T, agents []wa.AgentInfo, replyExec bool) *n1Hub {
	t.Helper()
	cert, certPEM, _, err := wa.GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("generate test hub TLS cert: %v", err)
	}
	h := &n1Hub{t: t, agents: append([]wa.AgentInfo(nil), agents...), replyExec: replyExec}
	caDir := t.TempDir()
	h.caPEM = filepath.Join(caDir, "hub-ca.pem")
	if err := os.WriteFile(h.caPEM, certPEM, 0o600); err != nil {
		t.Fatalf("write test hub cert: %v", err)
	}

	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.conns++
		h.authHeaders = append(h.authHeaders, r.Header.Get("X-CT-Token"))
		h.authorizations = append(h.authorizations, r.Header.Get("Authorization"))
		h.roles = append(h.roles, r.Header.Get("X-CT-Role"))
		h.mu.Unlock()
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			typ, b, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if typ != websocket.BinaryMessage {
				continue
			}
			m, derr := wa.DecodeMsg(b)
			if derr != nil {
				continue
			}
			h.handle(conn, *m)
		}
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test hub: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	h.url = "wss://" + ln.Addr().String() + "/"
	return h
}

func n1Write(conn *websocket.Conn, m *wa.Msg) {
	_ = conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(m))
}

func (h *n1Hub) handle(conn *websocket.Conn, m wa.Msg) {
	switch m.T {
	case "ctrl":
		// registration only
	case "list":
		h.mu.Lock()
		agents := append([]wa.AgentInfo(nil), h.agents...)
		h.mu.Unlock()
		n1Write(conn, &wa.Msg{T: "agents", ID: m.ID, List: agents})
	case "addkey":
		h.mu.Lock()
		h.addKeys = append(h.addKeys, n1AddKeyCall{Key: m.D, Label: m.Msg, Agent: m.Agent})
		label := m.Msg
		if h.returnLabel != "" {
			label = h.returnLabel
		}
		drop := h.dropAfterAddKey
		noReply := h.noAddKeyReply
		h.mu.Unlock()
		if label == "" {
			label = "gen-test"
		}
		if drop {
			_ = conn.Close()
			return
		}
		if noReply {
			return
		}
		n1Write(conn, &wa.Msg{T: "addkey", ID: m.ID, D: m.D, Msg: label, OK: true})
	case "revoke":
		h.mu.Lock()
		h.revokes = append(h.revokes, m.Msg)
		h.mu.Unlock()
		n1Write(conn, &wa.Msg{T: "keys", ID: m.ID, D: "[]", OK: true, Code: 0})
	case "exec":
		h.mu.Lock()
		h.execs = append(h.execs, m.Cmd)
		reply := h.replyExec
		h.mu.Unlock()
		if reply {
			n1Write(conn, &wa.Msg{T: "exit", ID: m.ID, Agent: m.Agent, Code: 0})
		}
	}
}

func (h *n1Hub) snapshot() (conns int, addKeys []n1AddKeyCall, revokes, execs, headers, roles []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns,
		append([]n1AddKeyCall(nil), h.addKeys...),
		append([]string(nil), h.revokes...),
		append([]string(nil), h.execs...),
		append([]string(nil), h.authHeaders...),
		append([]string(nil), h.roles...)
}

func (h *n1Hub) connCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns
}

func (h *n1Hub) authBasics() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.authorizations...)
}

func (h *n1Hub) setReturnLabel(label string) {
	h.mu.Lock()
	h.returnLabel = label
	h.mu.Unlock()
}

func (h *n1Hub) setDropAfterAddKey(v bool) {
	h.mu.Lock()
	h.dropAfterAddKey = v
	h.mu.Unlock()
}

func (h *n1Hub) setNoAddKeyReply(v bool) {
	h.mu.Lock()
	h.noAddKeyReply = v
	h.mu.Unlock()
}

// n1VerifyCtrlToken recomputes the hub-side HMAC check for X-CT-Token.
func n1VerifyCtrlToken(header, keyHex string) bool {
	parts := strings.Split(header, "-")
	if len(parts) != 3 {
		return false
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) == 0 {
		return false
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil || len(sig) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "-" + parts[1]))
	return hmac.Equal(mac.Sum(nil), sig)
}

func n1HexKey(b byte) string {
	return strings.Repeat(fmt.Sprintf("%02x", b), 32)
}

func n1ReadLykodConfig(t *testing.T, path string) lykodConfigOut {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated config %s: %v", path, err)
	}
	var cfg lykodConfigOut
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("decode generated config %s: %v", path, err)
	}
	return cfg
}

func n1AssertNoTempArtifacts(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".lykod-config-probe-") || strings.Contains(name, ".tmp-") {
			t.Errorf("leftover staging/probe file in %s: %s", dir, name)
		}
	}
}

// ---------- S1: independent node key, safe config write ----------

func TestN1GenerateUsesIndependentRandomAgentKey(t *testing.T) {
	cases := []struct {
		name string
		mode string
		ctrl string
	}{
		{name: "cli --tok", mode: "cli", ctrl: n1HexKey(0x11)},
		{name: "LYKO_TOKEN env", mode: "env", ctrl: n1HexKey(0x22)},
		{name: "client config token", mode: "config", ctrl: n1HexKey(0x33)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := newN1Hub(t, nil, false)
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			work := filepath.Join(dir, "work")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			outPath := filepath.Join(dir, "lykod-n1.json")
			auditPath := filepath.Join(dir, "audit.jsonl")
			env := n1BaseEnv(t, home)

			var base []string
			switch tc.mode {
			case "cli":
				base = []string{"--url", hub.url, "--tok", tc.ctrl, "--ca-cert", hub.caPEM,
					"generate", "--label", "n1", "-o", outPath, "--audit-log", auditPath}
			case "env":
				env = append(env, "LYKO_URL="+hub.url, "LYKO_TOKEN="+tc.ctrl, "LYKO_CA_CERT="+hub.caPEM)
				base = []string{"generate", "--label", "n1", "-o", outPath, "--audit-log", auditPath}
			case "config":
				cfgPath := filepath.Join(dir, "client.json")
				raw, err := json.Marshal(clientFileConfig{URLs: []string{hub.url}, Tok: tc.ctrl, CACert: hub.caPEM})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				base = []string{"--config", cfgPath, "generate", "--label", "n1", "-o", outPath, "--audit-log", auditPath}
			}

			// First run: machine-readable JSON.
			args1 := append(append([]string(nil), base...), "--json")
			stdout1, stderr1, code1 := runCLI(t, work, env, "", args1...)
			if code1 != exitOK {
				t.Fatalf("first generate exit=%d want 0\nstdout=%s\nstderr=%s", code1, stdout1, stderr1)
			}
			res1 := decodeJSONObject(t, stdout1)
			if res1["schema"] != jsonSchemaVersion || res1["ok"] != true {
				t.Fatalf("unexpected generate JSON: %s", stdout1)
			}
			cfg1 := n1ReadLykodConfig(t, outPath)
			if len(cfg1.Token) != 64 {
				t.Fatalf("first generated agent key length=%d want 64 hex chars", len(cfg1.Token))
			}
			if kb, err := hex.DecodeString(cfg1.Token); err != nil || len(kb) != 32 {
				t.Fatalf("generated agent key is not 32 random bytes: %v len=%d", err, len(kb))
			}
			if cfg1.Token == tc.ctrl {
				t.Fatal("generated node key equals the controller credential")
			}
			if res1["keyPrefix"] != cfg1.Token[:8] || res1["label"] != "n1" {
				t.Fatalf("unexpected label/prefix in JSON: %s", stdout1)
			}
			if got, _ := res1["file"].(string); got != outPath {
				t.Fatalf("reported file=%q want %q", got, outPath)
			}
			if len(cfg1.URLs) != 1 || cfg1.URLs[0] != hub.url || cfg1.CACert != hub.caPEM {
				t.Fatalf("generated config lost hub URL/CA: %+v", cfg1)
			}

			// Second run: human-readable output, overwriting the same file atomically.
			args2 := append(append([]string(nil), base...), "--text")
			stdout2, stderr2, code2 := runCLI(t, work, env, "", args2...)
			if code2 != exitOK {
				t.Fatalf("second generate exit=%d want 0\nstdout=%s\nstderr=%s", code2, stdout2, stderr2)
			}
			cfg2 := n1ReadLykodConfig(t, outPath)
			if cfg2.Token == cfg1.Token {
				t.Fatal("two consecutive generate runs produced the same agent key")
			}
			if cfg2.Token == tc.ctrl {
				t.Fatal("second generated node key equals the controller credential")
			}
			if !strings.Contains(stdout2, "[ok]") || !strings.Contains(stdout2, cfg2.Token[:8]+"...") {
				t.Fatalf("text output missing label/prefix: %s", stdout2)
			}

			conns, addKeys, revokes, execs, headers, roles := hub.snapshot()
			if conns != 2 {
				t.Fatalf("hub saw %d control connections, want 2", conns)
			}
			if len(addKeys) != 2 {
				t.Fatalf("hub saw %d addkey registrations, want 2", len(addKeys))
			}
			if addKeys[0].Key != cfg1.Token || addKeys[1].Key != cfg2.Token {
				t.Fatal("registered agent keys differ from the generated config tokens")
			}
			if addKeys[0].Label != "n1" || addKeys[1].Label != "n1" {
				t.Fatalf("unexpected registered labels: %+v", addKeys)
			}
			if len(revokes) != 0 || len(execs) != 0 {
				t.Fatalf("unexpected extra hub operations: revokes=%v execs=%v", revokes, execs)
			}
			for i, h := range headers {
				if !n1VerifyCtrlToken(h, tc.ctrl) {
					t.Errorf("control connection %d did not authenticate with the configured controller credential", i)
				}
				if roles[i] != "ctrl" {
					t.Errorf("control connection %d role=%q want ctrl", i, roles[i])
				}
			}

			// No full key may appear in stdout, stderr, JSON or the audit log.
			auditRaw, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			for where, text := range map[string]string{
				"stdout#1": stdout1, "stderr#1": stderr1, "stdout#2": stdout2, "stderr#2": stderr2,
				"audit": string(auditRaw),
			} {
				n1AssertNoSecret(t, where, text, cfg1.Token, cfg2.Token, tc.ctrl)
			}
			entries := n1ReadAuditEntries(t, auditPath)
			if len(entries) != 2 {
				t.Fatalf("audit entries=%d want 2", len(entries))
			}
			for _, e := range entries {
				if e.Action != "generate" || e.Target != "n1" || !e.OK || e.ExitCode != exitOK || e.Decision != "auto_allow" {
					t.Errorf("unexpected audit entry: %+v", e)
				}
			}

			if runtime.GOOS != "windows" {
				if fi, err := os.Stat(outPath); err != nil || fi.Mode().Perm() != 0o600 {
					t.Errorf("config permissions: info=%v err=%v want 0600", fi, err)
				}
			}
			n1AssertNoTempArtifacts(t, dir)
		})
	}
}

func TestN1GenerateChecksOutputBeforeRegistering(t *testing.T) {
	hub := newN1Hub(t, nil, false)
	ctrl := n1HexKey(0x44)
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "config-as-directory")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	env := n1BaseEnv(t, home)
	args := []string{"--json", "--url", hub.url, "--tok", ctrl, "--ca-cert", hub.caPEM,
		"generate", "--label", "resid", "-o", outDir, "--audit-log", auditPath}
	stdout, stderr, code := runCLI(t, dir, env, "", args...)
	if code != exitFailed {
		t.Fatalf("generate exit=%d want %d\nstdout=%s\nstderr=%s", code, exitFailed, stdout, stderr)
	}
	res := decodeJSONObject(t, stdout)
	if res["ok"] != false || res["errorCode"] != "failed" {
		t.Fatalf("unexpected JSON failure: %s", stdout)
	}
	if reg, _ := res["registered"].(bool); reg {
		t.Fatalf("pre-registration output failure must not report a registration: %s", stdout)
	}
	if msg, _ := res["error"].(string); !strings.Contains(strings.ToLower(msg), "directory") {
		t.Fatalf("error should identify the invalid output directory: %s", stdout)
	}
	conns, addKeys, revokes, execs, _, _ := hub.snapshot()
	if conns != 0 || len(addKeys) != 0 || len(revokes) != 0 || len(execs) != 0 {
		t.Fatalf("invalid output path must be rejected before dialing/registering: conns=%d addKeys=%d revokes=%d execs=%d",
			conns, len(addKeys), len(revokes), len(execs))
	}
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Fatalf("pre-dial failure wrote an audit file: %v", err)
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
		t.Fatalf("output directory contents changed: %q err=%v", string(b), err)
	}
	n1AssertNoSecret(t, "stdout", stdout, ctrl)
	n1AssertNoSecret(t, "stderr", stderr, ctrl)
	n1AssertNoTempArtifacts(t, dir)
}

// ---------- A1: --dry-run is only accepted by exec/run (and local gate-check) ----------

func TestN1DryRunUnsupportedCommandsRejectedBeforeSideEffects(t *testing.T) {
	hub := newN1Hub(t, nil, false)
	ctrl := n1HexKey(0x55)

	type tc struct {
		name     string
		args     func(outPath string) []string
		dryFirst bool
	}
	cases := []tc{
		{name: "nodes", args: func(string) []string { return []string{"nodes"} }},
		{name: "list alias", args: func(string) []string { return []string{"list"} }, dryFirst: true},
		{name: "agents", args: func(string) []string { return []string{"agents"} }},
		{name: "status", args: func(string) []string { return []string{"status"} }, dryFirst: true},
		{name: "jobs", args: func(string) []string { return []string{"jobs"} }},
		{name: "joblog", args: func(string) []string { return []string{"joblog", "j1"} }, dryFirst: true},
		{name: "log alias", args: func(string) []string { return []string{"log", "j1"} }},
		{name: "jobkill", args: func(string) []string { return []string{"jobkill", "j1"} }, dryFirst: true},
		{name: "ping", args: func(string) []string { return []string{"ping"} }},
		{name: "sysinfo", args: func(string) []string { return []string{"sysinfo"} }, dryFirst: true},
		{name: "screenshot", args: func(string) []string { return []string{"screenshot"} }},
		{name: "p2p-diag", args: func(string) []string { return []string{"p2p-diag"} }, dryFirst: true},
		{name: "watch", args: func(string) []string { return []string{"watch"} }},
		{name: "wait", args: func(string) []string { return []string{"wait"} }, dryFirst: true},
		{name: "get", args: func(string) []string { return []string{"get", "remote.txt", "local.txt"} }},
		{name: "download alias", args: func(string) []string { return []string{"download", "remote.txt"} }, dryFirst: true},
		{name: "put", args: func(string) []string { return []string{"put", "local.txt", "remote.txt"} }},
		{name: "upload alias", args: func(string) []string { return []string{"upload", "local.txt", "remote.txt"} }, dryFirst: true},
		{name: "ls", args: func(string) []string { return []string{"ls", "."} }},
		{name: "dir alias", args: func(string) []string { return []string{"dir", "."} }, dryFirst: true},
		{name: "stat", args: func(string) []string { return []string{"stat", "x"} }},
		{name: "pf", args: func(string) []string { return []string{"pf", "-L", "18080:127.0.0.1:80"} }},
		{name: "vnc", args: func(string) []string { return []string{"vnc"} }, dryFirst: true},
		{name: "clip get", args: func(string) []string { return []string{"clip", "get"} }},
		{name: "clip set", args: func(string) []string { return []string{"clip", "set", "text"} }, dryFirst: true},
		{name: "elevate", args: func(string) []string { return []string{"elevate"} }},
		{name: "update", args: func(string) []string { return []string{"update", "lykod.exe"} }, dryFirst: true},
		{name: "stop", args: func(string) []string { return []string{"stop"} }},
		{name: "bye alias", args: func(string) []string { return []string{"bye"} }, dryFirst: true},
		{name: "keys", args: func(string) []string { return []string{"keys"} }},
		{name: "revoke", args: func(string) []string { return []string{"revoke", "node"} }, dryFirst: true},
		{name: "generate", args: func(outPath string) []string {
			return []string{"generate", "--label", "g1", "-o", outPath}
		}},
		{name: "gen alias", args: func(outPath string) []string {
			return []string{"gen", "--label", "g2", "-o", outPath}
		}, dryFirst: true},
		{name: "help command", args: func(string) []string { return []string{"help"} }},
		{name: "help flag", args: func(string) []string { return []string{"--help"} }, dryFirst: true},
		{name: "interactive repl", args: func(string) []string { return nil }, dryFirst: true},
		{name: "unknown command", args: func(string) []string { return []string{"frobnicate"} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			work := filepath.Join(dir, "work")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			auditPath := filepath.Join(dir, "audit.jsonl")
			outPath := filepath.Join(dir, "should-not-exist.json")
			sentinel := filepath.Join(dir, "sentinel.txt")
			if err := os.WriteFile(sentinel, []byte("unchanged"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := n1BaseEnv(t, home)
			before := hub.connCount()

			args := []string{"--json", "--url", hub.url, "--tok", ctrl, "--ca-cert", hub.caPEM, "--audit-log", auditPath}
			if tc.dryFirst {
				args = append(args, "--dry-run")
			}
			args = append(args, tc.args(outPath)...)
			if !tc.dryFirst {
				args = append(args, "--dry-run")
			}
			stdout, stderr, code := runCLI(t, work, env, "", args...)
			if code != exitUsage {
				t.Fatalf("exit=%d want %d for args %v\nstdout=%s\nstderr=%s", code, exitUsage, args, stdout, stderr)
			}
			res := decodeJSONObject(t, stdout)
			if res["schema"] != jsonSchemaVersion || res["ok"] != false || res["errorCode"] != "usage" {
				t.Fatalf("unexpected usage-error JSON: %s", stdout)
			}
			if msg, _ := res["error"].(string); !strings.Contains(msg, "--dry-run") {
				t.Fatalf("error should explain unsupported --dry-run: %s", stdout)
			}
			conns, addKeys, revokes, execs, headers, roles := hub.snapshot()
			if conns != before || len(addKeys) != 0 || len(revokes) != 0 || len(execs) != 0 || len(headers) != 0 || len(roles) != 0 {
				t.Fatalf("unsupported --dry-run caused hub traffic: conns=%d (before %d) addKeys=%d revokes=%d execs=%d",
					conns, before, len(addKeys), len(revokes), len(execs))
			}
			if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
				t.Fatalf("unsupported --dry-run wrote an audit log: %v", err)
			}
			if _, err := os.Stat(outPath); !os.IsNotExist(err) {
				t.Fatalf("unsupported --dry-run created the output file: %v", err)
			}
			if b, err := os.ReadFile(sentinel); err != nil || string(b) != "unchanged" {
				t.Fatalf("sentinel changed: %q err=%v", string(b), err)
			}
			if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
				t.Fatalf("working directory was modified: entries=%v err=%v", entries, err)
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Fatalf("home directory was modified: entries=%v err=%v", entries, err)
			}
			n1AssertNoSecret(t, "stdout", stdout, ctrl)
			n1AssertNoSecret(t, "stderr", stderr, ctrl)
		})
	}
}

type n1CLIResult struct {
	stdout string
	stderr string
	code   int
}

func TestN1DryRunExecSemanticsPreserved(t *testing.T) {
	hub := newN1Hub(t, []wa.AgentInfo{{ID: "n1"}}, true)
	ctrl := n1HexKey(0x66)

	run := func(t *testing.T, args []string, stdin string, withHub bool) (n1CLIResult, string, []string) {
		t.Helper()
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		work := filepath.Join(dir, "work")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1BaseEnv(t, home)
		if withHub {
			args = append([]string{"--url", hub.url, "--tok", ctrl, "--ca-cert", hub.caPEM, "--audit-log", auditPath}, args...)
		}
		stdout, stderr, code := runCLI(t, work, env, stdin, args...)
		return n1CLIResult{stdout: stdout, stderr: stderr, code: code}, auditPath, env
	}

	t.Run("exec dry-run tier1 confirm", func(t *testing.T) {
		before := hub.connCount()
		res, auditPath, _ := run(t, []string{"--json", "exec", "--dry-run", "echo hi && echo bye"}, "", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["schema"] != jsonSchemaVersion || m["ok"] != true || m["dryRun"] != true {
			t.Fatalf("unexpected dry-run JSON: %s", res.stdout)
		}
		if g := jsonGate(t, m); g["tier"] != tierConfirm {
			t.Fatalf("tier=%v want confirm: %s", g["tier"], res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("exec --dry-run dialed the hub")
		}
		if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
			t.Fatalf("exec --dry-run should not write audit as if executed: %v", err)
		}
	})

	t.Run("run alias dry-run", func(t *testing.T) {
		before := hub.connCount()
		res, _, _ := run(t, []string{"--json", "run", "--dry-run", "echo hi && echo bye"}, "", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != true || m["dryRun"] != true || jsonGate(t, m)["tier"] != tierConfirm {
			t.Fatalf("unexpected run alias dry-run JSON: %s", res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("run --dry-run dialed the hub")
		}
	})

	t.Run("dry-run flag before command", func(t *testing.T) {
		before := hub.connCount()
		res, _, _ := run(t, []string{"--json", "--dry-run", "exec", "echo hi && echo bye"}, "", true)
		if res.code != exitOK || decodeJSONObject(t, res.stdout)["dryRun"] != true {
			t.Fatalf("unexpected result: code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		if hub.connCount() != before {
			t.Fatal("leading --dry-run dialed the hub")
		}
	})

	t.Run("dry-run with yes still does not execute", func(t *testing.T) {
		before := hub.connCount()
		res, auditPath, _ := run(t, []string{"--json", "exec", "--yes", "--dry-run", "echo hi && echo bye"}, "", true)
		if res.code != exitOK || decodeJSONObject(t, res.stdout)["dryRun"] != true {
			t.Fatalf("unexpected result: code=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
		}
		if hub.connCount() != before {
			t.Fatal("exec --yes --dry-run dialed the hub")
		}
		if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
			t.Fatalf("dry-run wrote audit: %v", err)
		}
	})

	for _, tc := range []struct {
		name, input string
		args        []string
		code        int
		tier, want  string
	}{
		{"stdin too long", strings.Repeat(" ", 1<<20-6) + "whoamiX", []string{"gate-check", "--stdin"}, exitUsage, "", ""},
		{"stdin too long real", strings.Repeat(" ", 1<<20-6) + "whoamiX", []string{"exec", "--stdin"}, exitUsage, "", ""},
		{"stdin mixed", "whoami", []string{"exec", "--dry-run", "--stdin", "hostname"}, exitUsage, "", ""},
		{"stdin invalid UTF-8", "whoami\xff", []string{"gate-check", "--stdin"}, exitUsage, "", ""},
		{"stdin NUL", "whoami\x00", []string{"run", "--dry-run", "--stdin"}, exitUsage, "", ""},
		{"stdin quotes", "\ufeff  echo {\"text\":\"你好 'A B'\"}\r\n  echo $value  \r\n", []string{"gate-check", "--stdin"}, exitOK, tierConfirm, "  echo {\"text\":\"你好 'A B'\"}\r\n  echo $value  "},
		{"stdin LF", "echo \"a b\"\n  echo '中文'\n", []string{"exec", "--dry-run", "--stdin"}, exitOK, tierConfirm, "echo \"a b\"\n  echo '中文'"},
		{"stdin secret", "whoami\necho --password \"TestSecret 4711\"\n", []string{"run", "--dry-run", "--stdin"}, exitOK, tierConfirm, ""},
		{"stdin denied", "whoami\nrm -rf /\n", []string{"exec", "--dry-run", "--stdin", "--yes"}, exitDenied, tierDeny, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := hub.connCount()
			res, audit, _ := run(t, append([]string{"--json"}, tc.args...), tc.input, true)
			if hub.connCount() != before {
				t.Error("unexpected hub connection")
			}
			if _, err := os.Stat(audit); !os.IsNotExist(err) {
				t.Errorf("unexpected audit file: %v", err)
			}
			n1AssertNoSecret(t, "output", res.stdout+res.stderr, "TestSecret", "4711")
			if res.code != tc.code {
				t.Fatalf("exit=%d, want %d", res.code, tc.code)
			}
			m := decodeJSONObject(t, res.stdout)
			if tc.tier != "" {
				g := jsonGate(t, m)
				if g["tier"] != tc.tier || tc.want != "" && g["cmd"] != tc.want {
					t.Errorf("unexpected gate: %v", g)
				}
			} else if m["ok"] != false || m["gate"] != nil {
				t.Error("invalid input reached gate")
			}
		})
	}

	t.Run("dry-run stdin command", func(t *testing.T) {
		before := hub.connCount()
		res, _, _ := run(t, []string{"--json", "exec", "--dry-run", "--stdin"}, "echo hi && echo bye\n", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["dryRun"] != true || jsonGate(t, m)["tier"] != tierConfirm {
			t.Fatalf("unexpected stdin dry-run JSON: %s", res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("stdin dry-run dialed the hub")
		}
	})

	t.Run("dry-run text output", func(t *testing.T) {
		res, _, _ := run(t, []string{"--text", "exec", "--dry-run", "echo hi && echo bye"}, "", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stdout, "[dry-run]") || !strings.Contains(res.stdout, "tier=confirm") {
			t.Fatalf("unexpected text dry-run output: %q", res.stdout)
		}
	})

	t.Run("dry-run tier2 deny", func(t *testing.T) {
		before := hub.connCount()
		res, _, _ := run(t, []string{"--json", "exec", "--dry-run", "format c:"}, "", true)
		if res.code != exitDenied {
			t.Fatalf("exit=%d want %d\nstdout=%s\nstderr=%s", res.code, exitDenied, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != false || m["dryRun"] != true || jsonGate(t, m)["tier"] != tierDeny {
			t.Fatalf("unexpected tier2 dry-run JSON: %s", res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("denied dry-run dialed the hub")
		}
	})

	t.Run("gate-check accepts dry-run", func(t *testing.T) {
		before := hub.connCount()
		res, _, _ := run(t, []string{"--json", "gate-check", "--dry-run", "echo hi && echo bye"}, "", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != true || jsonGate(t, m)["tier"] != tierConfirm {
			t.Fatalf("unexpected gate-check JSON: %s", res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("gate-check dialed the hub")
		}
	})

	t.Run("gate-check deny", func(t *testing.T) {
		res, _, _ := run(t, []string{"--json", "gate-check", "--dry-run", "format c:"}, "", true)
		if res.code != exitDenied {
			t.Fatalf("exit=%d want %d\nstdout=%s\nstderr=%s", res.code, exitDenied, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != false || jsonGate(t, m)["tier"] != tierDeny {
			t.Fatalf("unexpected gate-check deny JSON: %s", res.stdout)
		}
	})

	t.Run("dry-run works offline without hub URL", func(t *testing.T) {
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		env := n1BaseEnv(t, home)
		stdout, stderr, code := runCLI(t, dir, env, "", "--json", "--dry-run", "exec", "echo hi && echo bye")
		if code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", code, stdout, stderr)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != true || m["dryRun"] != true || jsonGate(t, m)["tier"] != tierConfirm {
			t.Fatalf("unexpected offline dry-run JSON: %s", stdout)
		}
	})

	t.Run("real non-interactive tier1 stays confirm_required exit 5", func(t *testing.T) {
		before := hub.connCount()
		res, auditPath, _ := run(t, []string{"--json", "exec", "echo hi && echo bye"}, "", true)
		if res.code != exitDenied {
			t.Fatalf("exit=%d want %d\nstdout=%s\nstderr=%s", res.code, exitDenied, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != false || m["errorCode"] != "confirm_required" || jsonGate(t, m)["tier"] != tierConfirm {
			t.Fatalf("unexpected unconfirmed exec JSON: %s", res.stdout)
		}
		if msg, _ := m["error"].(string); !strings.Contains(msg, "confirmation") {
			t.Fatalf("error should require confirmation: %s", res.stdout)
		}
		if hub.connCount() != before {
			t.Fatal("unconfirmed real exec dialed the hub before completing the gate")
		}
		entries := n1ReadAuditEntries(t, auditPath)
		if len(entries) != 1 || entries[0].Decision != "confirm_required" || entries[0].GateTier != tierConfirm || entries[0].OK {
			t.Fatalf("unexpected confirmation audit: %+v", entries)
		}
	})

	t.Run("real execution with yes still runs on the hub", func(t *testing.T) {
		before := hub.connCount()
		res, auditPath, _ := run(t, []string{"--json", "exec", "--yes", "-a", "n1", "echo hi && echo bye"}, "", true)
		if res.code != exitOK {
			t.Fatalf("exit=%d want 0\nstdout=%s\nstderr=%s", res.code, res.stdout, res.stderr)
		}
		m := decodeJSONObject(t, res.stdout)
		if m["ok"] != true || m["agent"] != "n1" {
			t.Fatalf("unexpected real exec JSON: %s", res.stdout)
		}
		if hub.connCount() != before+1 {
			t.Fatalf("real exec connections=%d want %d", hub.connCount(), before+1)
		}
		_, _, _, execs, _, _ := hub.snapshot()
		if len(execs) != 1 || execs[0] != "echo hi && echo bye" {
			t.Fatalf("hub received execs=%v", execs)
		}
		entries := n1ReadAuditEntries(t, auditPath)
		if len(entries) != 1 || entries[0].Decision != "flag_yes" || entries[0].Action != "exec" || !entries[0].OK {
			t.Fatalf("unexpected exec audit: %+v", entries)
		}
	})
}

func TestN1UsageClarifiesDryRunScope(t *testing.T) {
	for _, want := range []string{"--dry-run", "exec/run", "gate-check", "用法错误 2"} {
		if !strings.Contains(usageText, want) {
			t.Errorf("usageText must clarify --dry-run scope; missing %q", want)
		}
	}
}

// ---------- S1: residual registration, atomic write seams (red before implementation) ----------

// runGenerateInProcess exercises runGenerate with the real TLS mock hub while
// capturing stdout/stderr and restoring process globals.
func runGenerateInProcess(t *testing.T, args []string) (stdout, stderr string, code int) {
	t.Helper()
	o := newOptions()
	cmd, _, err := parseArgs(args, o)
	if err != nil || cmd != "generate" {
		t.Fatalf("parseArgs(%v): cmd=%q err=%v", args, cmd, err)
	}
	if err := applyConfigAndEnv(o); err != nil {
		t.Fatalf("applyConfigAndEnv: %v", err)
	}
	jsonOut := o.json || (!o.text && !isTTY())

	oldAudit := activeAudit
	activeAudit = newClientAuditLogger(o.auditLog)
	defer func() { activeAudit = oldAudit }()

	oldOut, oldErr := os.Stdout, os.Stderr
	outF, err := os.CreateTemp(t.TempDir(), "gen-stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	errF, err := os.CreateTemp(t.TempDir(), "gen-stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outF, errF
	defer func() {
		os.Stdout, os.Stderr = oldOut, oldErr
	}()

	code = runGenerate(o, jsonOut)
	os.Stdout, os.Stderr = oldOut, oldErr
	if err := outF.Close(); err != nil {
		t.Fatal(err)
	}
	if err := errF.Close(); err != nil {
		t.Fatal(err)
	}
	outB, err := os.ReadFile(outF.Name())
	if err != nil {
		t.Fatal(err)
	}
	errB, err := os.ReadFile(errF.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(outB), string(errB), code
}

func TestN1GenerateResidualRegistrationOnWriteFailure(t *testing.T) {
	ctrl := n1HexKey(0x77)
	modes := []struct {
		name     string
		jsonMode bool
	}{
		{name: "json", jsonMode: true},
		{name: "text", jsonMode: false},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			hub := newN1Hub(t, nil, false)
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("LYKO_CONFIG", filepath.Join(home, "absent-config.json"))
			t.Setenv("LYKO_NO_PROMPT", "1")
			t.Setenv("LYKO_INSECURE", "")
			t.Setenv("LYKO_TOKEN", "")
			t.Setenv("LYKO_URL", "")
			t.Setenv("LYKO_CA_CERT", "")
			t.Setenv("LYKO_AUDIT_LOG", "")

			outPath := filepath.Join(dir, "lykod-existing.json")
			auditPath := filepath.Join(dir, "audit.jsonl")
			oldContent := []byte("{\"old\":\"config\",\"marker\":\"keep-me\"}\n")
			if err := os.WriteFile(outPath, oldContent, 0o600); err != nil {
				t.Fatal(err)
			}

			oldHook := generateCommitConfig
			generateCommitConfig = func(path string, raw []byte) error {
				if path != outPath {
					t.Errorf("commit hook called with path=%q want %q", path, outPath)
				}
				return errors.New("injected write failure (disk full)")
			}
			defer func() { generateCommitConfig = oldHook }()

			args := []string{"--json", "--url", hub.url, "--tok", ctrl, "--ca-cert", hub.caPEM,
				"generate", "--label", "resid", "-o", outPath, "--audit-log", auditPath}
			if !mode.jsonMode {
				args[0] = "--text"
			}
			stdout, stderr, code := runGenerateInProcess(t, args)
			if code != exitFailed {
				t.Fatalf("generate exit=%d want %d\nstdout=%s\nstderr=%s", code, exitFailed, stdout, stderr)
			}

			conns, addKeys, revokes, _, _, _ := hub.snapshot()
			if conns != 1 || len(addKeys) != 1 {
				t.Fatalf("expected exactly one registration connection: conns=%d addKeys=%d", conns, len(addKeys))
			}
			if addKeys[0].Key == "" || addKeys[0].Key == ctrl {
				t.Fatal("node registration reused the controller credential")
			}
			fullKey := addKeys[0].Key
			prefix := fullKey[:8]
			if addKeys[0].Label != "resid" {
				t.Fatalf("registered label=%q want resid", addKeys[0].Label)
			}
			if len(revokes) != 0 {
				t.Fatalf("residual entry was auto-revoked with targets %v; must require manual recovery", revokes)
			}

			var combined string
			if mode.jsonMode {
				res := decodeJSONObject(t, stdout)
				if res["ok"] != false || res["errorCode"] != "failed" {
					t.Fatalf("unexpected failure JSON: %s", stdout)
				}
				if res["registered"] != true {
					t.Fatalf("failure JSON must report the residual registration: %s", stdout)
				}
				if res["label"] != "resid" || res["keyPrefix"] != prefix {
					t.Fatalf("failure JSON must locate residual by label/prefix: %s", stdout)
				}
				errText, _ := res["error"].(string)
				recovery, _ := res["recovery"].(string)
				if !strings.Contains(errText, "resid") || !strings.Contains(errText, prefix) || !strings.Contains(errText, "revoke") || !strings.Contains(errText, "disk full") {
					t.Fatalf("error text lacks residual/recovery details: %q", errText)
				}
				if !strings.Contains(recovery, "lyko keys") || !strings.Contains(recovery, "revoke") || !strings.Contains(recovery, "resid") {
					t.Fatalf("recovery text lacks manual steps: %q", recovery)
				}
				if stderr != "" {
					t.Errorf("JSON mode wrote stderr: %q", stderr)
				}
				combined = stdout + stderr
			} else {
				if stdout != "" {
					t.Errorf("text failure wrote stdout: %q", stdout)
				}
				for _, want := range []string{"generate failed:", "resid", prefix, "revoke", "disk full"} {
					if !strings.Contains(stderr, want) {
						t.Errorf("text failure stderr missing %q: %q", want, stderr)
					}
				}
				combined = stdout + stderr
			}

			n1AssertNoSecret(t, "stdout/stderr", combined, fullKey, ctrl)
			auditRaw, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			n1AssertNoSecret(t, "audit", string(auditRaw), fullKey, ctrl)
			entries := n1ReadAuditEntries(t, auditPath)
			if len(entries) != 1 {
				t.Fatalf("audit entries=%d want 1", len(entries))
			}
			e := entries[0]
			if e.Action != "generate" || e.Target != "resid" || e.OK || e.ExitCode != exitFailed || e.Decision != "error" || e.GateRule != "key-generate" {
				t.Fatalf("unexpected residual audit entry: %+v", e)
			}
			if !strings.Contains(e.Error, prefix) || !strings.Contains(e.Error, "revoke") {
				t.Fatalf("residual audit error lacks recovery context: %q", e.Error)
			}

			if b, err := os.ReadFile(outPath); err != nil || !bytes.Equal(b, oldContent) {
				t.Fatalf("old config was modified on failed write: %q err=%v", string(b), err)
			}
			n1AssertNoTempArtifacts(t, dir)
		})
	}
}

func TestN1WriteConfigAtomicProtectsExistingFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "lykod-node.json")
	oldContent := []byte("old config\n")
	if err := os.WriteFile(target, oldContent, 0o600); err != nil {
		t.Fatal(err)
	}
	newContent := []byte("new config\n")
	if err := writeConfigAtomic(target, newContent); err != nil {
		t.Fatalf("writeConfigAtomic over existing file: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || !bytes.Equal(b, newContent) {
		t.Fatalf("atomic replace content=%q err=%v", string(b), err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("atomic replace permissions: info=%v err=%v want 0600", fi, err)
		}
	}
	n1AssertNoTempArtifacts(t, dir)

	// A rename onto a directory fails after staging; the temp file is removed
	// and nothing in the target directory is touched.
	asDir := filepath.Join(dir, "target-dir")
	if err := os.MkdirAll(asDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(asDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigAtomic(asDir, newContent); err == nil {
		t.Fatal("writeConfigAtomic onto an existing directory unexpectedly succeeded")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
		t.Fatalf("target directory changed after failed atomic replace: %q err=%v", string(b), err)
	}
	n1AssertNoTempArtifacts(t, dir)

	if err := validateConfigOutput(asDir); err == nil {
		t.Error("validateConfigOutput must reject an existing directory target")
	}
	fresh := filepath.Join(dir, "fresh", "lykod-node.json")
	if err := validateConfigOutput(fresh); err != nil {
		t.Errorf("validateConfigOutput must accept a writable new output path: %v", err)
	}
	n1AssertNoTempArtifacts(t, dir)
}

// ---------- audit follow-up: node auth separation, unknown registration, local default filename ----------

func TestN1ParseArgsSeparatesControlAndNodeAuth(t *testing.T) {
	o := newOptions()
	cmd, _, err := parseArgs([]string{"generate", "--user", "cu", "--pass", "cp", "--node-user=nu", "--node-pass", "np", "--label", "lab"}, o)
	if err != nil || cmd != "generate" {
		t.Fatalf("parseArgs: cmd=%q err=%v", cmd, err)
	}
	if o.user != "cu" || o.pass != "cp" {
		t.Fatalf("control auth fields = (%q,%q) want (cu,cp)", o.user, o.pass)
	}
	if o.nodeUser != "nu" || o.nodePass != "np" {
		t.Fatalf("node auth fields = (%q,%q) want (nu,np)", o.nodeUser, o.nodePass)
	}
	if o.label != "lab" || !o.configSet {
		t.Fatalf("label/configSet lost: label=%q configSet=%v", o.label, o.configSet)
	}

	o2 := newOptions()
	cmd2, _, err := parseArgs([]string{"--node-user", "n2", "--node-pass=p2", "generate"}, o2)
	if err != nil || cmd2 != "generate" {
		t.Fatalf("parseArgs leading flags: cmd=%q err=%v", cmd2, err)
	}
	if o2.nodeUser != "n2" || o2.nodePass != "p2" || o2.user != "" || o2.pass != "" {
		t.Fatalf("unexpected leading node-auth split: %+v", o2)
	}
}

func TestN1UsageDocumentsNodeAuthFlags(t *testing.T) {
	for _, want := range []string{"--node-user", "--node-pass", "不继承控制端"} {
		if !strings.Contains(usageText, want) {
			t.Errorf("usageText must document independent node auth; missing %q", want)
		}
	}
}

func TestN1GenerateNeverWritesControlBasicToNodeConfig(t *testing.T) {
	const (
		ctrlUser = "ctrl-user-9f3c"
		ctrlPass = "ctrl-pass-7a2e"
		nodeUser = "node-user-4b8d"
		nodePass = "node-pass-6c1f"
	)
	cases := []struct {
		name      string
		source    string
		nodeFlags bool
		wantUser  string
		wantPass  string
	}{
		{name: "cli control no node auth", source: "cli", wantUser: "", wantPass: ""},
		{name: "env control no node auth", source: "env", wantUser: "", wantPass: ""},
		{name: "config control no node auth", source: "config", wantUser: "", wantPass: ""},
		{name: "cli control independent node auth", source: "cli", nodeFlags: true, wantUser: nodeUser, wantPass: nodePass},
		{name: "env control independent node auth", source: "env", nodeFlags: true, wantUser: nodeUser, wantPass: nodePass},
		{name: "config control independent node auth", source: "config", nodeFlags: true, wantUser: nodeUser, wantPass: nodePass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hub := newN1Hub(t, nil, false)
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			work := filepath.Join(dir, "work")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			outPath := filepath.Join(dir, "lykod-n1.json")
			auditPath := filepath.Join(dir, "audit.jsonl")
			env := n1BaseEnv(t, home)
			ctrlTok := n1HexKey(0x88)
			args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM, "--audit-log", auditPath}
			switch tc.source {
			case "cli":
				args = append(args, "--user", ctrlUser, "--pass", ctrlPass)
			case "env":
				env = append(env, "LYKO_USER="+ctrlUser, "LYKO_PASS="+ctrlPass)
			case "config":
				cfgPath := filepath.Join(dir, "client.json")
				raw, err := json.Marshal(clientFileConfig{User: ctrlUser, Pass: ctrlPass})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--config", cfgPath)
			}
			if tc.nodeFlags {
				args = append(args, "--node-user", nodeUser, "--node-pass", nodePass)
			}
			args = append(args, "generate", "--label", "n1", "-o", outPath)

			stdout, stderr, code := runCLI(t, work, env, "", args...)
			if code != exitOK {
				t.Fatalf("generate exit=%d want 0\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			res := decodeJSONObject(t, stdout)
			if res["ok"] != true || res["schema"] != jsonSchemaVersion {
				t.Fatalf("unexpected generate JSON: %s", stdout)
			}
			cfgRaw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read node config: %v", err)
			}
			cfg := n1ReadLykodConfig(t, outPath)
			if cfg.User != tc.wantUser || cfg.Pass != tc.wantPass {
				t.Fatalf("node config user/pass=(%q,%q) want (%q,%q)", cfg.User, cfg.Pass, tc.wantUser, tc.wantPass)
			}
			if len(cfg.Token) != 64 || cfg.Token == ctrlTok {
				t.Fatalf("node config token not independent: len=%d equalsCtrl=%v", len(cfg.Token), cfg.Token == ctrlTok)
			}
			if strings.Contains(string(cfgRaw), ctrlUser) || strings.Contains(string(cfgRaw), ctrlPass) {
				t.Fatalf("node config contains the controller Basic credential: %s", string(cfgRaw))
			}
			if tc.nodeFlags {
				if !strings.Contains(string(cfgRaw), nodeUser) || !strings.Contains(string(cfgRaw), nodePass) {
					t.Fatalf("independent node auth was not written to the node config: %s", string(cfgRaw))
				}
			}
			auditRaw, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			for where, text := range map[string]string{
				"stdout": stdout, "stderr": stderr, "audit": string(auditRaw),
			} {
				for _, secret := range []string{ctrlUser, ctrlPass, nodeUser, nodePass} {
					if strings.Contains(text, secret) {
						t.Errorf("%s leaked auth material %q", where, secret)
					}
				}
			}
			entries := n1ReadAuditEntries(t, auditPath)
			if len(entries) != 1 || entries[0].Action != "generate" || entries[0].Target != "n1" || !entries[0].OK {
				t.Fatalf("unexpected generate audit entries: %+v", entries)
			}

			conns, addKeys, revokes, _, _, _ := hub.snapshot()
			if conns != 1 || len(addKeys) != 1 || len(revokes) != 0 {
				t.Fatalf("unexpected hub traffic: conns=%d addKeys=%d revokes=%d", conns, len(addKeys), len(revokes))
			}
			if addKeys[0].Key != cfg.Token || addKeys[0].Label != "n1" {
				t.Fatalf("registration mismatch: %+v token=%q", addKeys[0], cfg.Token)
			}
			for _, field := range []string{addKeys[0].Key, addKeys[0].Label, addKeys[0].Agent} {
				for _, secret := range []string{ctrlUser, ctrlPass, nodeUser, nodePass} {
					if strings.Contains(field, secret) {
						t.Errorf("addkey payload leaked auth material %q", secret)
					}
				}
			}
			auths := hub.authBasics()
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte(ctrlUser+":"+ctrlPass))
			if len(auths) != 1 || auths[0] != want {
				t.Fatalf("control dial Authorization=%v want %q", auths, want)
			}
			if runtime.GOOS != "windows" {
				if fi, err := os.Stat(outPath); err != nil || fi.Mode().Perm() != 0o600 {
					t.Errorf("node config permissions: info=%v err=%v want 0600", fi, err)
				}
			}
		})
	}
}

func TestN1GenerateDefaultFilenameIgnoresHubLabelTraversal(t *testing.T) {
	hubLabels := []string{"../../evil", "/../../evil", "..\\..\\evil", "sub/evil", "node with space"}
	for i, hubLabel := range hubLabels {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			hub := newN1Hub(t, nil, false)
			hub.setReturnLabel(hubLabel)
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			work := filepath.Join(dir, "work")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			auditPath := filepath.Join(dir, "audit.jsonl")
			ctrlTok := n1HexKey(0x99)
			env := n1BaseEnv(t, home)
			args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM,
				"--audit-log", auditPath, "generate", "--label", "safe"}
			stdout, stderr, code := runCLI(t, work, env, "", args...)
			if code != exitOK {
				t.Fatalf("generate with malicious hub label %q exit=%d want 0\nstdout=%s\nstderr=%s", hubLabel, code, stdout, stderr)
			}
			res := decodeJSONObject(t, stdout)
			wantPath := filepath.Join(work, "lykod-safe.json")
			if res["ok"] != true || res["file"] != wantPath {
				t.Fatalf("default output must use the local label: json=%s wantFile=%q", stdout, wantPath)
			}
			if res["label"] != hubLabel {
				t.Fatalf("hub-returned label should still be reported for revocation: got %v want %q", res["label"], hubLabel)
			}
			cfg := n1ReadLykodConfig(t, wantPath)
			_, addKeys, revokes, _, _, _ := hub.snapshot()
			if len(addKeys) != 1 || addKeys[0].Key != cfg.Token || len(revokes) != 0 {
				t.Fatalf("registration mismatch or unexpected revoke: addKeys=%d revokes=%d", len(addKeys), len(revokes))
			}
			entries, err := os.ReadDir(work)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "lykod-safe.json" {
				t.Fatalf("unexpected files in working directory: %v", entries)
			}
			for _, escape := range []string{
				filepath.Join(dir, "evil.json"),
				filepath.Join(work, "evil.json"),
				filepath.Join(work, "..", "evil.json"),
				filepath.Join(work, "lykod-sub"),
			} {
				if _, err := os.Stat(escape); !os.IsNotExist(err) {
					t.Errorf("hub label %q produced path outside the local default name: %s (err=%v)", hubLabel, escape, err)
				}
			}
			if runtime.GOOS != "windows" {
				if fi, err := os.Stat(wantPath); err != nil || fi.Mode().Perm() != 0o600 {
					t.Errorf("default output permissions: info=%v err=%v want 0600", fi, err)
				}
			}
			n1AssertNoTempArtifacts(t, work)
		})
	}
}

func TestN1GenerateDefaultFilenameSanitizesLocalLabel(t *testing.T) {
	cases := map[string]string{
		"../../evil":  "lykod-evil.json",
		"../evil":     "lykod-evil.json",
		"/../../evil": "lykod-evil.json",
		`..\..\evil`:  "lykod-evil.json",
		"sub/evil":    "lykod-subevil.json",
		"node 1":      "lykod-node_1.json",
		"":            "lykod-node.json",
		"a/b\\c:d":    "lykod-abcd.json",
		"....":        "lykod-node.json",
	}
	for label, want := range cases {
		if got := generateConfigFilename(label); got != want {
			t.Errorf("generateConfigFilename(%q)=%q want %q", label, got, want)
		}
	}
	for _, bad := range []string{"../../evil", "/../../evil", `..\..\evil`, "sub/evil"} {
		got := generateConfigFilename(bad)
		if filepath.Base(got) != got || strings.ContainsAny(got, `/\`) {
			t.Errorf("unsafe default filename for label %q: %q", bad, got)
		}
	}
}

func n1IsolateGenerateEnv(t *testing.T, home string) {
	t.Helper()
	for k, v := range map[string]string{
		"HOME":           home,
		"USERPROFILE":    home,
		"LYKO_CONFIG":    filepath.Join(home, "absent-config.json"),
		"LYKO_NO_PROMPT": "1",
		"LYKO_INSECURE":  "",
		"LYKO_TOKEN":     "",
		"LYKO_URL":       "",
		"LYKO_CA_CERT":   "",
		"LYKO_AUDIT_LOG": "",
		"LYKO_USER":      "",
		"LYKO_PASS":      "",
		"LYKO_NODE_USER": "",
		"LYKO_NODE_PASS": "",
	} {
		t.Setenv(k, v)
	}
}

func TestN1SendGenerateAddKeyNotSentWithNilConn(t *testing.T) {
	c := &ctl{}
	state, err := sendGenerateAddKey(c, &wa.Msg{T: "addkey", ID: "gk-1", D: n1HexKey(0xaa), Msg: "x"})
	if state != genSendDefinitelyNotSent || err == nil {
		t.Fatalf("nil connection send state=%v err=%v want definitely-not-sent error", state, err)
	}
}

func TestN1GenerateUnknownRegistrationReportsResidual(t *testing.T) {
	ctrlTok := n1HexKey(0xab)

	t.Run("wait timeout after addkey received", func(t *testing.T) {
		hub := newN1Hub(t, nil, false)
		hub.setNoAddKeyReply(true)
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		n1IsolateGenerateEnv(t, home)
		outPath := filepath.Join(dir, "lykod-existing.json")
		auditPath := filepath.Join(dir, "audit.jsonl")
		oldContent := []byte("{\"old\":\"keep\"}\n")
		if err := os.WriteFile(outPath, oldContent, 0o600); err != nil {
			t.Fatal(err)
		}
		oldTimeout := generateRegisterWaitTimeout
		generateRegisterWaitTimeout = 150 * time.Millisecond
		defer func() { generateRegisterWaitTimeout = oldTimeout }()

		args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM,
			"generate", "--label", "pending", "-o", outPath, "--audit-log", auditPath}
		stdout, stderr, code := runGenerateInProcess(t, args)
		if code != exitTimeout {
			t.Fatalf("generate exit=%d want timeout=%d\nstdout=%s\nstderr=%s", code, exitTimeout, stdout, stderr)
		}
		conns, addKeys, revokes, _, _, _ := hub.snapshot()
		if conns != 1 || len(addKeys) != 1 || len(revokes) != 0 {
			t.Fatalf("unexpected hub traffic: conns=%d addKeys=%d revokes=%d", conns, len(addKeys), len(revokes))
		}
		fullKey := addKeys[0].Key
		prefix := fullKey[:8]

		res := decodeJSONObject(t, stdout)
		if res["ok"] != false || res["errorCode"] != "timeout" {
			t.Fatalf("unexpected timeout JSON: %s", stdout)
		}
		if res["registrationUnknown"] != true {
			t.Fatalf("timeout JSON must mark registrationUnknown: %s", stdout)
		}
		if reg, _ := res["registered"].(bool); reg {
			t.Fatalf("unknown registration must not be reported as confirmed: %s", stdout)
		}
		if res["label"] != "pending" || res["keyPrefix"] != prefix {
			t.Fatalf("unknown registration must report label/prefix: %s", stdout)
		}
		errText, _ := res["error"].(string)
		recovery, _ := res["recovery"].(string)
		for _, want := range []string{"unknown", "may", "pending", prefix, "lyko keys", "revoke"} {
			if !strings.Contains(errText, want) && !strings.Contains(recovery, want) {
				t.Errorf("unknown-registration output missing %q: error=%q recovery=%q", want, errText, recovery)
			}
		}
		if stderr != "" {
			t.Errorf("JSON mode wrote stderr: %q", stderr)
		}
		n1AssertNoSecret(t, "stdout/stderr", stdout+stderr, fullKey, ctrlTok)
		auditRaw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("unknown registration must be audited: %v", err)
		}
		n1AssertNoSecret(t, "audit", string(auditRaw), fullKey, ctrlTok)
		entries := n1ReadAuditEntries(t, auditPath)
		if len(entries) != 1 || entries[0].Decision != "error" || entries[0].OK || entries[0].Action != "generate" || entries[0].Target != "pending" || entries[0].GateRule != "key-generate" {
			t.Fatalf("unexpected unknown-registration audit: %+v", entries)
		}
		if !strings.Contains(entries[0].Error, prefix) || !strings.Contains(entries[0].Error, "revoke") {
			t.Fatalf("audit error lacks manual-check context: %q", entries[0].Error)
		}
		if b, err := os.ReadFile(outPath); err != nil || !bytes.Equal(b, oldContent) {
			t.Fatalf("old config modified during unknown registration: %q err=%v", string(b), err)
		}
		n1AssertNoTempArtifacts(t, dir)
	})

	t.Run("connection closed while waiting for ack", func(t *testing.T) {
		hub := newN1Hub(t, nil, false)
		hub.setDropAfterAddKey(true)
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		work := filepath.Join(dir, "work")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		outPath := filepath.Join(dir, "lykod-existing.json")
		auditPath := filepath.Join(dir, "audit.jsonl")
		oldContent := []byte("{\"old\":\"keep\"}\n")
		if err := os.WriteFile(outPath, oldContent, 0o600); err != nil {
			t.Fatal(err)
		}
		env := n1BaseEnv(t, home)
		args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM,
			"generate", "--label", "pending", "-o", outPath, "--audit-log", auditPath}
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitNoAgent {
			t.Fatalf("generate exit=%d want offline=%d\nstdout=%s\nstderr=%s", code, exitNoAgent, stdout, stderr)
		}
		conns, addKeys, revokes, _, _, _ := hub.snapshot()
		if conns != 1 || len(addKeys) != 1 || len(revokes) != 0 {
			t.Fatalf("unexpected hub traffic: conns=%d addKeys=%d revokes=%d", conns, len(addKeys), len(revokes))
		}
		fullKey := addKeys[0].Key
		prefix := fullKey[:8]

		res := decodeJSONObject(t, stdout)
		if res["ok"] != false || res["errorCode"] != "offline" || res["registrationUnknown"] != true {
			t.Fatalf("unexpected disconnect JSON: %s", stdout)
		}
		if reg, _ := res["registered"].(bool); reg {
			t.Fatalf("disconnect must not confirm registration: %s", stdout)
		}
		if res["label"] != "pending" || res["keyPrefix"] != prefix {
			t.Fatalf("disconnect must report label/prefix: %s", stdout)
		}
		errText, _ := res["error"].(string)
		recovery, _ := res["recovery"].(string)
		for _, want := range []string{"unknown", "may", "pending", prefix, "lyko keys", "revoke"} {
			if !strings.Contains(errText, want) && !strings.Contains(recovery, want) {
				t.Errorf("disconnect output missing %q: error=%q recovery=%q", want, errText, recovery)
			}
		}
		n1AssertNoSecret(t, "stdout/stderr", stdout+stderr, fullKey, ctrlTok)
		auditRaw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("disconnect unknown registration must be audited: %v", err)
		}
		n1AssertNoSecret(t, "audit", string(auditRaw), fullKey, ctrlTok)
		entries := n1ReadAuditEntries(t, auditPath)
		if len(entries) != 1 || entries[0].Decision != "error" || entries[0].OK {
			t.Fatalf("unexpected disconnect audit: %+v", entries)
		}
		if b, err := os.ReadFile(outPath); err != nil || !bytes.Equal(b, oldContent) {
			t.Fatalf("old config modified on disconnect: %q err=%v", string(b), err)
		}
		n1AssertNoTempArtifacts(t, dir)
	})

	t.Run("send definitely not sent", func(t *testing.T) {
		hub := newN1Hub(t, nil, false)
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		n1IsolateGenerateEnv(t, home)
		outPath := filepath.Join(dir, "lykod-existing.json")
		auditPath := filepath.Join(dir, "audit.jsonl")
		oldContent := []byte("{\"old\":\"keep\"}\n")
		if err := os.WriteFile(outPath, oldContent, 0o600); err != nil {
			t.Fatal(err)
		}
		attemptedKey := ""
		oldSend := generateSendAddKey
		generateSendAddKey = func(c *ctl, m *wa.Msg) (genSendState, error) {
			attemptedKey = m.D
			return genSendDefinitelyNotSent, errors.New("connection is not initialized")
		}
		defer func() { generateSendAddKey = oldSend }()

		args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM,
			"generate", "--label", "notsent", "-o", outPath, "--audit-log", auditPath}
		stdout, stderr, code := runGenerateInProcess(t, args)
		if code != exitNoAgent {
			t.Fatalf("generate exit=%d want offline=%d\nstdout=%s\nstderr=%s", code, exitNoAgent, stdout, stderr)
		}
		if attemptedKey == "" {
			t.Fatal("send hook did not observe the generated addkey")
		}
		res := decodeJSONObject(t, stdout)
		if res["ok"] != false || res["errorCode"] != "offline" {
			t.Fatalf("unexpected not-sent JSON: %s", stdout)
		}
		if _, present := res["registered"]; present {
			t.Fatalf("not-sent must not report registration: %s", stdout)
		}
		if unknown, _ := res["registrationUnknown"].(bool); unknown {
			t.Fatalf("not-sent must not report unknown registration: %s", stdout)
		}
		if _, present := res["recovery"]; present {
			t.Fatalf("not-sent must not suggest residual recovery: %s", stdout)
		}
		errText, _ := res["error"].(string)
		if !strings.Contains(errText, "not sent") || !strings.Contains(errText, "no registration") {
			t.Fatalf("not-sent error must distinguish it from unknown: %q", errText)
		}
		n1AssertNoSecret(t, "stdout/stderr", stdout+stderr, attemptedKey, ctrlTok)
		conns, addKeys, revokes, _, _, _ := hub.snapshot()
		if conns != 1 || len(addKeys) != 0 || len(revokes) != 0 {
			t.Fatalf("not-sent traffic: conns=%d addKeys=%d revokes=%d", conns, len(addKeys), len(revokes))
		}
		if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
			t.Fatalf("not-sent should not audit a registration: %v", err)
		}
		if b, err := os.ReadFile(outPath); err != nil || !bytes.Equal(b, oldContent) {
			t.Fatalf("old config modified on not-sent: %q err=%v", string(b), err)
		}
		n1AssertNoTempArtifacts(t, dir)
	})

	t.Run("send outcome unknown", func(t *testing.T) {
		hub := newN1Hub(t, nil, false)
		dir := t.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		n1IsolateGenerateEnv(t, home)
		outPath := filepath.Join(dir, "lykod-existing.json")
		auditPath := filepath.Join(dir, "audit.jsonl")
		oldContent := []byte("{\"old\":\"keep\"}\n")
		if err := os.WriteFile(outPath, oldContent, 0o600); err != nil {
			t.Fatal(err)
		}
		attemptedKey := ""
		oldSend := generateSendAddKey
		generateSendAddKey = func(c *ctl, m *wa.Msg) (genSendState, error) {
			attemptedKey = m.D
			return genSendUncertain, errors.New("websocket: write failed mid-frame")
		}
		defer func() { generateSendAddKey = oldSend }()

		args := []string{"--json", "--url", hub.url, "--tok", ctrlTok, "--ca-cert", hub.caPEM,
			"generate", "--label", "uncertain", "-o", outPath, "--audit-log", auditPath}
		stdout, stderr, code := runGenerateInProcess(t, args)
		if code != exitNoAgent {
			t.Fatalf("generate exit=%d want offline=%d\nstdout=%s\nstderr=%s", code, exitNoAgent, stdout, stderr)
		}
		if attemptedKey == "" {
			t.Fatal("send hook did not observe the generated addkey")
		}
		prefix := attemptedKey[:8]
		res := decodeJSONObject(t, stdout)
		if res["ok"] != false || res["errorCode"] != "offline" || res["registrationUnknown"] != true {
			t.Fatalf("unexpected uncertain-send JSON: %s", stdout)
		}
		if reg, _ := res["registered"].(bool); reg {
			t.Fatalf("uncertain send must not confirm registration: %s", stdout)
		}
		if res["label"] != "uncertain" || res["keyPrefix"] != prefix {
			t.Fatalf("uncertain send must report label/prefix: %s", stdout)
		}
		errText, _ := res["error"].(string)
		recovery, _ := res["recovery"].(string)
		for _, want := range []string{"unknown", "may", "uncertain", prefix, "lyko keys", "revoke"} {
			if !strings.Contains(errText, want) && !strings.Contains(recovery, want) {
				t.Errorf("uncertain-send output missing %q: error=%q recovery=%q", want, errText, recovery)
			}
		}
		n1AssertNoSecret(t, "stdout/stderr", stdout+stderr, attemptedKey, ctrlTok)
		auditRaw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("uncertain send must be audited: %v", err)
		}
		n1AssertNoSecret(t, "audit", string(auditRaw), attemptedKey, ctrlTok)
		entries := n1ReadAuditEntries(t, auditPath)
		if len(entries) != 1 || entries[0].Decision != "error" || entries[0].OK || entries[0].Action != "generate" || entries[0].Target != "uncertain" {
			t.Fatalf("unexpected uncertain-send audit: %+v", entries)
		}
		_, _, revokes, _, _, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("uncertain send auto-revoked: %v", revokes)
		}
		if b, err := os.ReadFile(outPath); err != nil || !bytes.Equal(b, oldContent) {
			t.Fatalf("old config modified on uncertain send: %q err=%v", string(b), err)
		}
		n1AssertNoTempArtifacts(t, dir)
	})
}
