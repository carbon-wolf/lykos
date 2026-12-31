package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// recheckReplHarness is a minimal in-process REPL fixture with a real local
// WebSocket peer. It records every client->hub frame and answers requests so
// one handleLine call never needs to wait for a real node.
type recheckReplHarness struct {
	r         *replState
	c         *ctl
	out       *lockedBuffer
	auditPath string
	client    *websocket.Conn
	wire      chan *wa.Msg
	srv       *httptest.Server

	mu      sync.Mutex
	revokes []string
	execs   []string
	revCode int
	revErr  string
}

func newRecheckReplHarness(t *testing.T) *recheckReplHarness {
	t.Helper()
	h := &recheckReplHarness{
		out:       &lockedBuffer{},
		wire:      make(chan *wa.Msg, 128),
		auditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
		revCode:   1,
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			h.mu.Lock()
			switch m.T {
			case "exec":
				h.execs = append(h.execs, m.Cmd)
			case "revoke":
				h.revokes = append(h.revokes, m.Msg)
			}
			h.mu.Unlock()
			h.wire <- m
			if m.ID == "barrier" {
				continue
			}
			reply := func(mm *wa.Msg) { _ = conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(mm)) }
			switch m.T {
			case "ctrl":
				reply(&wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "node1"}}})
			case "list":
				reply(&wa.Msg{T: "agents", ID: m.ID, List: []wa.AgentInfo{{ID: "node1"}}})
			case "exec":
				reply(&wa.Msg{T: "exit", ID: m.ID, Agent: m.Agent, Code: 0})
			case "revoke":
				h.mu.Lock()
				code, rerr := h.revCode, h.revErr
				h.mu.Unlock()
				if rerr != "" {
					reply(&wa.Msg{T: "err", ID: m.ID, Agent: m.Agent, Msg: rerr})
				} else {
					reply(&wa.Msg{T: "keys", ID: m.ID, D: "[]", OK: true, Code: code})
				}
			case "keys":
				reply(&wa.Msg{T: "keys", ID: m.ID, D: "[]", OK: true})
			default:
				if m.ID != "" {
					reply(&wa.Msg{T: "err", ID: m.ID, Agent: m.Agent, Msg: "fake-hub: " + m.T + " unavailable"})
				}
			}
		}
	}))
	wsURL := "ws" + strings.TrimPrefix(h.srv.URL, "http") + "/"
	client, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		h.srv.Close()
		t.Fatalf("dial recheck ws peer: %v", err)
	}
	oldConsole, oldAudit := console, activeAudit
	console = h.out
	activeAudit = &clientAuditLogger{path: h.auditPath, actor: "recheck-test", warn: io.Discard}
	t.Cleanup(func() {
		_ = client.Close()
		h.srv.Close()
		console = oldConsole
		activeAudit = oldAudit
	})
	c := &ctl{
		conn:   client,
		msgCh:  make(chan wa.Msg, 128),
		agCh:   make(chan wa.Msg, 8),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		agents: []wa.AgentInfo{{ID: "node1"}},
		cur:    "node1",
		tag:    "rh",
	}
	h.client = client
	h.c = c
	go func() {
		for {
			_, data, rerr := client.ReadMessage()
			if rerr != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			c.routeMsg(*m)
		}
	}()
	ed := &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}
	h.r = &replState{c: c, ed: ed}
	return h
}

func (h *recheckReplHarness) barrier(t *testing.T) []*wa.Msg {
	t.Helper()
	if err := h.client.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "__recheck_barrier__", ID: "barrier"})); err != nil {
		t.Fatalf("write recheck barrier: %v", err)
	}
	var msgs []*wa.Msg
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case m := <-h.wire:
			if m.T == "__recheck_barrier__" && m.ID == "barrier" {
				return msgs
			}
			msgs = append(msgs, m)
		case <-timer.C:
			t.Fatal("timed out waiting for recheck websocket barrier")
			return nil
		}
	}
}

func (h *recheckReplHarness) runLine(t *testing.T, line string, timeout time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		h.r.handleLine(line)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("REPL line %q did not return within %s", line, timeout)
	}
}

func (h *recheckReplHarness) snapshot() (execs, revokes []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.execs...), append([]string(nil), h.revokes...)
}

func (h *recheckReplHarness) setRevoke(code int, errMsg string) {
	h.mu.Lock()
	h.revCode, h.revErr = code, errMsg
	h.mu.Unlock()
}

func recheckReadClientAudit(t *testing.T, path string) []clientAuditEntry {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read client audit %s: %v", path, err)
	}
	var out []clientAuditEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		var e clientAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode client audit %q: %v", ln, err)
		}
		out = append(out, e)
	}
	return out
}

// A1 baseline reproduction: interactive REPL must reject --dry-run before any
// dispatch rather than silently ignoring it and sending exec.
func TestRecheckReplDryRun(t *testing.T) {
	h := newRecheckReplHarness(t)
	bgBefore := atomic.LoadInt32(&replBgRun)

	h.runLine(t, "exec --dry-run hostname", 3*time.Second)
	msgs := h.barrier(t)
	if len(msgs) != 0 {
		t.Fatalf("REPL exec --dry-run dispatched %d business frame(s); first=%+v", len(msgs), msgs[0])
	}
	out := h.out.String()
	if !strings.Contains(out, "--dry-run") || !strings.Contains(out, "standalone") {
		t.Fatalf("REPL --dry-run rejection must explain the standalone CLI: %q", out)
	}
	if entries := recheckReadClientAudit(t, h.auditPath); len(entries) != 0 {
		t.Fatalf("REPL --dry-run produced audit side effects: %+v", entries)
	}
	if got := atomic.LoadInt32(&replBgRun); got != bgBefore {
		t.Fatalf("REPL --dry-run changed background task count: %d -> %d", bgBefore, got)
	}
	execs, _ := h.snapshot()
	if len(execs) != 0 {
		t.Fatalf("REPL exec --dry-run reached the hub: %v", execs)
	}
}

// S4 baseline reproduction: complete revocation hex targets must never enter
// history admission, ordinary display or gate display.
func TestRecheckRevokeRedaction(t *testing.T) {
	full16 := strings.Repeat("1a", 16) // 16 bytes -> 32 hex chars
	full32 := strings.Repeat("ab", 32) // 32 bytes -> 64 hex chars
	upper32 := strings.ToUpper(full32)
	prefix := full32[:16]

	for name, target := range map[string]string{
		"16-byte full": full16,
		"32-byte full": full32,
		"uppercase":    upper32,
		"prefix":       prefix,
	} {
		t.Run("history/"+name, func(t *testing.T) {
			line := "revoke " + target
			if historyLineRecordable(line) {
				t.Fatalf("history admission accepted revocation hex target: %q", line)
			}
		})
		t.Run("print/"+name, func(t *testing.T) {
			out := captureStdoutForTest(t, func() { printRevokeResult(target, 1) })
			if strings.Contains(strings.ToUpper(out), strings.ToUpper(target)) && len(target) > 8 {
				t.Fatalf("revoke result display leaked full target: %q", out)
			}
			if !strings.Contains(out, target[:8]+"...") {
				t.Fatalf("revoke result display missing short prefix: %q", out)
			}
		})
	}

	t.Run("label/history_still_recordable_and_display_kept", func(t *testing.T) {
		label := "node-alpha-keep"
		if !historyLineRecordable("revoke " + label) {
			t.Fatalf("non-hex label history line unexpectedly dropped")
		}
		out := captureStdoutForTest(t, func() { printRevokeResult(label, 0) })
		if !strings.Contains(out, label) {
			t.Fatalf("non-hex label display changed: %q", out)
		}
	})

	t.Run("label/shared_redaction_applies", func(t *testing.T) {
		label := "mysql -u root -p 'Revoke Secret' db"
		out := captureStdoutForTest(t, func() { printRevokeResult(label, 2) })
		if strings.Contains(out, "Revoke Secret") || !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("label shared redaction missing: %q", out)
		}
	})

	// The exact recheck test name also covers real CLI/REPL child processes,
	// actual on-disk client JSONL, error JSON/stderr and history reload.
	t.Run("real_cli_repl_jsonl_and_history", recheckRevokeRedactionCLIAndREPL)
}

// ---------- A1: REPL local option validation covers commands and aliases ----------

func TestRecheckReplLocalOptionValidationZeroDispatch(t *testing.T) {
	h := newRecheckReplHarness(t)
	bgBefore := atomic.LoadInt32(&replBgRun)
	hexTarget := strings.Repeat("ab", 32)

	dryLines := []string{
		"exec --dry-run hostname",
		"exec --dry-run -- hostname",
		"exec --timeout 5s --dry-run hostname",
		"exec --dry-run --timeout 5s hostname",
		"exec -y --dry-run hostname",
		"exec --yes --dry-run hostname",
		"exec --dry-run=1 hostname",
		"run --dry-run hostname",
		"run -y --dry-run echo hi",
		"get --dry-run remote local",
		"get remote local --dry-run",
		"get -r remote local --dry-run",
		"download --dry-run remote",
		"download remote local --dry-run",
		"put --dry-run local remote",
		"put local remote --dry-run",
		"upload --dry-run local remote",
		"ls --dry-run .",
		"ls . --dry-run",
		"dir --dry-run .",
		"stat --dry-run path",
		"stat path --dry-run",
		"jobs --dry-run",
		"joblog --dry-run j1",
		"joblog j1 --dry-run",
		"log j1 --dry-run",
		"jobkill --dry-run j1",
		"jobkill j1 --dry-run",
		"sysinfo --dry-run",
		"screenshot --dry-run out.png",
		"screenshot out.png --dry-run",
		"ping --dry-run",
		"elevate --dry-run",
		"pf --dry-run -L 18080:127.0.0.1:80",
		"pf -L 18080:127.0.0.1:80 --dry-run",
		"vnc --dry-run",
		"vnc --fps 10 --dry-run",
		"vnc --dry-run --fps 10",
		"clip --dry-run get",
		"clip get --dry-run",
		"clip set --dry-run text",
		"clip set text --dry-run",
		"update --dry-run lykod.exe",
		"update lykod.exe --dry-run",
		"keys --dry-run",
		"revoke --dry-run " + hexTarget,
		"revoke -y --dry-run " + hexTarget,
		"revoke " + hexTarget + " --dry-run",
		"stop --dry-run",
		"bye --dry-run",
		"nodes --dry-run",
		"agents --dry-run",
		"list --dry-run",
		"whoami --dry-run",
		"status --dry-run",
		"tasks --dry-run",
		"history --dry-run",
		"menu --dry-run",
		"clear --dry-run",
		"reconnect --dry-run",
		"use --dry-run node1",
		"help --dry-run",
		"generate --dry-run",
		"generate --label x -o out --dry-run",
		"gen --dry-run",
		"watch --dry-run",
		"watch --any --dry-run",
		"wait --dry-run",
		"p2p-diag --dry-run",
	}
	for _, line := range dryLines {
		t.Run("dry-run/"+line, func(t *testing.T) {
			h.out.Reset()
			h.runLine(t, line, 2*time.Second)
			if msgs := h.barrier(t); len(msgs) != 0 {
				t.Fatalf("%q dispatched %d frame(s): first=%+v", line, len(msgs), msgs[0])
			}
			out := h.out.String()
			if !strings.Contains(out, "--dry-run") || !strings.Contains(out, "standalone") {
				t.Fatalf("%q: rejection must explain --dry-run and the standalone CLI: %q", line, out)
			}
			if got := atomic.LoadInt32(&replBgRun); got != bgBefore {
				t.Fatalf("%q changed background task count: %d -> %d", line, bgBefore, got)
			}
		})
	}

	badLines := []string{
		"exec --bogus hostname",
		"exec --json hostname",
		"exec -a node1 hostname",
		"exec --timeout",
		"exec --timeout nope hostname",
		"exec --async=true hostname",
		"get --bogus remote local",
		"get --relay --urelay remote local",
		"put --relay --urelay local remote",
		"get --rate 10 remote local",
		"get --progress remote local",
		"get --parallel remote local",
		"get --parallel 0 remote local",
		"get --parallel 33 remote local",
		"get --segments 1 remote local",
		"get --segments 17 remote local",
		"get --resume=1 remote local",
		"put --bogus local remote",
		"put --delete local remote",
		"put --yes local remote",
		"put --parallel x local remote",
		"ls --bogus .",
		"ls -y .",
		"stat --bogus path",
		"jobs --json",
		"joblog --bogus j1",
		"joblog --timeout j1",
		"jobkill --yes j1",
		"sysinfo --json",
		"screenshot -o out.png",
		"ping --bogus",
		"pf --bogus -L 18080:127.0.0.1:80",
		"pf -L",
		"vnc --fps",
		"vnc --fps 0",
		"vnc --fps 31",
		"vnc --q 5",
		"vnc --q 100",
		"vnc --scale 2",
		"vnc --scale x",
		"vnc --port 70000",
		"vnc --view=1",
		"clip --stdin get",
		"update --bogus file",
		"keys --bogus",
		"revoke --bogus label",
		"stop --bogus",
	}
	for _, line := range badLines {
		t.Run("bad-option/"+line, func(t *testing.T) {
			h.out.Reset()
			h.runLine(t, line, 2*time.Second)
			if msgs := h.barrier(t); len(msgs) != 0 {
				t.Fatalf("%q dispatched %d frame(s): first=%+v", line, len(msgs), msgs[0])
			}
			if strings.TrimSpace(h.out.String()) == "" {
				t.Fatalf("%q produced no validation error", line)
			}
			if got := atomic.LoadInt32(&replBgRun); got != bgBefore {
				t.Fatalf("%q changed background task count: %d -> %d", line, bgBefore, got)
			}
		})
	}
	if entries := recheckReadClientAudit(t, h.auditPath); len(entries) != 0 {
		t.Fatalf("REPL option validation wrote audit entries: %+v", entries)
	}
	execs, revokes := h.snapshot()
	if len(execs) != 0 || len(revokes) != 0 {
		t.Fatalf("REPL validation dispatched business requests: execs=%v revokes=%v", execs, revokes)
	}
}

func TestRecheckReplStandaloneOnlyCommandsNotDispatched(t *testing.T) {
	h := newRecheckReplHarness(t)
	for _, line := range []string{
		"generate --label x -o out.json",
		"gen --label x",
		"watch --any --count 2",
		"wait",
		"p2p-diag",
	} {
		t.Run(line, func(t *testing.T) {
			h.out.Reset()
			h.runLine(t, line, 2*time.Second)
			if msgs := h.barrier(t); len(msgs) != 0 {
				t.Fatalf("%q dispatched frames: %+v", line, msgs)
			}
			out := h.out.String()
			if !strings.Contains(out, "not available") || !strings.Contains(out, "standalone CLI") {
				t.Fatalf("%q: expected standalone-only rejection, got %q", line, out)
			}
		})
	}
	if entries := recheckReadClientAudit(t, h.auditPath); len(entries) != 0 {
		t.Fatalf("standalone-only REPL rejection wrote audit: %+v", entries)
	}
}

func parseIntentLineForTest(t *testing.T, line string) (parsedIntent, error) {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) == 0 {
		t.Fatalf("empty line")
	}
	invoked := fields[0]
	return parseREPLIntent(invoked, strings.TrimSpace(line[len(invoked):]))
}

func TestRecheckReplIntentNormalCommandsAndAliases(t *testing.T) {
	hexTarget := strings.Repeat("ab", 32)
	type valid struct {
		line        string
		action      string
		implemented bool
		body        string
		args        []string
		bools       []string
		values      map[string]string
		lists       map[string]int
		rawTarget   string
	}
	cases := []valid{
		{line: "exec -y --timeout 5s echo hi", action: "exec", implemented: true, body: "echo hi", bools: []string{"yes"}, values: map[string]string{"timeout": "5s"}},
		{line: "run -y -- --dry-run", action: "exec", implemented: true, body: "--dry-run", bools: []string{"yes"}},
		{line: "exec hostname --dry-run", action: "exec", implemented: true, body: "hostname --dry-run"},
		{line: "get -r --resume --parallel 4 remote local", action: "get", implemented: true, args: []string{"remote", "local"}, bools: []string{"recursive", "resume"}, values: map[string]string{"parallel": "4"}},
		{line: "download remote local --resume --segments 4", action: "get", implemented: true, args: []string{"remote", "local"}, bools: []string{"resume"}, values: map[string]string{"segments": "4"}},
		{line: "get remote -- -y --dry-run", action: "get", implemented: true, args: []string{"remote", "-y", "--dry-run"}},
		{line: "put --gzip local remote", action: "put", implemented: true, args: []string{"local", "remote"}, bools: []string{"compress"}},
		{line: "upload local remote -r --parallel 2", action: "put", implemented: true, args: []string{"local", "remote"}, bools: []string{"recursive"}, values: map[string]string{"parallel": "2"}},
		{line: "ls -r .", action: "ls", implemented: true, args: []string{"."}, bools: []string{"recursive"}},
		{line: "dir . --recursive", action: "ls", implemented: true, args: []string{"."}, bools: []string{"recursive"}},
		{line: "stat path --hash", action: "stat", implemented: true, args: []string{"path"}, bools: []string{"hash"}},
		{line: "jobs", action: "jobs", implemented: true},
		{line: "joblog j1 --follow", action: "joblog", implemented: true, args: []string{"j1"}, bools: []string{"follow"}},
		{line: "log --timeout 5s j1", action: "joblog", implemented: true, args: []string{"j1"}, values: map[string]string{"timeout": "5s"}},
		{line: "jobkill j1", action: "jobkill", implemented: true, args: []string{"j1"}},
		{line: "sysinfo", action: "sysinfo", implemented: true},
		{line: "screenshot out.png", action: "screenshot", implemented: true, args: []string{"out.png"}},
		{line: "ping", action: "ping", implemented: true},
		{line: "elevate -y", action: "elevate", implemented: true, bools: []string{"yes"}},
		{line: "pf -L 18080:127.0.0.1:80 -R 127.0.0.1:8080:127.0.0.1:80 -D 1080", action: "pf", implemented: true, lists: map[string]int{"L": 1, "R": 1, "D": 1}},
		{line: "pf --local=18080:127.0.0.1:80", action: "pf", implemented: true, lists: map[string]int{"L": 1}},
		{line: "vnc --fps 15 --q 60 --scale 0.5 --view --port 9000 --timeout 5s", action: "vnc", implemented: true, bools: []string{"view"}, values: map[string]string{"fps": "15", "quality": "60", "scale": "0.5", "port": "9000", "timeout": "5s"}},
		{line: "clip set hello world", action: "clip", implemented: true, args: []string{"set", "hello", "world"}},
		{line: "update -y lykod.exe", action: "update", implemented: true, args: []string{"lykod.exe"}, bools: []string{"yes"}},
		{line: "keys", action: "keys", implemented: true},
		{line: "revoke -y " + hexTarget, action: "revoke", implemented: true, args: []string{hexTarget}, rawTarget: hexTarget, bools: []string{"yes"}},
		{line: "revoke -y " + "-- " + hexTarget, action: "revoke", implemented: true, args: []string{hexTarget}, rawTarget: hexTarget, bools: []string{"yes"}},
		{line: "revoke -y node-alpha-keep", action: "revoke", implemented: true, args: []string{"node-alpha-keep"}, rawTarget: "node-alpha-keep", bools: []string{"yes"}},
		{line: "stop -y", action: "stop", implemented: true, bools: []string{"yes"}},
		{line: "bye", action: "stop", implemented: true},
		{line: "nodes", action: "nodes", implemented: true},
		{line: "agents", action: "nodes", implemented: true},
		{line: "list", action: "nodes", implemented: true},
		{line: "whoami", action: "whoami", implemented: true},
		{line: "status", action: "whoami", implemented: true},
		{line: "menu", action: "menu", implemented: true},
		{line: "wizard", action: "menu", implemented: true},
		{line: "clear", action: "clear", implemented: true},
		{line: "cls", action: "clear", implemented: true},
		{line: "help revoke", action: "help", implemented: true, args: []string{"revoke"}},
		{line: "history -c", action: "history", implemented: true, bools: []string{"c"}},
		{line: "history 20", action: "history", implemented: true, args: []string{"20"}},
		{line: "quit", action: "quit", implemented: true},
		{line: "exit", action: "quit", implemented: true},
		{line: "generate --label x", action: "generate", implemented: false},
		{line: "gen --label x", action: "generate", implemented: false},
		{line: "watch --any", action: "watch", implemented: false},
		{line: "wait", action: "wait", implemented: false},
		{line: "p2p-diag", action: "p2p-diag", implemented: false},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			in, err := parseIntentLineForTest(t, tc.line)
			if err != nil {
				t.Fatalf("valid invocation rejected: %v", err)
			}
			if in.Action != tc.action || in.Implemented != tc.implemented {
				t.Fatalf("action/implemented = %q/%v, want %q/%v", in.Action, in.Implemented, tc.action, tc.implemented)
			}
			if in.Body != tc.body {
				t.Fatalf("body = %q, want %q", in.Body, tc.body)
			}
			if got := strings.Join(in.Args, "\x00"); got != strings.Join(tc.args, "\x00") {
				t.Fatalf("args = %q, want %q", in.Args, tc.args)
			}
			for _, b := range tc.bools {
				if !in.Bools[b] {
					t.Fatalf("missing bool flag %q in %+v", b, in.Bools)
				}
			}
			for k, want := range tc.values {
				if in.Values[k] != want {
					t.Fatalf("value %q = %q, want %q", k, in.Values[k], want)
				}
			}
			for k, want := range tc.lists {
				if len(in.Lists[k]) != want {
					t.Fatalf("list %q len = %d, want %d (%v)", k, len(in.Lists[k]), want, in.Lists[k])
				}
			}
			if tc.rawTarget != "" && in.RawTarget != tc.rawTarget {
				t.Fatalf("raw target = %q, want exactly %q", in.RawTarget, tc.rawTarget)
			}
		})
	}
}

func TestRecheckReplExecBodyAndNormalExecStillWork(t *testing.T) {
	h := newRecheckReplHarness(t)
	cases := []struct {
		line    string
		wantCmd string
	}{
		{"exec echo normal", "echo normal"},
		{"exec -y hostname --dry-run", "hostname --dry-run"},
		{"exec -y -- --dry-run", "--dry-run"},
		{"exec -y echo --dry-run after", "echo --dry-run after"},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			h.out.Reset()
			h.runLine(t, tc.line, 3*time.Second)
			msgs := h.barrier(t)
			if len(msgs) != 1 || msgs[0].T != "exec" || msgs[0].Cmd != tc.wantCmd {
				t.Fatalf("exec frame mismatch: %+v want one exec Cmd=%q", msgs, tc.wantCmd)
			}
		})
	}
	execs, _ := h.snapshot()
	if len(execs) != len(cases) {
		t.Fatalf("hub saw execs=%v, want %d", execs, len(cases))
	}
	for i, tc := range cases {
		if execs[i] != tc.wantCmd {
			t.Fatalf("execs[%d]=%q want %q", i, execs[i], tc.wantCmd)
		}
	}
	entries := recheckReadClientAudit(t, h.auditPath)
	if len(entries) != len(cases) {
		t.Fatalf("audit entries=%d want %d: %+v", len(entries), len(cases), entries)
	}
	for i, tc := range cases {
		e := entries[i]
		if e.Source != "repl" || e.Action != "exec" || e.Target != tc.wantCmd || !e.OK || e.ExitCode != exitOK {
			t.Fatalf("audit[%d] = %+v, want successful repl exec target=%q", i, e, tc.wantCmd)
		}
	}
}

func TestRecheckRawShellLinesNotOptionValidated(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	line := "exec --dry-run hostname"
	h.r.handleLine(line)
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "sin" || msgs[0].D != line {
		t.Fatalf("raw shell line was option-validated/gated: %s", formatShellWire(msgs))
	}
	if strings.Contains(h.out.String(), "unknown or unsupported option") || strings.Contains(h.out.String(), "not supported in the interactive REPL") {
		t.Fatalf("raw shell line hit REPL option validation: %q", h.out.String())
	}
}

// ---------- CLI/REPL child-process hub for actual JSONL and history checks ----------

type recheckCLIHub struct {
	t    *testing.T
	url  string
	ca   string
	mu   sync.Mutex
	conn int

	revokes  []string
	execs    []string
	revCode  int
	revError string
}

func newRecheckCLIHub(t *testing.T) *recheckCLIHub {
	t.Helper()
	cert, certPEM, _, err := wa.GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("generate recheck child-hub cert: %v", err)
	}
	h := &recheckCLIHub{t: t, revCode: 1}
	caDir := t.TempDir()
	h.ca = filepath.Join(caDir, "hub-ca.pem")
	if err := os.WriteFile(h.ca, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		conn, uerr := up.Upgrade(w, r, nil)
		if uerr != nil {
			return
		}
		defer conn.Close()
		h.mu.Lock()
		h.conn++
		h.mu.Unlock()
		for {
			typ, b, rerr := conn.ReadMessage()
			if rerr != nil {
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
		t.Fatalf("listen recheck child hub: %v", err)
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

func (h *recheckCLIHub) handle(conn *websocket.Conn, m wa.Msg) {
	reply := func(mm *wa.Msg) {
		_ = conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(mm))
	}
	switch m.T {
	case "revoke":
		h.mu.Lock()
		h.revokes = append(h.revokes, m.Msg)
		code, rerr := h.revCode, h.revError
		h.mu.Unlock()
		if rerr != "" {
			reply(&wa.Msg{T: "err", ID: m.ID, Msg: rerr})
		} else {
			reply(&wa.Msg{T: "keys", ID: m.ID, D: "[]", OK: true, Code: code})
		}
	case "exec":
		h.mu.Lock()
		h.execs = append(h.execs, m.Cmd)
		h.mu.Unlock()
		reply(&wa.Msg{T: "exit", ID: m.ID, Agent: m.Agent, Code: 0})
	case "ctrl":
	case "list":
		reply(&wa.Msg{T: "agents", ID: m.ID, List: []wa.AgentInfo{{ID: "node1"}}})
	case "keys":
		reply(&wa.Msg{T: "keys", ID: m.ID, D: "[]", OK: true})
	default:
		if m.ID != "" {
			reply(&wa.Msg{T: "err", ID: m.ID, Agent: m.Agent, Msg: "fake-hub: " + m.T + " unavailable"})
		}
	}
}

func (h *recheckCLIHub) setRevoke(code int, errMsg string) {
	h.mu.Lock()
	h.revCode, h.revError = code, errMsg
	h.mu.Unlock()
}

func (h *recheckCLIHub) snapshot() (execs, revokes []string, conns int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.execs...), append([]string(nil), h.revokes...), h.conn
}

func recheckChildEnv(t *testing.T, home, hist string) []string {
	t.Helper()
	env := n1BaseEnv(t, home)
	if hist != "" {
		env = append(env, "LYKO_HIST="+hist)
	}
	return env
}

func recheckChildDirs(t *testing.T) (work, home, audit, hist string, env []string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "home")
	work = filepath.Join(dir, "work")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	audit = filepath.Join(dir, "audit.jsonl")
	hist = filepath.Join(dir, "history")
	return work, home, audit, hist, recheckChildEnv(t, home, hist)
}

func recheckMustNotContain(t *testing.T, where, text, secret string) {
	t.Helper()
	if secret != "" && strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
		t.Fatalf("%s leaked full revocation value (len=%d)", where, len(secret))
	}
}

func recheckFindClientAuditAction(t *testing.T, path, action string) []clientAuditEntry {
	t.Helper()
	all := recheckReadClientAudit(t, path)
	var out []clientAuditEntry
	for _, e := range all {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func TestRecheckRevokeRedactionCLIAndREPL(t *testing.T) {
	recheckRevokeRedactionCLIAndREPL(t)
}

func recheckRevokeRedactionCLIAndREPL(t *testing.T) {
	full16 := strings.Repeat("1a", 16)
	full32 := strings.Repeat("ab", 32)
	upper16 := strings.ToUpper(full16)
	noMatch := strings.Repeat("cd", 32)
	baseArgs := func(hub *recheckCLIHub, audit string) []string {
		return []string{"--url", hub.url, "--tok", n1HexKey(0x5c), "--ca-cert", hub.ca, "--audit-log", audit}
	}

	t.Run("cli/json_success_full32", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "-y", "revoke", full32)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := full32[:8] + "..."
		m := decodeJSONObject(t, stdout)
		if m["ok"] != true || m["removed"] != float64(1) {
			t.Fatalf("unexpected JSON success: %s", stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 {
			t.Fatalf("revoke audit entries=%d want 1: %+v", len(entries), entries)
		}
		e := entries[0]
		if e.Source != "cli" || e.Target != disp || e.GateTier != tierConfirm || e.GateRule != "key-revoke" || e.Decision != "flag_yes" || !e.OK || e.ExitCode != exitOK {
			t.Fatalf("unexpected revoke audit entry: %+v", e)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != full32 {
			t.Fatalf("hub did not receive the exact raw revoke target: %v", revokes)
		}
	})

	t.Run("cli/text_success_uppercase_full16", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--text", "-y", "revoke", upper16)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := upper16[:8] + "..."
		if !strings.Contains(stdout, disp) {
			t.Fatalf("text success missing short prefix %q: %s", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, upper16)
			recheckMustNotContain(t, where, text, full16)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), upper16)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK {
			t.Fatalf("unexpected revoke audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != upper16 {
			t.Fatalf("hub did not receive the exact uppercase target: %v", revokes)
		}
	})

	t.Run("cli/json_no_match", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "")
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "-y", "revoke", noMatch)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := noMatch[:8] + "..."
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, noMatch)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), noMatch)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK || entries[0].ExitCode != exitOK {
			t.Fatalf("unexpected no-match audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != noMatch {
			t.Fatalf("hub did not receive the exact no-match target: %v", revokes)
		}
	})

	t.Run("cli/json_failure_echoing_key", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "revoke failed for "+full32)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "-y", "revoke", full32)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitFailed {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitFailed, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != false || m["errorCode"] != "failed" {
			t.Fatalf("unexpected failure JSON: %s", stdout)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 {
			t.Fatalf("revoke failure audit entries=%d want 1: %+v", len(entries), entries)
		}
		e := entries[0]
		if e.OK || e.ExitCode != exitFailed || e.Target != full32[:8]+"..." || strings.Contains(strings.ToLower(e.Error), strings.ToLower(full32)) {
			t.Fatalf("unexpected revoke failure audit: %+v", e)
		}
		if !strings.Contains(e.Error, full32[:8]+"...") {
			t.Fatalf("failure audit error missing display prefix: %+v", e)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != full32 {
			t.Fatalf("hub did not receive exact failing target: %v", revokes)
		}
	})

	t.Run("cli/text_failure_echoing_key", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "revoke failed for "+full32)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--text", "-y", "revoke", full32)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitFailed {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitFailed, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		if !strings.Contains(stderr, full32[:8]+"...") {
			t.Fatalf("stderr error missing short prefix: %q", stderr)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
	})

	t.Run("cli/gate_rejected_json_without_yes", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "revoke", full32)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitDenied {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitDenied, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != false || m["errorCode"] != "confirm_required" {
			t.Fatalf("unexpected gate rejection JSON: %s", stdout)
		}
		g := jsonGate(t, m)
		if g["cmd"] != full32[:8]+"..." {
			t.Fatalf("gate.cmd = %v, want short prefix copy", g["cmd"])
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Decision != "confirm_required" || entries[0].Target != full32[:8]+"..." || entries[0].ExitCode != exitDenied {
			t.Fatalf("unexpected gate rejection audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("gate-rejected revoke reached hub: %v", revokes)
		}
	})

	t.Run("cli/gate_rejected_text_without_yes", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--text", "revoke", full32)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitDenied {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitDenied, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		if !strings.Contains(stderr, "requires confirmation") {
			t.Fatalf("stderr missing confirm_required explanation: %q", stderr)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("gate-rejected revoke reached hub: %v", revokes)
		}
	})

	t.Run("cli/label_kept_shared_redaction", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--text", "-y", "revoke", "node-alpha-keep")
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "node-alpha-keep") {
			t.Fatalf("non-hex label display changed: %q", stdout)
		}
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != "node-alpha-keep" {
			t.Fatalf("unexpected label audit: %+v", entries)
		}
		if strings.Contains(stdout, "Revoke Secret") {
			t.Fatalf("secret unexpectedly present: %q", stdout)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != "node-alpha-keep" {
			t.Fatalf("hub did not receive exact label: %v", revokes)
		}
	})

	t.Run("repl/gate_decline_display_audit_history", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke " + full32 + "\nn\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := full32[:8] + "..."
		if !strings.Contains(stdout, "[gate: confirm]") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL gate display missing short-prefix copy: %q", stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		rawAudit, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(rawAudit), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Decision != "user_declined" || entries[0].Target != disp || entries[0].ExitCode != exitDenied {
			t.Fatalf("unexpected REPL decline audit: %+v", entries)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after decline", string(b), full32)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("declined REPL revoke reached hub: %v", revokes)
		}
	})

	t.Run("repl/success_full32", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke -y " + full32 + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := full32[:8] + "..."
		if !strings.Contains(stdout, "removed 1 key(s) matching") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL success display missing protected prefix: %q", stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		rawAudit, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(rawAudit), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || entries[0].Source != "repl" || !entries[0].OK || entries[0].Decision != "flag_yes" {
			t.Fatalf("unexpected REPL success audit: %+v", entries)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after success", string(b), full32)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != full32 {
			t.Fatalf("hub did not receive exact REPL target: %v", revokes)
		}
	})

	t.Run("repl/no_match", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "")
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke -y " + noMatch + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := noMatch[:8] + "..."
		if !strings.Contains(stdout, "nothing matched") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL no-match display missing protected prefix: %q", stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, noMatch)
		}
		rawAudit, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(rawAudit), noMatch)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK || entries[0].ExitCode != exitOK {
			t.Fatalf("unexpected REPL no-match audit: %+v", entries)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after no-match", string(b), noMatch)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != noMatch {
			t.Fatalf("hub did not receive exact REPL no-match target: %v", revokes)
		}
	})

	t.Run("repl/failure_echoing_key", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "revoke failed for "+full16)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke -y " + full16 + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := full16[:8] + "..."
		if !strings.Contains(stdout, "revoke:") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL failure display missing protected prefix: %q", stdout)
		}
		if strings.Contains(stdout, "[err]") || strings.Count(stdout, "revoke failed for") != 1 {
			t.Fatalf("late mirrored hub err was printed instead of the single safe error copy: %q", stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full16)
		}
		rawAudit, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(rawAudit), full16)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || entries[0].OK || entries[0].ExitCode != exitFailed || strings.Contains(strings.ToLower(entries[0].Error), strings.ToLower(full16)) {
			t.Fatalf("unexpected REPL failure audit: %+v", entries)
		}
		if !strings.Contains(entries[0].Error, disp) {
			t.Fatalf("REPL failure audit error missing display prefix: %+v", entries[0])
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after failure", string(b), full16)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != full16 {
			t.Fatalf("hub did not receive exact REPL failing target: %v", revokes)
		}
	})
}

func TestRecheckRevokeHistoryReload(t *testing.T) {
	full32 := strings.Repeat("cd", 32)
	full16upper := strings.ToUpper(strings.Repeat("ef", 16))
	label := "node-alpha-keep"
	histPath := filepath.Join(t.TempDir(), "history")
	initial := strings.Join([]string{
		"ls .",
		"revoke " + full32,
		"revoke -y " + full16upper,
		"revoke " + label,
		"exec echo keep",
	}, "\n") + "\n"
	if err := os.WriteFile(histPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	ed := &lineEditor{out: io.Discard, prompt: "> "}
	ed.LoadHistory(histPath)
	joined := strings.Join(ed.hist, "\n")
	recheckMustNotContain(t, "reloaded in-memory history", joined, full32)
	recheckMustNotContain(t, "reloaded in-memory history", joined, full16upper)
	for _, want := range []string{"ls .", "revoke " + label, "exec echo keep"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("safe history line missing after reload: %q in %q", want, joined)
		}
	}
	for _, ln := range ed.historyLines(0) {
		recheckMustNotContain(t, "history output", ln, full32)
		recheckMustNotContain(t, "history output", ln, full16upper)
	}
	if b, err := os.ReadFile(histPath); err != nil || string(b) != initial {
		t.Fatalf("LoadHistory mutated the legacy history file: %q err=%v", string(b), err)
	}

	// New submissions: sensitive revoke hex lines are neither remembered nor
	// appended; ordinary commands and non-hex labels still are.
	ed.raw = true
	ed.active = true
	var out strings.Builder
	for _, line := range []string{"revoke " + full32, "revoke -y " + full16upper, "revoke " + label, "ls -a"} {
		if _, done, err := feedAll(ed, line+"\r", &out); err != nil || !done {
			t.Fatalf("feed %q: done=%v err=%v", line, done, err)
		}
	}
	remembered := strings.Join(ed.hist, "\n")
	recheckMustNotContain(t, "new in-memory history", remembered, full32)
	recheckMustNotContain(t, "new in-memory history", remembered, full16upper)
	if !strings.Contains(remembered, "revoke "+label) || !strings.Contains(remembered, "ls -a") {
		t.Fatalf("safe new lines not remembered: %q", remembered)
	}
	b, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}
	appended := string(b)[len(initial):]
	recheckMustNotContain(t, "persisted history", appended, full32)
	recheckMustNotContain(t, "persisted history", appended, full16upper)
	if !strings.Contains(appended, "revoke "+label) || !strings.Contains(appended, "ls -a") {
		t.Fatalf("safe new lines not persisted: %q", appended)
	}
}

// ---------- S4 follow-up: mixed targets, assignment/case history bypass ----------

func TestRecheckRevokeMixedTargetRedaction(t *testing.T) {
	full64 := strings.Repeat("ab", 32) // 32-byte key
	full32 := strings.Repeat("1a", 16) // 16-byte key
	upper64 := strings.ToUpper(full64)
	upper32 := strings.ToUpper(full32)

	cases := []struct {
		name        string
		target      string
		mustContain []string
		forbidden   []string
	}{
		{
			name:        "trailing-extra-full32byte",
			target:      full64 + " extra",
			mustContain: []string{full64[:8] + "... extra", " extra"},
			forbidden:   []string{full64},
		},
		{
			name:        "0x-prefix-full32byte",
			target:      "0x" + full64,
			mustContain: []string{"0x" + full64[:8] + "..."},
			forbidden:   []string{full64},
		},
		{
			name:        "label-embedded-full32byte",
			target:      "node-" + full64 + "-keep",
			mustContain: []string{"node-" + full64[:8] + "...-keep"},
			forbidden:   []string{full64},
		},
		{
			name:        "space-equals-leading-full32byte",
			target:      "= " + full64,
			mustContain: []string{"= " + full64[:8] + "..."},
			forbidden:   []string{full64},
		},
		{
			name:        "uppercase-0x-mixed-trailer",
			target:      "0x" + upper64 + " trailer",
			mustContain: []string{"0x" + upper64[:8] + "... trailer"},
			forbidden:   []string{upper64, strings.ToLower(upper64)},
		},
		{
			name:        "16byte-trailing-extra",
			target:      full32 + " extra",
			mustContain: []string{full32[:8] + "... extra"},
			forbidden:   []string{full32},
		},
		{
			name:        "16byte-label-embedded",
			target:      "svc-" + full32 + "-v2",
			mustContain: []string{"svc-" + full32[:8] + "...-v2"},
			forbidden:   []string{full32},
		},
		{
			name:        "16byte-uppercase-0x",
			target:      "0x" + upper32 + " note",
			mustContain: []string{"0x" + upper32[:8] + "... note"},
			forbidden:   []string{upper32, full32},
		},
	}
	for _, tc := range cases {
		t.Run("display/"+tc.name, func(t *testing.T) {
			shown := revokeDisplayTarget(tc.target)
			for _, bad := range tc.forbidden {
				recheckMustNotContain(t, "revokeDisplayTarget", shown, bad)
			}
			for _, want := range tc.mustContain {
				if !strings.Contains(shown, want) {
					t.Fatalf("revokeDisplayTarget(%q)=%q missing %q", tc.target, shown, want)
				}
			}
			for _, removed := range []int{0, 1} {
				out := captureStdoutForTest(t, func() { printRevokeResult(tc.target, removed) })
				for _, bad := range tc.forbidden {
					recheckMustNotContain(t, "printRevokeResult", out, bad)
				}
				if !strings.Contains(out, tc.mustContain[0]) {
					t.Fatalf("printRevokeResult(%q, %d)=%q missing %q", tc.target, removed, out, tc.mustContain[0])
				}
			}
		})
		t.Run("error/"+tc.name, func(t *testing.T) {
			msg := "revoke failed for " + tc.target + "; nothing matched"
			safe := revokeDisplayText(msg, tc.target)
			for _, bad := range tc.forbidden {
				recheckMustNotContain(t, "revokeDisplayText", safe, bad)
			}
			if !strings.Contains(safe, tc.mustContain[0]) {
				t.Fatalf("revokeDisplayText(%q, %q)=%q missing %q", msg, tc.target, safe, tc.mustContain[0])
			}
		})
	}

	t.Run("label/shared-redaction-then-mask", func(t *testing.T) {
		target := "DB_PASSWORD='Revoke Secret' node-" + full64 + "-keep"
		shown := revokeDisplayTarget(target)
		recheckMustNotContain(t, "label display secret", shown, "Revoke Secret")
		recheckMustNotContain(t, "label display full hex", shown, full64)
		for _, want := range []string{"[REDACTED]", "node-" + full64[:8] + "...-keep"} {
			if !strings.Contains(shown, want) {
				t.Fatalf("label display missing %q: %q", want, shown)
			}
		}
		safeErr := revokeDisplayText("failed: "+target, target)
		recheckMustNotContain(t, "label error secret", safeErr, "Revoke Secret")
		recheckMustNotContain(t, "label error full hex", safeErr, full64)
		if !strings.Contains(safeErr, "[REDACTED]") || !strings.Contains(safeErr, "node-"+full64[:8]+"...-keep") {
			t.Fatalf("label error lost business/redaction text: %q", safeErr)
		}
	})

	t.Run("label/plain-unchanged", func(t *testing.T) {
		for _, label := range []string{"node-alpha-keep", "revoke-node-1", "my.lab_01"} {
			if got := revokeDisplayTarget(label); got != label {
				t.Fatalf("plain label %q changed to %q", label, got)
			}
		}
	})
}

func TestRecheckRevokeHistoryMixedBypass(t *testing.T) {
	full64 := strings.Repeat("ab", 32)
	full32 := strings.Repeat("1a", 16)
	upper64 := strings.ToUpper(full64)
	upper32 := strings.ToUpper(full32)
	sensitive := []string{
		"revoke " + full64 + " extra",
		"revoke 0x" + full64,
		"revoke node-" + full64 + "-keep",
		"Revoke " + full64,
		"REVOKE " + upper64,
		"Revoke 0x" + upper64,
		"revoke=\"" + full64 + "\"",
		"revoke='" + upper64 + "'",
		"revoke=" + full64,
		"REVOKE=\"" + upper64 + "\"",
		"revoke=\"" + full32 + "\"",
		"revoke=\"" + upper32 + "\"",
		"revoke " + full32 + " extra",
		"Revoke node-" + upper32 + "-keep",
		"revoke -y " + full64 + " extra",
		"revoke = " + full64,
		"revoke=\"abcdef12\"",
		// Conservative rule: any command line containing a full-key-sized hex
		// run is omitted from history, regardless of command spelling.
		"exec echo " + full64,
		"stat --hash node-" + full64 + "-keep",
		"ls 0x" + upper64,
	}
	safe := []string{"ls .", "exec echo hi", "revoke node-alpha-keep", "revoke -y node-alpha-keep", "stat --hash file"}
	for _, line := range sensitive {
		t.Run("sensitive/"+line, func(t *testing.T) {
			if historyLineRecordable(line) {
				t.Fatalf("history admission accepted mixed/case/assignment bypass: %q", line)
			}
		})
	}
	for _, line := range safe {
		t.Run("safe/"+line, func(t *testing.T) {
			if !historyLineRecordable(line) {
				t.Fatalf("safe history line unexpectedly dropped: %q", line)
			}
		})
	}

	t.Run("reload", func(t *testing.T) {
		histPath := filepath.Join(t.TempDir(), "history")
		initial := strings.Join(append(append([]string{}, sensitive...), safe...), "\n") + "\n"
		if err := os.WriteFile(histPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		ed := &lineEditor{out: io.Discard, prompt: "> "}
		ed.LoadHistory(histPath)
		joined := strings.Join(ed.hist, "\n")
		for _, bad := range []string{full64, full32, upper64, upper32} {
			recheckMustNotContain(t, "reloaded mixed history", joined, bad)
		}
		for _, want := range safe {
			if !strings.Contains(joined, want) {
				t.Fatalf("safe line %q missing after mixed reload: %q", want, joined)
			}
		}
		if b, err := os.ReadFile(histPath); err != nil || string(b) != initial {
			t.Fatalf("LoadHistory rewrote legacy mixed history file: %q err=%v", string(b), err)
		}
	})

	t.Run("record", func(t *testing.T) {
		histPath := filepath.Join(t.TempDir(), "history")
		ed := &lineEditor{histPath: histPath, raw: true, active: true, prompt: "> "}
		var out strings.Builder
		for _, line := range append(append([]string{}, sensitive...), safe...) {
			if _, done, err := feedAll(ed, line+"\r", &out); err != nil || !done {
				t.Fatalf("feed %q: done=%v err=%v", line, done, err)
			}
		}
		remembered := strings.Join(ed.hist, "\n")
		for _, bad := range []string{full64, full32, upper64, upper32} {
			recheckMustNotContain(t, "remembered mixed history", remembered, bad)
		}
		b, err := os.ReadFile(histPath)
		if err != nil {
			t.Fatal(err)
		}
		persisted := string(b)
		for _, bad := range []string{full64, full32, upper64, upper32} {
			recheckMustNotContain(t, "persisted mixed history", persisted, bad)
		}
		for _, want := range safe {
			if !strings.Contains(persisted, want) {
				t.Fatalf("safe line %q missing from persisted history: %q", want, persisted)
			}
		}
	})
}

func TestRecheckRevokeMixedTargetsCLIAndREPL(t *testing.T) {
	full64 := strings.Repeat("ab", 32)
	full32 := strings.Repeat("1a", 16)
	upper64 := strings.ToUpper(full64)
	baseArgs := func(hub *recheckCLIHub, audit string) []string {
		return []string{"--url", hub.url, "--tok", n1HexKey(0x5d), "--ca-cert", hub.ca, "--audit-log", audit}
	}

	t.Run("cli/json_gate_rejected_mixed_trailing", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "revoke", full64, "extra")
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitDenied {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitDenied, stdout, stderr)
		}
		disp := full64[:8] + "... extra"
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != false || m["errorCode"] != "confirm_required" {
			t.Fatalf("unexpected gate JSON: %s", stdout)
		}
		if g := jsonGate(t, m); g["cmd"] != disp {
			t.Fatalf("gate.cmd=%v want %q", g["cmd"], disp)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full64)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || entries[0].Decision != "confirm_required" {
			t.Fatalf("unexpected mixed gate audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("gate-rejected mixed target reached hub: %v", revokes)
		}
	})

	t.Run("cli/text_no_match_0x_full64", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "")
		work, _, audit, _, env := recheckChildDirs(t)
		target := "0x" + full64
		disp := "0x" + full64[:8] + "..."
		args := append(baseArgs(hub, audit), "--text", "-y", "revoke", target)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "nothing matched") || !strings.Contains(stdout, disp) {
			t.Fatalf("0x mixed display missing %q: %q", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full64)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK {
			t.Fatalf("unexpected 0x mixed audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != target {
			t.Fatalf("hub did not receive exact 0x target: %v", revokes)
		}
	})

	t.Run("cli/json_failure_label_embedded_full16", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		target := "node-" + full32 + "-keep"
		disp := "node-" + full32[:8] + "...-keep"
		hub.setRevoke(0, "revoke failed for "+target)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "-y", "revoke", target)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitFailed {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitFailed, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != false || m["errorCode"] != "failed" {
			t.Fatalf("unexpected failure JSON: %s", stdout)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || entries[0].OK || entries[0].ExitCode != exitFailed || strings.Contains(strings.ToLower(entries[0].Error), full32) {
			t.Fatalf("unexpected embedded label failure audit: %+v", entries)
		}
		if !strings.Contains(entries[0].Error, disp) {
			t.Fatalf("failure audit error missing masked label: %+v", entries[0])
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != target {
			t.Fatalf("hub did not receive exact embedded label target: %v", revokes)
		}
	})

	t.Run("cli/text_uppercase_mixed_trailer", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "")
		work, _, audit, _, env := recheckChildDirs(t)
		target := upper64 + " extra"
		disp := upper64[:8] + "... extra"
		args := append(baseArgs(hub, audit), "--text", "-y", "revoke", target)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitOK {
			t.Fatalf("exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stdout, disp) {
			t.Fatalf("uppercase mixed display missing %q: %q", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, upper64)
			recheckMustNotContain(t, where, text, full64)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), upper64)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full64)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK {
			t.Fatalf("unexpected uppercase mixed audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != target {
			t.Fatalf("hub did not receive exact uppercase mixed target: %v", revokes)
		}
	})

	t.Run("cli/unknown_assignment_form", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "revoke=\""+full64+"\"")
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitUsage {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitUsage, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("assignment-form unknown command reached hub: %v", revokes)
		}
		if entries := recheckReadClientAudit(t, audit); len(entries) != 0 {
			t.Fatalf("unknown assignment form wrote audit: %+v", entries)
		}
	})

	t.Run("cli/capitalized_revoke", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, _, env := recheckChildDirs(t)
		args := append(baseArgs(hub, audit), "--json", "Revoke", full64)
		stdout, stderr, code := runCLI(t, work, env, "", args...)
		if code != exitUsage {
			t.Fatalf("exit=%d want %d stdout=%s stderr=%s", code, exitUsage, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		if entries := recheckReadClientAudit(t, audit); len(entries) != 0 {
			t.Fatalf("capitalized unknown command wrote audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("capitalized unknown command reached hub: %v", revokes)
		}
	})

	t.Run("repl/gate_decline_mixed_trailing", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke " + full64 + " extra\nn\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		disp := full64[:8] + "... extra"
		if !strings.Contains(stdout, "[gate: confirm]") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL mixed gate display missing %q: %q", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full64)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Decision != "user_declined" || entries[0].Target != disp {
			t.Fatalf("unexpected REPL mixed decline audit: %+v", entries)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after mixed decline", string(b), full64)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("declined mixed revoke reached hub: %v", revokes)
		}
	})

	t.Run("repl/success_no_match_0x_full16", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		hub.setRevoke(0, "")
		work, _, audit, hist, env := recheckChildDirs(t)
		target := "0x" + full32
		disp := "0x" + full32[:8] + "..."
		stdin := "revoke -y " + target + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "nothing matched") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL 0x mixed display missing %q: %q", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full32)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full32)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || !entries[0].OK {
			t.Fatalf("unexpected REPL 0x mixed audit: %+v", entries)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after 0x mixed", string(b), full32)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != target {
			t.Fatalf("hub did not receive exact REPL 0x target: %v", revokes)
		}
	})

	t.Run("repl/failure_label_embedded_full64", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		target := "node-" + full64 + "-keep"
		disp := "node-" + full64[:8] + "...-keep"
		hub.setRevoke(0, "revoke failed for "+target)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke -y " + target + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "revoke:") || !strings.Contains(stdout, disp) {
			t.Fatalf("REPL embedded label display missing %q: %q", disp, stdout)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		raw, _ := os.ReadFile(audit)
		recheckMustNotContain(t, "actual client audit JSONL", string(raw), full64)
		entries := recheckFindClientAuditAction(t, audit, "revoke")
		if len(entries) != 1 || entries[0].Target != disp || entries[0].OK || strings.Contains(strings.ToLower(entries[0].Error), full64) {
			t.Fatalf("unexpected REPL embedded label audit: %+v", entries)
		}
		if !strings.Contains(entries[0].Error, disp) {
			t.Fatalf("REPL failure audit error missing masked label: %+v", entries[0])
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after embedded label failure", string(b), full64)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 1 || revokes[0] != target {
			t.Fatalf("hub did not receive exact REPL embedded label target: %v", revokes)
		}
	})

	t.Run("repl/assignment_form_prompt_and_history", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "revoke=\"" + full64 + "\"\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after assignment form", string(b), full64)
		}
		if entries := recheckReadClientAudit(t, audit); len(entries) != 0 {
			t.Fatalf("assignment-form unknown command wrote audit: %+v", entries)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("assignment-form unknown command reached hub: %v", revokes)
		}
	})

	t.Run("repl/capitalized_revoke_history", func(t *testing.T) {
		hub := newRecheckCLIHub(t)
		work, _, audit, hist, env := recheckChildDirs(t)
		stdin := "Revoke " + full64 + "\nquit\n"
		stdout, stderr, code := runCLI(t, work, env, stdin, baseArgs(hub, audit)...)
		if code != exitOK {
			t.Fatalf("REPL exit=%d want 0 stdout=%s stderr=%s", code, stdout, stderr)
		}
		for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
			recheckMustNotContain(t, where, text, full64)
		}
		if b, err := os.ReadFile(hist); err == nil {
			recheckMustNotContain(t, "REPL history after capitalized revoke", string(b), full64)
		}
		_, revokes, _ := hub.snapshot()
		if len(revokes) != 0 {
			t.Fatalf("capitalized unknown command reached hub: %v", revokes)
		}
	})
}

func TestRecheckReplLateErrMirrorRedacted(t *testing.T) {
	full64 := strings.Repeat("cd", 32)
	prefix := full64[:8] + "..."

	t.Run("asyncMsg mirror err and msg", func(t *testing.T) {
		h := newRecheckReplHarness(t)
		h.c.routeMsg(wa.Msg{T: "err", ID: "late-err-1", Msg: "revoke failed for " + full64})
		select {
		case m := <-h.c.msgCh:
			h.r.asyncMsg(m)
		case <-time.After(time.Second):
			t.Fatal("late err was not mirrored into msgCh")
		}
		out := h.out.String()
		recheckMustNotContain(t, "asyncMsg err", out, full64)
		for _, want := range []string{"[err]", prefix} {
			if !strings.Contains(out, want) {
				t.Fatalf("asyncMsg err output missing %q: %q", want, out)
			}
		}
		h.out.Reset()
		h.c.routeMsg(wa.Msg{T: "msg", ID: "late-msg-1", Msg: "agent note " + full64})
		select {
		case m := <-h.c.msgCh:
			h.r.asyncMsg(m)
		case <-time.After(time.Second):
			t.Fatal("late msg was not mirrored into msgCh")
		}
		out = h.out.String()
		recheckMustNotContain(t, "asyncMsg msg", out, full64)
		for _, want := range []string{"[agent]", prefix} {
			if !strings.Contains(out, want) {
				t.Fatalf("asyncMsg msg output missing %q: %q", want, out)
			}
		}
		if b, err := os.ReadFile(h.auditPath); err == nil {
			recheckMustNotContain(t, "asyncMsg audit", string(b), full64)
		}
	})

	t.Run("readLine consumes mirrored err before input", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inR.Close()
		defer inW.Close()
		consoleR, consoleW := io.Pipe()
		defer consoleR.Close()
		defer consoleW.Close()
		oldConsole, oldAudit := console, activeAudit
		console = consoleW
		auditPath := filepath.Join(t.TempDir(), "late-readline-audit.jsonl")
		activeAudit = &clientAuditLogger{path: auditPath, actor: "recheck-test", warn: io.Discard}
		t.Cleanup(func() {
			console = oldConsole
			activeAudit = oldAudit
		})

		c := &ctl{
			msgCh:  make(chan wa.Msg, 8),
			doneCh: make(chan struct{}),
			routes: map[string]*routeEnt{},
			agents: []wa.AgentInfo{{ID: "node1"}},
			cur:    "node1",
		}
		r := &replState{c: c, ed: &lineEditor{br: bufio.NewReader(inR), out: io.Discard, prompt: "lyko> "}}
		// No subscriber exists for this late ID: routeMsg mirrors the err into
		// msgCh exactly like a delayed hub reply after serverRequest returned.
		c.routeMsg(wa.Msg{T: "err", ID: "late-readline-1", Msg: "revoke failed for " + full64})
		type lineRes struct {
			line string
			err  error
		}
		done := make(chan lineRes, 1)
		go func() {
			l, err := r.readLine()
			done <- lineRes{l, err}
		}()
		lineCh := make(chan string, 16)
		go func() {
			br := bufio.NewReader(consoleR)
			for {
				s, err := br.ReadString('\n')
				if s != "" {
					lineCh <- s
				}
				if err != nil {
					return
				}
			}
		}()
		var transcript strings.Builder
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for !strings.Contains(transcript.String(), "[err]") {
			select {
			case s := <-lineCh:
				transcript.WriteString(s)
			case <-timer.C:
				t.Fatalf("readLine did not print mirrored err before input: %q", transcript.String())
			}
		}
		got := transcript.String()
		recheckMustNotContain(t, "readLine mirrored err", got, full64)
		if !strings.Contains(got, prefix) {
			t.Fatalf("readLine mirrored err missing masked prefix: %q", got)
		}
		if _, err := io.WriteString(inW, "quit\n"); err != nil {
			t.Fatalf("write quit to input pipe: %v", err)
		}
		select {
		case res := <-done:
			if res.err != nil || res.line != "quit" {
				t.Fatalf("readLine after mirrored err = %q, %v", res.line, res.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("readLine did not return after input was supplied")
		}
		if b, err := os.ReadFile(auditPath); err == nil {
			recheckMustNotContain(t, "readLine late err audit", string(b), full64)
		}
	})

	t.Run("raw shell remote err console audit recording", func(t *testing.T) {
		h := newShellHarness(t, strings.NewReader(""))
		recPath := h.r.shellRec.Path()
		h.r.asyncMsg(wa.Msg{T: "err", ID: h.r.shellID, Msg: "revoke failed for " + full64})
		out := h.out.String()
		recheckMustNotContain(t, "raw shell async err console", out, full64)
		if !strings.Contains(out, prefix) {
			t.Fatalf("raw shell async err missing masked prefix: %q", out)
		}
		entries := h.auditEntries(t)
		if len(entries) == 0 {
			t.Fatal("raw shell remote error did not write audit")
		}
		auditRaw, err := os.ReadFile(h.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		recheckMustNotContain(t, "raw shell async err audit", string(auditRaw), full64)
		recRaw, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		recheckMustNotContain(t, "raw shell async err recording", string(recRaw), full64)
	})
}

func TestRecheckRevokeRedactionBusinessFieldsUnchanged(t *testing.T) {
	const sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	type success struct {
		OK     bool   `json:"ok"`
		SHA256 string `json:"sha256"`
		Exit   int    `json:"exit"`
		Target string `json:"target"`
		Error  string `json:"error,omitempty"`
	}
	in := success{OK: true, SHA256: sha, Exit: 7, Target: "mysql -u root -p 'Keep Display Target' db"}
	want, err := marshalWithSchema(in)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(captureStdoutForTest(t, func() { emit(in) }))
	if got != string(want) {
		t.Fatalf("business output changed by revoke display work:\ngot:  %s\nwant: %s", got, want)
	}
	if !strings.Contains(got, `"sha256":"`+sha+`"`) || !strings.Contains(got, `"exit":7`) {
		t.Fatalf("file SHA or exit field semantics changed: %s", got)
	}
}
