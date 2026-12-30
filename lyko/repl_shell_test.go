package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	wa "github.com/carbon-wolf/lykos/common"
)

// lockedBuffer 允许异步输出与测试主协程安全共享 REPL 输出。
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type replShellHarness struct {
	r         *replState
	c         *ctl
	out       *lockedBuffer
	client    *websocket.Conn
	wire      chan *wa.Msg
	auditPath string
	recDir    string
}

// newShellHarness 用真实的本机 WebSocket 对端捕获 sin/shell_stop，审计写入临时 JSONL。
// 测试默认模拟真实 TTY；需要验证非 TTY 准入时由用例显式改写 shellTTY。
func newShellHarness(t *testing.T, input io.Reader) *replShellHarness {
	t.Helper()

	baseDir := t.TempDir()
	h := &replShellHarness{
		out:       &lockedBuffer{},
		wire:      make(chan *wa.Msg, 32),
		auditPath: filepath.Join(baseDir, "audit.jsonl"),
		recDir:    filepath.Join(baseDir, "sessions"),
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			m, err := wa.DecodeMsg(b)
			if err != nil {
				continue
			}
			h.wire <- m
		}
	}))
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
	client, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		srv.Close()
		t.Fatalf("dial test websocket: %v", err)
	}

	oldConsole, oldAudit := console, activeAudit
	console = h.out
	activeAudit = newClientAuditLogger(h.auditPath)
	t.Cleanup(func() {
		_ = client.Close()
		srv.Close()
		console = oldConsole
		activeAudit = oldAudit
	})

	c := &ctl{
		conn:   client,
		msgCh:  make(chan wa.Msg, 8),
		agents: []wa.AgentInfo{{ID: "node1"}},
		cur:    "node1",
	}
	rec, err := newShellRecorder(h.recDir, "node1", "sh-test-1")
	if err != nil {
		t.Fatalf("create test shell recorder: %v", err)
	}
	ed := &lineEditor{br: bufio.NewReader(input), out: h.out, prompt: "unsafe-sh> "}
	h.client = client
	h.c = c
	h.r = &replState{
		c: c, ed: ed, opts: &options{shellRecordDir: h.recDir},
		shellOn: true, shellID: "sh-test-1", shellRec: rec,
		shellTTY: func() bool { return true },
	}
	t.Cleanup(func() {
		if h.r != nil {
			h.r.finishRawShellReport("test_cleanup", "test ended")
		}
	})
	return h
}

func (h *replShellHarness) setInputString(s string) {
	h.r.ed.br = bufio.NewReader(strings.NewReader(s))
}

// barrier 在客户端→服务端方向发送一条哨兵消息；由于 WebSocket 有序，
// 收到哨兵之前捕获的消息必然是 handleLine 实际发出的全部消息。
func (h *replShellHarness) barrier(t *testing.T) []*wa.Msg {
	t.Helper()
	sentinel := &wa.Msg{T: "__repl_test_barrier__", ID: "barrier"}
	if err := h.client.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(sentinel)); err != nil {
		t.Fatalf("write wire barrier: %v", err)
	}
	var msgs []*wa.Msg
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case m := <-h.wire:
			if m.T == sentinel.T && m.ID == sentinel.ID {
				return msgs
			}
			msgs = append(msgs, m)
		case <-timer.C:
			t.Fatal("timed out waiting for websocket barrier")
			return nil
		}
	}
}

func (h *replShellHarness) auditEntries(t *testing.T) []clientAuditEntry {
	t.Helper()
	b, err := os.ReadFile(h.auditPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read audit log: %v", err)
	}
	var entries []clientAuditEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		var e clientAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode audit line %q: %v", ln, err)
		}
		entries = append(entries, e)
	}
	return entries
}

func formatShellWire(msgs []*wa.Msg) string {
	parts := make([]string, 0, len(msgs))
	for _, m := range msgs {
		parts = append(parts, fmt.Sprintf("{T:%q Agent:%q ID:%q D:%q}", m.T, m.Agent, m.ID, m.D))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func TestReplShell_RawLinesSentWithoutPerLineGate(t *testing.T) {
	cases := []string{
		"git branch newbranch",
		"powershell",
		"echo ' & whoami & rem '",
		"echo %X%",
		"rd /s /q ^",
	}
	for _, line := range cases {
		t.Run(line, func(t *testing.T) {
			h := newShellHarness(t, strings.NewReader(""))

			h.r.handleLine(line)

			msgs := h.barrier(t)
			if len(msgs) != 1 || msgs[0].T != "sin" || msgs[0].D != line {
				t.Fatalf("raw shell line was gated or altered: %s", formatShellWire(msgs))
			}
			if strings.Contains(h.out.String(), "Proceed?") || strings.Contains(h.out.String(), "[gate:") {
				t.Fatalf("raw shell line unexpectedly hit per-line gate: %q", h.out.String())
			}
			entries := h.auditEntries(t)
			if len(entries) != 1 {
				t.Fatalf("expected 1 raw line audit entry, got %d: %+v", len(entries), entries)
			}
			e := entries[0]
			if e.Source != "repl-shell" || e.Action != "exec" || e.GateTier != rawShellTier || e.GateRule != rawShellRule || e.Decision != "unsafe_send" || !e.OK || e.ExitCode != exitOK {
				t.Fatalf("unexpected raw line audit entry: %+v", e)
			}
			if e.Session != "sh-test-1" || e.Recording == "" {
				t.Fatalf("raw line audit missing session/recording: %+v", e)
			}
		})
	}
}

func TestReplShell_ExactWirePayloadAndRedactedAudit(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	line := `echo "a  b" --pass supersecret`

	h.r.handleLine(line)

	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "sin" {
		t.Fatalf("expected exactly one sin, got %s", formatShellWire(msgs))
	}
	if msgs[0].Agent != "node1" || msgs[0].ID != "sh-test-1" || msgs[0].D != line {
		t.Fatalf("wire payload changed after raw handling: got %s, want D=%q", formatShellWire(msgs), line)
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 audit entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl-shell" || e.Decision != "unsafe_send" || !e.OK || e.ExitCode != exitOK {
		t.Fatalf("unexpected raw audit entry: %+v", e)
	}
	if strings.Contains(e.Target, "supersecret") || !strings.Contains(e.Target, "[REDACTED]") {
		t.Fatalf("audit target was not redacted: %q", e.Target)
	}
}

func TestReplShell_LocalControlsStayLocal(t *testing.T) {
	t.Run("clear", func(t *testing.T) {
		h := newShellHarness(t, strings.NewReader(""))

		h.r.handleLine(":clear")

		if msgs := h.barrier(t); len(msgs) != 0 {
			t.Fatalf("local clear control crossed the wire: %s", formatShellWire(msgs))
		}
		if entries := h.auditEntries(t); len(entries) != 0 {
			t.Fatalf("local clear control produced shell audit entries: %+v", entries)
		}
		if !h.r.shellOn {
			t.Fatal("local clear control left shell mode")
		}
	})
	for _, line := range []string{":quit", ":q", "exit"} {
		t.Run(line, func(t *testing.T) {
			h := newShellHarness(t, strings.NewReader(""))
			recPath := h.r.shellRec.Path()

			h.r.handleLine(line)

			msgs := h.barrier(t)
			if len(msgs) != 1 || msgs[0].T != "shell_stop" || msgs[0].Agent != "node1" || msgs[0].ID != "sh-test-1" {
				t.Fatalf("local quit control sent unexpected messages: %s", formatShellWire(msgs))
			}
			entries := h.auditEntries(t)
			if len(entries) != 1 {
				t.Fatalf("local quit control should produce exactly one shell_close audit entry, got %d: %+v", len(entries), entries)
			}
			e := entries[0]
			if e.Source != "repl-shell" || e.Action != "shell_close" || e.Decision != "local_quit" || !e.OK || e.ExitCode != exitOK {
				t.Fatalf("unexpected local-quit close audit entry: %+v", e)
			}
			if e.Agent != "node1" || e.Session != "sh-test-1" || e.Recording != recPath {
				t.Fatalf("local-quit close audit missing metadata: %+v", e)
			}
			if h.r.shellOn {
				t.Fatal("local quit control left shell mode enabled")
			}
		})
	}
}

func TestRawShellEntryRequiresRealTTY(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	h.r.shellTTY = func() bool { return false }

	h.r.handleLine("shell --unsafe")

	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("raw shell started without a real TTY: %s", formatShellWire(msgs))
	}
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("raw shell entered without a real TTY")
	}
	if !strings.Contains(h.out.String(), "real interactive TTY") {
		t.Fatalf("non-TTY refusal was not shown: %q", h.out.String())
	}
	if entries := h.auditEntries(t); len(entries) != 0 {
		t.Fatalf("non-TTY refusal created shell_start/open audit entries: %+v", entries)
	}
}

func TestRawShellEntryRefusesJSONMode(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	h.r.opts.json = true

	h.r.handleLine("shell --unsafe")

	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("raw shell started in --json mode: %s", formatShellWire(msgs))
	}
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("raw shell entered in --json mode")
	}
	if !strings.Contains(h.out.String(), "--json") {
		t.Fatalf("--json refusal was not shown: %q", h.out.String())
	}
}

func TestRawShellEntryStartsWithoutExtraPrompt(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	h.r.opts.yes = true
	h.setInputString("n\n")

	h.r.handleLine("shell --unsafe")

	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "shell_start" {
		t.Fatalf("explicit shell --unsafe did not enter raw shell directly: %s", formatShellWire(msgs))
	}
	if !h.r.shellOn || h.r.shellRec == nil {
		t.Fatal("explicit shell --unsafe did not activate raw shell and recorder")
	}
	out := h.out.String()
	if !strings.Contains(out, "逐行") || !strings.Contains(out, "脱敏录制") {
		t.Fatalf("entry warning did not explain no per-line gate and recording: %q", out)
	}
	if strings.Contains(out, "Proceed?") {
		t.Fatalf("raw shell entry still emitted the removed extra confirmation prompt: %q", out)
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Action != "shell_open" || entries[0].Decision != "unsafe_flag" || !entries[0].OK {
		t.Fatalf("unexpected entry audit entries: %+v", entries)
	}
}

func TestReplShell_PreservesWhitespaceAndBlankLines(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	lines := []string{"  dir  ", "set x=1 ", "", "   ", "\tdir\t"}

	for _, line := range lines {
		h.r.handleLine(line)
	}

	msgs := h.barrier(t)
	if len(msgs) != len(lines) {
		t.Fatalf("expected every raw input line (including blank lines) to be sent, got %s", formatShellWire(msgs))
	}
	for i, want := range lines {
		if msgs[i].T != "sin" || msgs[i].D != want {
			t.Fatalf("line %d was altered before send: got %q, want %q", i, msgs[i].D, want)
		}
	}
	entries := h.auditEntries(t)
	if len(entries) != len(lines) {
		t.Fatalf("expected %d raw line audit entries, got %d: %+v", len(lines), len(entries), entries)
	}
	events := readShellRecord(t, h.r.shellRec.Path())
	var inputs []string
	for _, ev := range events {
		if ev.Event == "input" {
			inputs = append(inputs, ev.Data)
		}
	}
	if len(inputs) != len(lines) {
		t.Fatalf("expected %d recorded inputs, got %d: %q", len(lines), len(inputs), inputs)
	}
	for i, want := range lines {
		if inputs[i] != want {
			t.Fatalf("recorded input %d was altered: got %q, want %q", i, inputs[i], want)
		}
	}
}

func TestRawShellTTYDefaultPathRejectsPipes(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("create pipe: %v", err)
	}
	defer pr.Close()
	defer pw.Close()

	if rawShellTTYFromFiles(pr, os.Stdout) {
		t.Fatal("default TTY predicate accepted a pipe on stdin")
	}
	if rawShellTTYFromFiles(os.Stdin, pw) {
		t.Fatal("default TTY predicate accepted a pipe on stdout")
	}
	if got, want := (&replState{}).rawShellTTY(), rawShellTTYFromFiles(os.Stdin, os.Stdout); got != want {
		t.Fatalf("default rawShellTTY()=%v does not use the stdin/stdout TTY predicate (%v)", got, want)
	}
}

func TestRawShellTTYPredicateTruthTable(t *testing.T) {
	for _, tc := range []struct {
		stdinTTY  bool
		stdoutTTY bool
		want      bool
	}{
		{false, false, false},
		{false, true, false},
		{true, false, false},
		{true, true, true},
	} {
		if got := rawShellTTYFor(tc.stdinTTY, tc.stdoutTTY); got != tc.want {
			t.Errorf("rawShellTTYFor(stdin=%v, stdout=%v)=%v, want %v", tc.stdinTTY, tc.stdoutTTY, got, tc.want)
		}
	}
}
