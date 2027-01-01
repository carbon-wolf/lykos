package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestAgentSupportsPTY(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"litenode/0.5.0", true},
		{"litenode/0.10.0", true},
		{"litenode/1.0.0", true},
		{"litenode/0.5.0-dev", true},
		{"litenode/0.4.9", false},
		{"litenode/0.4.0", false},
		{"litenode/0.5", false},
		{"litenode/0.5.bad", false},
		{"litenode/0.5.0.1", false},
		{"litenode/", false},
		{"lykod/0.5.0", false},
		{"3.0", false},
		{"3.0+conpty", true},
		{"3.0+conpty-unknown", false},
		{"0.5.0", false},
		{"", false},
	}
	for _, tc := range cases {
		a := &wa.AgentInfo{ID: "n", Ver: tc.ver}
		if got := agentSupportsPTY(a); got != tc.want {
			t.Fatalf("agentSupportsPTY(%q)=%v want %v", tc.ver, got, tc.want)
		}
	}
	if agentSupportsPTY(nil) {
		t.Fatal("nil agent reported PTY support")
	}
}

func pinPTYSizeForTest(t *testing.T) {
	t.Helper()
	old := ptyTerminalSizeFn
	ptyTerminalSizeFn = func() (int, int, bool) { return 0, 0, false }
	t.Cleanup(func() { ptyTerminalSizeFn = old })
}

func TestRawShellAutoSelectsPTYForLitenode05(t *testing.T) {
	pinPTYSizeForTest(t)
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	h.r.ed.raw = true
	h.r.ed.inCh = make(chan byte, 8)
	h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.5.0"}})

	h.r.handleLine("shell --unsafe")
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].Agent != "node1" {
		t.Fatalf("unexpected PTY shell_start: %s", formatShellWire(msgs))
	}
	start := msgs[0]
	if start.State != "pty" {
		t.Fatalf("litenode 0.5.0 did not auto-select PTY: state=%q", start.State)
	}
	if _, _, ok := parsePTYSizeForTest(start.D); !ok {
		t.Fatalf("PTY shell_start missing initial size: %q", start.D)
	}
	if !h.r.shellOn || !h.r.shellPTY || h.r.shellRec == nil {
		t.Fatal("PTY shell did not activate shellOn/shellPTY/recorder")
	}
	if !strings.Contains(h.out.String(), "PTY") {
		t.Fatalf("PTY entry banner missing: %q", h.out.String())
	}
	recPath := h.r.shellRec.Path()
	h.r.finishRawShellReport("test_close", "test done")
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mode":"unsafe-raw-pty"`) {
		t.Fatalf("PTY recording mode missing: %s", raw)
	}
}

func parsePTYSizeForTest(s string) (int, int, bool) {
	var cols, rows int
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			for _, c := range s[:i] {
				if c < '0' || c > '9' {
					return 0, 0, false
				}
				cols = cols*10 + int(c-'0')
			}
			for _, c := range s[i+1:] {
				if c < '0' || c > '9' {
					return 0, 0, false
				}
				rows = rows*10 + int(c-'0')
			}
			return cols, rows, cols > 0 && rows > 0
		}
	}
	return 0, 0, false
}

func TestRawShellModeSelection(t *testing.T) {
	t.Run("old node auto falls back to line", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		resetShellHarnessToREPL(t, h)
		h.r.ed.raw = true
		h.r.ed.inCh = make(chan byte, 8)
		h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.4.0"}})
		h.r.handleLine("shell --unsafe")
		msgs := h.barrier(t)
		if len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].State != "" || msgs[0].D != "" {
			t.Fatalf("old node did not fall back to line mode: %s", formatShellWire(msgs))
		}
		if !h.r.shellOn || h.r.shellPTY {
			t.Fatal("line mode flags wrong after fallback")
		}
		h.r.finishRawShellReport("test_close", "done")
	})
	t.Run("explicit line on litenode 0.5", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		resetShellHarnessToREPL(t, h)
		h.r.ed.raw = true
		h.r.ed.inCh = make(chan byte, 8)
		h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.5.0"}})
		h.r.handleLine("shell --unsafe --line")
		msgs := h.barrier(t)
		if len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].State != "" {
			t.Fatalf("--line did not force line mode: %s", formatShellWire(msgs))
		}
		if h.r.shellPTY {
			t.Fatal("--line entered PTY mode")
		}
		h.r.finishRawShellReport("test_close", "done")
	})
	t.Run("explicit pty on old node refused", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		resetShellHarnessToREPL(t, h)
		h.r.ed.raw = true
		h.r.ed.inCh = make(chan byte, 8)
		h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.4.0"}})
		h.r.handleLine("shell --unsafe --pty")
		msgs := h.barrier(t)
		if len(msgs) != 0 {
			t.Fatalf("--pty on old node sent messages: %s", formatShellWire(msgs))
		}
		if h.r.shellOn || h.r.shellPTY {
			t.Fatal("--pty on old node entered shell")
		}
		if !strings.Contains(h.out.String(), "0.5.0") {
			t.Fatalf("missing PTY capability refusal: %q", h.out.String())
		}
	})
	t.Run("without raw pump auto stays line", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		resetShellHarnessToREPL(t, h)
		h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.5.0"}})
		h.r.handleLine("shell --unsafe")
		msgs := h.barrier(t)
		if len(msgs) != 1 || msgs[0].T != "shell_start" || msgs[0].State != "" {
			t.Fatalf("missing raw pump did not fall back to line mode: %s", formatShellWire(msgs))
		}
		h.r.finishRawShellReport("test_close", "done")
	})
}

func TestPTYInputRawRecordingAndAudit(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	h.r.shellPTY = true
	data := []byte("echo a\r\x03\x1b[A")
	h.r.sendPTYInput(h.c, data)
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "sin" || msgs[0].D != string(data) {
		t.Fatalf("PTY input was altered or gated: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Decision != "unsafe_send" || entries[0].Session != "sh-test-1" {
		t.Fatalf("unexpected PTY input audit: %+v", entries)
	}
	recPath := h.r.shellRec.Path()
	h.r.finishRawShell("test_close", "done")
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	// The recorder stores every input chunk as a redacted JSONL event.
	var foundInput bool
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev shellRecordEvent
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("decode recording: %v", err)
		}
		if ev.Event == "input" && ev.Data == "[PTY input redacted]" && ev.GateRule == shellRecordModePTY {
			foundInput = true
		}
	}
	if !foundInput || strings.Contains(string(raw), "echo a") {
		t.Fatalf("missing masked PTY input event or raw keystrokes in recording")
	}
}

func TestPTYShellLoopRawOutputExitAndDetach(t *testing.T) {
	t.Run("raw output and remote exit", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		h.r.shellPTY = true
		h.r.ed.inCh = make(chan byte, 16)
		h.r.ed.raw = true
		done := make(chan struct{})
		go func() {
			h.r.runPTYShell()
			close(done)
		}()
		// Raw input bytes, including Ctrl-C and an escape sequence, must be sent
		// verbatim without the line shell's newline appending.
		in := []byte("ls\r\x03\x1b[A")
		for _, b := range in {
			h.r.ed.inCh <- b
		}
		var got []byte
		deadline := time.After(3 * time.Second)
		for len(got) < len(in) {
			select {
			case m := <-h.wire:
				if m.T == "sin" && m.ID == "sh-test-1" {
					got = append(got, []byte(m.D)...)
				}
			case <-deadline:
				t.Fatalf("timeout waiting for PTY input; got %q", got)
			}
		}
		if string(got) != string(in) {
			t.Fatalf("PTY input changed on wire: got %q want %q", got, in)
		}
		esc := "\x1b[31mHELLO\x1b[0m\r\n"
		h.c.msgCh <- wa.Msg{T: "sout", ID: "sh-test-1", D: esc}
		end := time.Now().Add(2 * time.Second)
		for !strings.Contains(h.out.String(), "HELLO") {
			if time.Now().After(end) {
				t.Fatalf("PTY output not rendered: %q", h.out.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !strings.Contains(h.out.String(), "\x1b[31mHELLO\x1b[0m\r\n") {
			t.Fatalf("PTY output was normalized instead of passed through: %q", h.out.String())
		}
		h.c.msgCh <- wa.Msg{T: "shell_exit", ID: "sh-test-1"}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("PTY loop did not exit after shell_exit")
		}
		if h.r.shellOn || h.r.shellPTY {
			t.Fatal("PTY state left active after remote exit")
		}
		after := h.out.String()
		if !strings.Contains(after, "\x1b[2J") || !strings.Contains(after, "lyko REPL —") {
			t.Fatalf("clean PTY exit did not clear screen and redraw REPL banner: %q", after)
		}
	})

	t.Run("Ctrl-] detaches and stops remote", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		h.r.shellPTY = true
		h.r.ed.raw = true
		h.r.ed.inCh = make(chan byte, 8)
		done := make(chan struct{})
		go func() {
			h.r.runPTYShell()
			close(done)
		}()
		h.r.ed.inCh <- 0x1d
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("PTY loop did not exit on Ctrl-]")
		}
		msgs := h.barrier(t)
		if len(msgs) != 1 || msgs[0].T != "shell_stop" || msgs[0].ID != "sh-test-1" {
			t.Fatalf("Ctrl-] did not stop the remote shell: %s", formatShellWire(msgs))
		}
		if h.r.shellOn || h.r.shellPTY || h.r.shellRec != nil {
			t.Fatal("Ctrl-] left shell state active")
		}
		if !strings.Contains(h.out.String(), "\x1b[2J") || !strings.Contains(h.out.String(), "lyko REPL —") {
			t.Fatalf("Ctrl-] detach did not clear screen and redraw REPL banner: %q", h.out.String())
		}
	})

	t.Run("error exit preserves error and does not clear", func(t *testing.T) {
		pinPTYSizeForTest(t)
		h := newShellHarness(t, strings.NewReader(""))
		h.r.shellPTY = true
		h.r.ed.raw = true
		h.r.ed.inCh = make(chan byte, 8)
		done := make(chan struct{})
		go func() {
			h.r.runPTYShell()
			close(done)
		}()
		h.c.msgCh <- wa.Msg{T: "err", ID: "sh-test-1", Msg: "boom"}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("PTY loop did not exit after remote err")
		}
		after := h.out.String()
		if !strings.Contains(after, "boom") {
			t.Fatalf("remote error was lost: %q", after)
		}
		if strings.Contains(after, "\x1b[2J") || strings.Contains(after, "lyko REPL —") {
			t.Fatalf("error exit cleared the screen and hid the error: %q", after)
		}
	})
}

func TestPTYInputPrivacy(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	h.r.shellPTY = true
	path := h.r.shellRec.Path()
	chunks := []string{"pass", "word=", r0cMarker[:6], r0cMarker[6:], "\r"}
	for _, chunk := range chunks {
		h.r.sendPTYInput(h.c, []byte(chunk))
	}
	wire := h.barrier(t)
	if len(wire) != len(chunks) {
		t.Fatal("missing input frames")
	}
	for i, m := range wire {
		if m.T != "sin" || m.D != chunks[i] {
			t.Fatal("input changed on wire")
		}
	}
	if err := h.r.finishRawShell("test", ""); err != nil {
		t.Fatal(err)
	}
	var audit, record strings.Builder
	for _, e := range h.auditEntries(t) {
		audit.WriteString(e.Target)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e shellRecordEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Event == "input" {
			record.WriteString(e.Data)
		}
	}
	r0cClean(t, "reassembled PTY input audit", audit.String())
	r0cClean(t, "reassembled PTY recording", record.String())
}

func TestPTYSessionBoundaries(t *testing.T) {
	for _, scenario := range []string{"terminal closed", "agent replaced", "target changed back", "recorder closed", "resize"} {
		t.Run(scenario, func(t *testing.T) {
			pinPTYSizeForTest(t)
			h := newShellHarness(t, strings.NewReader(""))
			resetShellHarnessToREPL(t, h)
			h.r.ed.raw = true
			h.r.ed.inCh = make(chan byte, 8)
			info := wa.AgentInfo{ID: "node1", Ver: "litenode/0.5.0", Since: 1}
			h.c.setAgents([]wa.AgentInfo{info})
			h.r.handleLine("shell --unsafe --pty")
			frames := h.barrier(t)
			if len(frames) != 1 || frames[0].State != "pty" {
				t.Fatal("missing start")
			}
			id := frames[0].ID
			switch scenario {
			case "terminal closed":
				close(h.r.ed.inCh)
				h.r.runPTYShell()
			case "target changed back":
				h.c.setCurrentAgent("node2")
				h.c.setCurrentAgent("node1")
				h.r.sendPTYInput(h.c, []byte("x"))
			case "agent replaced":
				info.Since++
				h.c.setAgents([]wa.AgentInfo{info})
				h.r.sendPTYInput(h.c, []byte("x"))
			case "recorder closed":
				if err := h.r.shellRec.close("test", ""); err != nil {
					t.Fatal(err)
				}
				h.r.sendPTYInput(h.c, []byte("x"))
			case "resize":
				h.r.sendPTYResize(h.c, 120, 36)
				frames = h.barrier(t)
				if len(frames) != 1 || frames[0].T != "sin" || frames[0].State != "resize" || frames[0].D != "120,36" || frames[0].ID != id {
					t.Fatal("bad resize")
				}
				return
			}
			frames = h.barrier(t)
			if h.r.shellOn || h.r.shellRec != nil {
				t.Fatal("stale PTY still active")
			}
			if scenario == "agent replaced" || scenario == "target changed back" {
				if len(frames) != 0 {
					t.Fatal("sent frame to replacement agent")
				}
			} else if len(frames) != 1 || frames[0].T != "shell_stop" || frames[0].ID != id {
				t.Fatal("expected only shell_stop")
			}
		})
	}
}

func TestPTYAdmission(t *testing.T) {
	for _, scenario := range []string{"pipe", "json", "no unsafe", "no pump", "conflicting modes", "repeated mode"} {
		t.Run(scenario, func(t *testing.T) {
			h := newShellHarness(t, strings.NewReader(""))
			resetShellHarnessToREPL(t, h)
			h.r.ed.raw = true
			h.r.ed.inCh = make(chan byte, 8)
			h.c.setAgents([]wa.AgentInfo{{ID: "node1", Ver: "litenode/0.5.0"}})
			line := "shell --unsafe --pty"
			switch scenario {
			case "pipe":
				h.r.shellTTY = func() bool { return false }
			case "json":
				h.r.opts.json = true
			case "no unsafe":
				line = "shell --pty"
			case "no pump":
				h.r.ed.inCh = nil
			case "conflicting modes":
				line += " --line"
			case "repeated mode":
				line += " --pty"
			}
			h.r.handleLine(line)
			if len(h.barrier(t)) != 0 || h.r.shellOn || h.r.shellRec != nil {
				t.Fatal("unsafe PTY admission")
			}
		})
	}
}
