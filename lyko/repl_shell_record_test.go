package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func readShellRecord(t *testing.T, path string) []shellRecordEvent {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read shell recording: %v", err)
	}
	var events []shellRecordEvent
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if ln == "" {
			continue
		}
		var ev shellRecordEvent
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("decode shell recording line %q: %v", ln, err)
		}
		events = append(events, ev)
	}
	return events
}

func resetShellHarnessToREPL(t *testing.T, h *replShellHarness) {
	t.Helper()
	if err := h.r.finishRawShell("test_reset", "test reset"); err != nil {
		t.Fatalf("close harness shell recorder: %v", err)
	}
}

func TestRawShellEntryRequiresExplicitUnsafeFlag(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)

	h.r.handleLine("shell")

	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("plain shell command was forwarded: %s", formatShellWire(msgs))
	}
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatalf("plain shell command entered raw shell: shellOn=%v recorder=%v", h.r.shellOn, h.r.shellRec != nil)
	}
	out := h.out.String()
	if !strings.Contains(out, "不安全") || !strings.Contains(out, "shell --unsafe") {
		t.Fatalf("plain shell did not explain explicit unsafe entry: %q", out)
	}
	if entries := h.auditEntries(t); len(entries) != 0 {
		t.Fatalf("plain shell command created audit entries: %+v", entries)
	}
}

func TestRawShellRecordingCapturesInputOutputAndEnd(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)

	h.r.handleLine("shell --unsafe")
	if !h.r.shellOn || h.r.shellRec == nil {
		t.Fatal("explicit shell --unsafe did not start raw shell")
	}
	sessionID := h.r.shellID
	recPath := h.r.shellRec.Path()
	if !strings.Contains(h.r.prompt(), "unsafe") {
		t.Fatalf("raw shell prompt is not marked unsafe: %q", h.r.prompt())
	}
	if out := h.out.String(); !strings.Contains(out, "UNSAFE RAW SHELL") || !strings.Contains(out, recPath) {
		t.Fatalf("raw shell banner missing warning or recording path: %q", out)
	}

	h.r.handleLine("whoami")
	h.r.asyncMsg(wa.Msg{T: "sout", ID: sessionID, D: "USER\r\n"})
	h.r.handleLine(":quit")
	if h.r.shellOn {
		t.Fatal(":quit did not leave raw shell")
	}

	msgs := h.barrier(t)
	if len(msgs) != 3 || msgs[0].T != "shell_start" || msgs[1].T != "sin" || msgs[2].T != "shell_stop" {
		t.Fatalf("unexpected raw shell message sequence: %s", formatShellWire(msgs))
	}
	if msgs[1].D != "whoami" || msgs[1].ID != sessionID {
		t.Fatalf("unexpected recorded shell command frame: %s", formatShellWire(msgs[1:2]))
	}
	if !strings.Contains(h.out.String(), "USER") {
		t.Fatalf("recorded shell output was not displayed: %q", h.out.String())
	}

	events := readShellRecord(t, recPath)
	if len(events) != 4 {
		t.Fatalf("expected 4 recording events, got %d: %+v", len(events), events)
	}
	if events[0].Event != "session_start" || events[0].Mode != shellRecordMode || events[0].Session != sessionID || events[0].Agent != "node1" {
		t.Fatalf("unexpected recording header: %+v", events[0])
	}
	if events[1].Event != "input" || events[1].Data != "whoami" || events[1].Decision != "unsafe_send" || events[1].GateTier != rawShellTier || events[1].GateRule != rawShellRule {
		t.Fatalf("unexpected recorded input: %+v", events[1])
	}
	if events[2].Event != "output" || events[2].Stream != "stdout" || events[2].Data != "USER\r\n" {
		t.Fatalf("unexpected recorded output: %+v", events[2])
	}
	if events[3].Event != "session_end" || events[3].Reason != "local_quit" {
		t.Fatalf("unexpected recorded end: %+v", events[3])
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(recPath)
		if err != nil {
			t.Fatalf("stat recording file: %v", err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("recording file is accessible to group/other: %o", fi.Mode().Perm())
		}
	} else {
		// Windows 上 Go 的 Chmod 只切换只读属性，不设置或校验 DACL；录制文件继承目标目录 ACL，
		// 无法用 os.FileMode 在此自动验证，部署要求见 docs/SECURITY_MODEL.md。
	}

	entries := h.auditEntries(t)
	if len(entries) != 3 {
		t.Fatalf("expected shell_open, the line audit for whoami and shell_close, got %d: %+v", len(entries), entries)
	}
	if entries[0].Action != "shell_open" || entries[0].Decision != "unsafe_flag" || entries[0].Session != sessionID || entries[0].Recording != recPath {
		t.Fatalf("unexpected shell_open audit entry: %+v", entries[0])
	}
	if entries[1].Session != sessionID || entries[1].Recording != recPath || entries[1].Decision != "unsafe_send" || entries[1].GateTier != rawShellTier || entries[1].GateRule != rawShellRule {
		t.Fatalf("line audit is not linked to the recording: %+v", entries[1])
	}
	if entries[2].Action != "shell_close" || entries[2].Decision != "local_quit" || !entries[2].OK || entries[2].Session != sessionID || entries[2].Recording != recPath {
		t.Fatalf("unexpected shell_close audit entry: %+v", entries[2])
	}
}

func TestRawShellRefusesWhenRecordingUnavailable(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	blocker, err := os.CreateTemp(t.TempDir(), "record-blocker-")
	if err != nil {
		t.Fatalf("create blocker file: %v", err)
	}
	blockerPath := blocker.Name()
	if err := blocker.Close(); err != nil {
		t.Fatalf("close blocker file: %v", err)
	}
	h.r.opts.shellRecordDir = filepath.Join(blockerPath, "sessions")

	h.r.handleLine("shell --unsafe")

	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("raw shell started without a recording sink: %s", formatShellWire(msgs))
	}
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("raw shell entered despite recording failure")
	}
	if out := h.out.String(); !strings.Contains(out, "无法开始会话录制") {
		t.Fatalf("recording failure was not shown: %q", out)
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 shell_open error audit, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Source != "repl-shell" || e.Action != "shell_open" || e.Decision != "error" || e.OK || e.ExitCode != exitFailed || e.Error == "" {
		t.Fatalf("unexpected recording failure audit: %+v", e)
	}
}

func TestRawShellStopsWhenRecorderUnavailable(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)

	h.r.handleLine("shell --unsafe")
	if h.r.shellRec == nil {
		t.Fatal("explicit shell --unsafe did not create recorder")
	}
	if err := h.r.shellRec.close("test_force_close", "recorder closed by test"); err != nil {
		t.Fatalf("close recorder early: %v", err)
	}

	h.r.handleLine("whoami")

	msgs := h.barrier(t)
	if len(msgs) != 2 || msgs[0].T != "shell_start" || msgs[1].T != "shell_stop" {
		t.Fatalf("closed recorder must abort before sin and stop remote shell, got %s", formatShellWire(msgs))
	}
	if h.r.shellOn {
		t.Fatal("recorder failure left raw shell enabled")
	}
	entries := h.auditEntries(t)
	if len(entries) != 3 {
		t.Fatalf("expected shell_open, recording error and shell_close audit, got %d: %+v", len(entries), entries)
	}
	if entries[0].Action != "shell_open" || entries[0].Decision != "unsafe_flag" || !entries[0].OK {
		t.Fatalf("unexpected shell_open audit entry: %+v", entries[0])
	}
	e := entries[1]
	if e.Source != "repl-shell" || e.Decision != "error" || e.OK || e.ExitCode != exitFailed || e.Target != "whoami" || e.Error == "" {
		t.Fatalf("unexpected recorder failure audit: %+v", e)
	}
	if c := entries[2]; c.Action != "shell_close" || c.Decision != "record_error" || !c.OK || c.ExitCode != exitOK {
		t.Fatalf("recorder failure did not emit shell_close record_error audit: %+v", c)
	}
}

func TestRawShellRecordingRedactsSecrets(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	recPath := h.r.shellRec.Path()

	h.r.handleLine("echo --pass supersecret")
	h.r.asyncMsg(wa.Msg{T: "sout", ID: "sh-test-1", D: "token=ghp_1234567890abcdefghij123456\r\n"})
	if msgs := h.barrier(t); len(msgs) != 1 || msgs[0].T != "sin" || msgs[0].D != "echo --pass supersecret" {
		t.Fatalf("raw shell input was modified before sending: %s", formatShellWire(msgs))
	}

	events := readShellRecord(t, recPath)
	if len(events) < 3 {
		t.Fatalf("expected recording events, got %+v", events)
	}
	var inputData, outputData string
	for _, ev := range events {
		switch ev.Event {
		case "input":
			inputData += ev.Data
		case "output":
			outputData += ev.Data
		}
	}
	if strings.Contains(inputData, "supersecret") || !strings.Contains(inputData, "[REDACTED]") {
		t.Fatalf("recorded input was not redacted: %q", inputData)
	}
	if strings.Contains(outputData, "ghp_1234567890abcdefghij123456") || !strings.Contains(outputData, "[REDACTED]") {
		t.Fatalf("recorded output was not redacted: %q", outputData)
	}
}

func TestShellRecordDirFlag(t *testing.T) {
	var o options
	cmd, _, err := parseArgs([]string{"--shell-record-dir", filepath.Join("record", "sessions"), "repl"}, &o)
	if err != nil {
		t.Fatalf("parse --shell-record-dir: %v", err)
	}
	if cmd != "repl" || o.shellRecordDir != filepath.Join("record", "sessions") {
		t.Fatalf("unexpected parsed options: cmd=%q dir=%q", cmd, o.shellRecordDir)
	}
}

func TestShellRecordDirConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"shellRecordDir":"config-recordings"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("LYKO_SHELL_RECORD_DIR", "")

	o := &options{configPath: cfgPath}
	if err := applyConfigAndEnv(o); err != nil {
		t.Fatalf("apply config: %v", err)
	}
	if o.shellRecordDir != "config-recordings" {
		t.Fatalf("config shellRecordDir not applied: %q", o.shellRecordDir)
	}

	t.Setenv("LYKO_SHELL_RECORD_DIR", "env-recordings")
	o = &options{configPath: cfgPath}
	if err := applyConfigAndEnv(o); err != nil {
		t.Fatalf("apply env config: %v", err)
	}
	if o.shellRecordDir != "env-recordings" {
		t.Fatalf("env LYKO_SHELL_RECORD_DIR did not override config: %q", o.shellRecordDir)
	}

	o = &options{configPath: cfgPath, shellRecordDir: "flag-recordings"}
	if err := applyConfigAndEnv(o); err != nil {
		t.Fatalf("apply flag config: %v", err)
	}
	if o.shellRecordDir != "flag-recordings" {
		t.Fatalf("CLI shellRecordDir did not override env/config: %q", o.shellRecordDir)
	}
}
