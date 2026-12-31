package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func (w *lockedBuffer) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Reset()
}

func assertNoSecretsIn(t *testing.T, label, text string, secrets []string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("%s leaked secret %q in %q", label, secret, text)
		}
	}
}

func sampleSecretList(samples []wa.RedactionSample) []string {
	var out []string
	for _, s := range samples {
		out = append(out, s.Secrets...)
	}
	return out
}

func TestN1ClientRedactionMatchesSharedSamples(t *testing.T) {
	samples := wa.RedactionSamples()
	if len(samples) == 0 {
		t.Fatal("expected shared redaction samples")
	}
	for _, sample := range samples {
		for label, out := range map[string]string{
			"redactSecrets":        redactSecrets(sample.Input),
			"redactSecretPatterns": redactSecretPatterns(sample.Input),
		} {
			assertNoSecretsIn(t, label+"/"+sample.Name, out, sample.Secrets)
			if !strings.Contains(out, "[REDACTED]") {
				t.Errorf("%s/%s: missing [REDACTED] in %q", label, sample.Name, out)
			}
		}
	}
}

func TestN1ClientAuditLoggerRedactsEveryField(t *testing.T) {
	for _, sample := range wa.RedactionSamples() {
		t.Run(sample.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			l := newClientAuditLogger(path)
			if l == nil {
				t.Fatal("expected logger")
			}
			l.warn = io.Discard
			in := sample.Input
			l.Log(clientAuditEntry{
				Source: in, Actor: in, Agent: in, Action: in, Target: in,
				Session: in, Recording: in, GateTier: in, GateRule: in,
				Decision: in, OK: false, ExitCode: exitDenied, Error: in,
			})
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			assertNoSecretsIn(t, "raw audit jsonl", string(b), sample.Secrets)
			var got clientAuditEntry
			if err := json.Unmarshal(bytes.TrimSpace(b), &got); err != nil {
				t.Fatalf("decode audit entry: %v", err)
			}
			for name, field := range map[string]string{
				"source": got.Source, "actor": got.Actor, "agent": got.Agent, "action": got.Action,
				"target": got.Target, "session": got.Session, "recording": got.Recording,
				"gateTier": got.GateTier, "gateRule": got.GateRule, "decision": got.Decision, "error": got.Error,
			} {
				assertNoSecretsIn(t, "audit field "+name, field, sample.Secrets)
				if field == "" {
					t.Errorf("audit field %s unexpectedly empty", name)
				}
			}
		})
	}
}

func TestN1ClientAuditWriteFailureIsObservable(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	l1 := newClientAuditLogger(filepath.Join(blocker, "audit.jsonl"))
	var warn1 bytes.Buffer
	l1.warn = &warn1
	l1.Log(clientAuditEntry{Source: "cli", Action: "exec", Target: "echo hi", Error: "x"})
	if strings.TrimSpace(warn1.String()) == "" {
		t.Fatal("audit directory creation failure was silent")
	}
	if !strings.Contains(strings.ToLower(warn1.String()), "audit") {
		t.Fatalf("audit warning does not identify the audit log: %q", warn1.String())
	}

	l2 := newClientAuditLogger(dir) // opening a directory as a log file must fail
	var warn2 bytes.Buffer
	l2.warn = &warn2
	l2.Log(clientAuditEntry{Source: "cli", Action: "exec"})
	if strings.TrimSpace(warn2.String()) == "" {
		t.Fatal("audit open failure was silent")
	}
	if !strings.Contains(strings.ToLower(warn2.String()), "audit") {
		t.Fatalf("audit open warning does not identify the audit log: %q", warn2.String())
	}
}

func TestN1RedactGateForOutputDoesNotMutateInput(t *testing.T) {
	for _, sample := range wa.RedactionSamples() {
		dec := gateDecision{
			Tier: tierConfirm, Rule: "non-readonly", Reason: "reason " + sample.Input,
			Action: "exec", Cmd: sample.Input,
		}
		got := RedactGateForOutput(dec)
		if dec.Cmd != sample.Input || dec.Reason != "reason "+sample.Input {
			t.Fatalf("RedactGateForOutput mutated the decision used for evaluation/sending: %+v", dec)
		}
		if got.Tier != dec.Tier || got.Rule != dec.Rule || got.Action != dec.Action {
			t.Fatalf("gate metadata changed: %+v -> %+v", dec, got)
		}
		assertNoSecretsIn(t, "gate.cmd "+sample.Name, got.Cmd, sample.Secrets)
		assertNoSecretsIn(t, "gate.reason "+sample.Name, got.Reason, sample.Secrets)
	}
}

func captureStdoutForTest(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	_ = r.Close()
	return string(b)
}

func TestN1EmitRedactsErrorAndGateJSON(t *testing.T) {
	sample := wa.RedactionSamples()[0]
	for _, s := range wa.RedactionSamples() {
		if strings.Contains(s.Input, "Super Secret") {
			sample = s
			break
		}
	}
	dec := gateDecision{
		Tier: tierConfirm, Rule: "non-readonly", Reason: "review required: " + sample.Input,
		Action: "exec", Cmd: sample.Input,
	}
	orig := dec

	out := captureStdoutForTest(t, func() {
		emit(struct {
			OK     bool         `json:"ok"`
			DryRun bool         `json:"dryRun"`
			Gate   gateDecision `json:"gate"`
		}{OK: true, DryRun: true, Gate: dec})
	})
	assertNoSecretsIn(t, "dry-run JSON", out, sample.Secrets)
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, `"gate"`) {
		t.Fatalf("unexpected dry-run JSON: %q", out)
	}
	if !strings.HasPrefix(out, `{"schema":"lyko.v1",`) {
		t.Fatalf("schema envelope changed after redaction: %q", out)
	}
	if dec.Cmd != orig.Cmd || dec.Reason != orig.Reason {
		t.Fatalf("emit mutated its input: %+v", dec)
	}

	errJSON := captureStdoutForTest(t, func() {
		emit(errOut{OK: false, Agent: "node-1", ErrorCode: "denied", Error: "failed: " + sample.Input, Gate: &dec})
	})
	assertNoSecretsIn(t, "error JSON", errJSON, sample.Secrets)
	var parsed errOut
	if err := json.Unmarshal([]byte(strings.TrimSpace(errJSON)), &parsed); err != nil {
		t.Fatalf("decode error JSON %q: %v", errJSON, err)
	}
	if parsed.OK || parsed.ErrorCode != "denied" || parsed.Gate == nil {
		t.Fatalf("unexpected error JSON: %+v", parsed)
	}
	assertNoSecretsIn(t, "error JSON gate.cmd", parsed.Gate.Cmd, sample.Secrets)
	assertNoSecretsIn(t, "error JSON gate.reason", parsed.Gate.Reason, sample.Secrets)
}

func TestN1EmitLeavesOrdinarySuccessJSONUnchanged(t *testing.T) {
	type successOut struct {
		OK      bool   `json:"ok"`
		Cmd     string `json:"cmd"`
		Message string `json:"message"`
		Stdout  string `json:"stdout"`
		Target  string `json:"target,omitempty"`
	}
	in := successOut{
		OK:      true,
		Cmd:     "mysql -u root -p 'Keep Raw Cmd' db",
		Message: "note --token keep-me-as-data",
		Stdout:  "Authorization: Bearer keep.raw.stdout.value",
		Target:  "mysql -p keep-target-data",
	}
	want, err := marshalWithSchema(in)
	if err != nil {
		t.Fatalf("marshal expected success output: %v", err)
	}
	got := strings.TrimSpace(captureStdoutForTest(t, func() { emit(in) }))
	if got != string(want) {
		t.Fatalf("ordinary success output changed (lyko.v1 compatibility):\ngot:  %s\nwant: %s", got, want)
	}
}

func TestN1EmitRedactsNestedError(t *testing.T) {
	out := captureStdoutForTest(t, func() {
		emit(struct {
			OK     bool     `json:"ok"`
			Result *execOut `json:"result,omitempty"`
		}{OK: false, Result: &execOut{OK: false, Error: "failed: mysql -u root -p 'Nested Secret' db"}})
	})
	assertNoSecretsIn(t, "nested error JSON", out, []string{"Nested Secret"})
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("nested error JSON missing redaction: %q", out)
	}
}

func TestN1GateConfirmPromptRedacted(t *testing.T) {
	const secret = "Super Secret"
	cmd := "mysql -u root -p '" + secret + "' db"
	dec := gateDecision{
		Tier: tierConfirm, Rule: "non-readonly", Reason: "review required: " + cmd,
		Action: "exec", Cmd: cmd,
	}
	var buf bytes.Buffer
	writeGateConfirmPrompt(&buf, dec, "node-1")
	assertNoSecretsIn(t, "gate confirm stderr", buf.String(), []string{secret})
	for _, want := range []string{"[gate: confirm]", "[REDACTED]", "Proceed? [y/N]"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("gate confirm prompt missing %q: %q", want, buf.String())
		}
	}
	if dec.Cmd != cmd || dec.Reason != "review required: "+cmd {
		t.Fatalf("writeGateConfirmPrompt mutated the gate decision: %+v", dec)
	}
}

func TestN1PrintRevokeResultRedacted(t *testing.T) {
	const secret = "Revoke Secret"
	target := "mysql -u root -p '" + secret + "' db"
	for _, removed := range []int{0, 2} {
		out := captureStdoutForTest(t, func() { printRevokeResult(target, removed) })
		assertNoSecretsIn(t, "revoke result", out, []string{secret})
		if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "revoke:") {
			t.Fatalf("unexpected revoke result display (removed=%d): %q", removed, out)
		}
	}
}

func newGuideFakeCtl(t *testing.T, reply wa.Msg) *ctl {
	t.Helper()
	c := &ctl{msgCh: make(chan wa.Msg), routes: map[string]*routeEnt{}, tag: ""}
	const id = "k--1" // nextID("k") with empty tag and zero sequence
	e := &routeEnt{ch: make(chan wa.Msg, 1)}
	reply.ID = id
	e.ch <- reply
	c.routes[id] = e
	return c
}

func TestN1ReplGuideErrorsAndRevokeTargetRedacted(t *testing.T) {
	oldConsole := console
	buf := &lockedBuffer{}
	console = buf
	defer func() { console = oldConsole }()

	const secret = "Guide Secret"
	r := &replState{c: newGuideFakeCtl(t, wa.Msg{
		T: "err", Msg: "key failed: mysql -u root -p '" + secret + "' db",
	})}
	r.cmdKeys()
	assertNoSecretsIn(t, "REPL keys error", buf.String(), []string{secret})

	buf.Reset()
	r = &replState{c: newGuideFakeCtl(t, wa.Msg{
		T: "err", Msg: "revoke failed --token '" + secret + "'",
	})}
	r.cmdRevoke("mysql -u root -p '" + secret + "' db")
	assertNoSecretsIn(t, "REPL revoke error", buf.String(), []string{secret})

	r = &replState{c: newGuideFakeCtl(t, wa.Msg{
		T: "keys", OK: true, Code: 1, D: "[]",
	})}
	target := "mysql -u root -p '" + secret + "' db"
	revokeOut := captureStdoutForTest(t, func() { r.cmdRevoke(target) })
	assertNoSecretsIn(t, "REPL revoke target display", revokeOut, []string{secret})
	if !strings.Contains(revokeOut, "[REDACTED]") || !strings.Contains(revokeOut, "removed 1 key") {
		t.Fatalf("unexpected revoke target display: %q", revokeOut)
	}
}

func TestN1ReplShellConsoleErrorsRedacted(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)

	h.r.handleLine("shell --unsafe --token 'Shell Arg Secret'")
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("invalid shell arguments unexpectedly entered raw shell")
	}
	assertNoSecretsIn(t, "raw shell args console output", h.out.String(), []string{"Shell Arg Secret"})
	if !strings.Contains(h.out.String(), "[REDACTED]") {
		t.Fatalf("raw shell argument error missing redaction: %q", h.out.String())
	}

	// Force a recorder/input failure whose error text carries a secret; the
	// console abort message must be redacted while the session still aborts.
	h.r.startUnsafeRawShell()
	if !h.r.shellOn || h.r.shellRec == nil {
		t.Fatal("raw shell did not start for abort test")
	}
	h.r.abortRawShell("record_error", errors.New("record input: mysql -u root -p 'Abort Secret' db"), clientAuditEntry{
		Action: "exec", Agent: "node1", Target: "mysql -u root -p 'Abort Secret' db",
	})
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("recording failure did not abort raw shell")
	}
	assertNoSecretsIn(t, "raw shell abort console output", h.out.String(), []string{"Abort Secret"})
	if !strings.Contains(h.out.String(), "[REDACTED]") {
		t.Fatalf("raw shell abort output missing redaction: %q", h.out.String())
	}
	for _, e := range h.auditEntries(t) {
		assertNoSecretsIn(t, "raw shell abort audit", e.Target+e.Error, []string{"Abort Secret"})
	}
}

func TestN1ReplShellSensitiveLineStillSentRaw(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	const secret = "Wire Secret"
	line := "mysql -u root -p '" + secret + "' db"
	h.r.handleLine(line)
	msgs := h.barrier(t)
	if len(msgs) != 1 || msgs[0].T != "sin" || msgs[0].D != line {
		t.Fatalf("sensitive raw shell line was altered before sending: %s", formatShellWire(msgs))
	}
	entries := h.auditEntries(t)
	if len(entries) == 0 || entries[len(entries)-1].Action != "exec" || !strings.Contains(entries[len(entries)-1].Target, "[REDACTED]") {
		t.Fatalf("raw shell audit entry not redacted: %+v", entries)
	}
	for _, e := range entries {
		assertNoSecretsIn(t, "raw shell audit entry", e.Target+e.Error, []string{secret})
	}
	recPath := h.r.shellRec.Path()
	h.r.handleLine(":quit")
	if msgs := h.barrier(t); len(msgs) != 1 || msgs[0].T != "shell_stop" {
		t.Fatalf("unexpected raw shell quit frames: %s", formatShellWire(msgs))
	}
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatalf("read raw shell recording: %v", err)
	}
	assertNoSecretsIn(t, "raw shell recording", string(raw), []string{secret})
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("raw shell recording missing redaction placeholder: %s", raw)
	}
}

func TestN1FailOutGateOutput(t *testing.T) {
	if mode := os.Getenv("LYKO_N1_FAILOUT_MODE"); mode != "" {
		secretCmd := "mysql -u root -p 'Super Secret' db"
		secretErr := "Authorization: Basic dXNlcjpwYXNzd29yZA=="
		dec := &gateDecision{
			Tier: tierDeny, Rule: "test-deny", Reason: "denied " + secretErr,
			Action: "exec", Cmd: secretCmd,
		}
		if mode == "json" {
			failOutGate(true, exitDenied, "denied", "blocked: "+secretCmd, "node-1", dec)
		} else {
			failOutGate(false, exitDenied, "denied", "blocked: "+secretCmd+" / "+secretErr, "node-1", dec)
		}
		return
	}
	for _, mode := range []string{"json", "stderr"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestN1FailOutGateOutput$")
			cmd.Env = append(os.Environ(), "LYKO_N1_FAILOUT_MODE="+mode)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected child to exit with denial code, output=%q", out)
			}
			var exitErr *exec.ExitError
			if ok := errorsAs(err, &exitErr); !ok || exitErr.ExitCode() != exitDenied {
				t.Fatalf("expected exit code %d, got err=%v", exitDenied, err)
			}
			text := string(out)
			for _, leak := range []string{"Super Secret", "dXNlcjpwYXNzd29yZA=="} {
				if strings.Contains(text, leak) {
					t.Fatalf("%s output leaked %q: %q", mode, leak, text)
				}
			}
			if !strings.Contains(text, "[REDACTED]") {
				t.Fatalf("%s output missing redaction placeholder: %q", mode, text)
			}
			if mode == "json" {
				var parsed errOut
				if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &parsed); err != nil {
					t.Fatalf("decode failOutGate JSON %q: %v", text, err)
				}
				if parsed.OK || parsed.ErrorCode != "denied" || parsed.Gate == nil {
					t.Fatalf("unexpected failOutGate JSON: %+v", parsed)
				}
			} else if !strings.Contains(text, "error:") {
				t.Fatalf("stderr message missing: %q", text)
			}
		})
	}
}

func TestN1ReplPromptAndErrorsRedact(t *testing.T) {
	oldConsole := console
	buf := &lockedBuffer{}
	console = buf
	defer func() { console = oldConsole }()

	dec := gateDecision{
		Tier: tierDeny, Rule: "rule-x", Reason: "blocked mysql -u root -p 'Super Secret' db",
		Action: "exec", Cmd: "mysql -u root -p 'Super Secret' db",
	}
	r := &replState{}
	if _, ok := r.confirmGateREPL(dec, "node-1", false); ok {
		t.Fatal("denied gate unexpectedly allowed")
	}
	assertNoSecretsIn(t, "REPL denied prompt", buf.String(), []string{"Super Secret"})

	buf.Reset()
	confirm := gateDecision{
		Tier: tierConfirm, Rule: "non-readonly", Reason: "review required",
		Action: "exec", Cmd: "mysql -u root -p 'Quoted Secret' db",
	}
	r.ed = &lineEditor{br: bufio.NewReader(strings.NewReader("n\n")), out: buf}
	r.c = &ctl{msgCh: make(chan wa.Msg)}
	activeAuditBefore := activeAudit
	activeAudit = nil
	defer func() { activeAudit = activeAuditBefore }()
	if decision, ok := r.confirmGateREPL(confirm, "node-1", false); ok || decision != "user_declined" {
		t.Fatalf("unexpected confirm result: decision=%q ok=%v", decision, ok)
	}
	assertNoSecretsIn(t, "REPL confirm prompt", buf.String(), []string{"Quoted Secret"})

	buf.Reset()
	if !repError("remote failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", exitFailed) {
		t.Fatal("repError should report an error")
	}
	assertNoSecretsIn(t, "REPL error output", buf.String(), []string{"eyJhbGciOiJIUzI1NiJ9.abc.def"})
}

func TestN1HistorySkipsSensitiveLinesButKeepsNormalHistory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history")
	e := newEd()
	e.LoadHistory(p)
	var out strings.Builder

	const normal1 = "matrix-one"
	const sensitive = "mysql -u root -p 'Super Secret' db"
	const normal2 = "matrix-two"
	feedAll(e, normal1+"\r", &out)
	e.active = true
	line, done, _ := feedAll(e, sensitive+"\r", &out)
	if !done || line != sensitive {
		t.Fatalf("editor changed the sensitive line before dispatch: line=%q done=%v", line, done)
	}
	e.active = true
	feedAll(e, normal2+"\r", &out)

	if len(e.hist) != 2 || e.hist[0] != normal1 || e.hist[1] != normal2 {
		t.Fatalf("memory history should keep only normal commands, got %v", e.hist)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read history file: %v", err)
	}
	if strings.Contains(string(b), "Super Secret") || strings.Contains(string(b), "mysql") {
		t.Fatalf("sensitive line persisted to history: %q", b)
	}
	if !strings.Contains(string(b), normal1) || !strings.Contains(string(b), normal2) {
		t.Fatalf("normal commands missing from history file: %q", b)
	}

	e2 := newEd()
	e2.LoadHistory(p)
	if len(e2.hist) != 2 || e2.hist[0] != normal1 || e2.hist[1] != normal2 {
		t.Fatalf("reloaded history=%v", e2.hist)
	}
	var searchOut strings.Builder
	e2.active = true
	feedAll(e2, "\x12Super", &searchOut)
	if strings.Contains(searchOut.String(), "Super Secret") || !strings.Contains(searchOut.String(), "(no match)") {
		t.Fatalf("Ctrl-R leaked or matched a sensitive line: %q", searchOut.String())
	}
	feedAll(e2, "\x1b", &searchOut)
	e2.active = true
	searchOut.Reset()
	feedAll(e2, "\x12two", &searchOut)
	if !strings.Contains(searchOut.String(), normal2) {
		t.Fatalf("Ctrl-R no longer finds normal history: %q", searchOut.String())
	}
	feedAll(e2, "\x1b", &searchOut)
}

func TestN1HistorySkipsRawShellAndExistingSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history")
	r := &replState{ed: newEd()}
	r.ed.LoadHistory(p)
	r.installHistoryGuard()
	var out strings.Builder
	r.shellOn = true
	feedAll(r.ed, "echo raw-shell-only\r", &out)
	if len(r.ed.hist) != 0 {
		t.Fatalf("raw shell line entered memory history: %v", r.ed.hist)
	}
	if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "raw-shell-only") {
		t.Fatalf("raw shell line entered history file: %q", b)
	}
	r.shellOn = false
	r.ed.active = true
	feedAll(r.ed, "echo normal-after-shell\r", &out)
	if len(r.ed.hist) != 1 || r.ed.hist[0] != "echo normal-after-shell" {
		t.Fatalf("normal command after raw shell missing: %v", r.ed.hist)
	}

	// Prompt-based defense: raw shell prompt alone must also suppress history.
	p2 := filepath.Join(t.TempDir(), "history")
	e2 := newEd()
	e2.out = io.Discard
	e2.LoadHistory(p2)
	e2.SetPrompt("unsafe-sh> ")
	var out2 strings.Builder
	feedAll(e2, "dir\r", &out2)
	if len(e2.hist) != 0 {
		t.Fatalf("raw prompt line entered history: %v", e2.hist)
	}
	e2.SetPrompt("lyko> ")
	e2.active = true
	feedAll(e2, "echo from-normal-prompt\r", &out2)
	if len(e2.hist) != 1 {
		t.Fatalf("normal prompt history broken: %v", e2.hist)
	}

	// Legacy history files must not be auto-deleted, but sensitive stock must not
	// be reloaded into Ctrl-R/editor history or surfaced again.
	p3 := filepath.Join(t.TempDir(), "history")
	legacy := "legacy normal\nmysql -u root -p 'Legacy Secret' db\nlegacy other\n"
	if err := os.WriteFile(p3, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	e3 := newEd()
	e3.LoadHistory(p3)
	if len(e3.hist) != 2 || e3.hist[0] != "legacy normal" || e3.hist[1] != "legacy other" {
		t.Fatalf("legacy sensitive history was reloaded: %v", e3.hist)
	}
	if b, err := os.ReadFile(p3); err != nil || string(b) != legacy {
		t.Fatalf("LoadHistory modified/deleted existing history file: %q err=%v", b, err)
	}
	var out3 strings.Builder
	e3.active = true
	feedAll(e3, "\x12Secret", &out3)
	if strings.Contains(out3.String(), "Legacy Secret") || !strings.Contains(out3.String(), "(no match)") {
		t.Fatalf("Ctrl-R exposed legacy sensitive history: %q", out3.String())
	}
	feedAll(e3, "\x1b", &out3)
	e3.active = true
	feedAll(e3, "fresh normal\r", &out3)
	if b, err := os.ReadFile(p3); err != nil || !strings.Contains(string(b), "Legacy Secret") ||
		!strings.Contains(string(b), "fresh normal") {
		t.Fatalf("existing history must remain on disk after appending; got %q err=%v", b, err)
	}
}

func TestN1HistoryOverflowPreservesLegacyRawLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history")
	var b strings.Builder
	for i := 0; i < maxHistLines; i++ {
		b.WriteString("normal command line\n")
	}
	b.WriteString("mysql -u root -p 'Overflow Legacy Secret' db\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEd()
	e.LoadHistory(p)
	// The window includes the trailing empty split element for a newline-terminated
	// file, so the filtered in-memory history has maxHistLines-2 entries.
	if len(e.hist) != maxHistLines-2 {
		t.Fatalf("expected sensitive legacy line filtered from %d-line window, got %d entries", maxHistLines, len(e.hist))
	}
	var out strings.Builder
	e.active = true
	feedAll(e, "fresh command one\r", &out)
	e.active = true
	feedAll(e, "fresh command two\r", &out)
	e.active = true
	feedAll(e, "fresh command three\r", &out)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Overflow Legacy Secret") {
		t.Fatalf("normal history truncation deleted a legacy line from disk: %d bytes", len(raw))
	}
	if !strings.Contains(string(raw), "fresh command three") {
		t.Fatalf("fresh command missing after history truncation")
	}
	e2 := newEd()
	e2.LoadHistory(p)
	for _, ln := range e2.hist {
		if strings.Contains(ln, "Overflow Legacy Secret") {
			t.Fatalf("sensitive legacy line reloaded into memory: %v", e2.hist)
		}
	}
}

func TestN1HistorySkipsNewlyCoveredSensitivePatterns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history")
	e := newEd()
	e.LoadHistory(p)
	var out strings.Builder
	sensitive := []string{
		`mysql -u root -p 'it'\''s Secret' db`,
		`psql postgres://alice:p@ss@db.example.test/app`,
		`docker login -p 'hunter two' registry.example.test`,
		`redis-cli -a 'redis secret' -h cache.example.test`,
		`sqlcmd -S db.example.test -U sa -P 'Sql Secret!'`,
		`net user alice 'Net User Secret' /add`,
	}
	for i, ln := range sensitive {
		if i > 0 {
			e.active = true
		}
		got, done, _ := feedAll(e, ln+"\r", &out)
		if !done || got != ln {
			t.Fatalf("editor altered sensitive line before dispatch: got %q want %q", got, ln)
		}
	}
	if len(e.hist) != 0 {
		t.Fatalf("newly covered sensitive lines entered history: %v", e.hist)
	}
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
		t.Fatalf("newly covered sensitive lines were persisted: %q", b)
	}
	e.active = true
	feedAll(e, "echo normal-still-history\r", &out)
	if len(e.hist) != 1 || e.hist[0] != "echo normal-still-history" {
		t.Fatalf("normal history broken after sensitive lines: %v", e.hist)
	}
}

func TestN1RecorderRedactsQuotedPasswordsAndErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	rec, err := newShellRecorder(dir, "node1", "sh-n1-quoted")
	if err != nil {
		t.Fatalf("newShellRecorder: %v", err)
	}
	input := "mysql -u root -p 'Super Secret' db"
	if err := rec.recordInput(input, gateDecision{Tier: rawShellTier, Rule: rawShellRule, Action: "exec", Cmd: input}, "unsafe_send"); err != nil {
		t.Fatalf("recordInput: %v", err)
	}
	if err := rec.recordOutput("stdout", "deploy --password=\"correct horse battery\" --verbose\r\n"); err != nil {
		t.Fatalf("recordOutput stdout: %v", err)
	}
	if err := rec.recordOutput("stderr", "Authorization: Basic dXNlcjpwYXNzd29yZA==\r\n"); err != nil {
		t.Fatalf("recordOutput stderr: %v", err)
	}
	path := rec.Path()
	if err := rec.close("local_quit", "failure --pass \"quoted secret\""); err != nil {
		t.Fatalf("close: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read recording: %v", err)
	}
	content := string(b)
	for _, leak := range []string{"Super Secret", "correct horse battery", "dXNlcjpwYXNzd29yZA==", "quoted secret"} {
		if strings.Contains(content, leak) {
			t.Fatalf("recording leaked %q: %s", leak, content)
		}
	}
	if !strings.Contains(content, "[REDACTED]") {
		t.Fatalf("recording missing redaction placeholder: %s", content)
	}
}

func TestN1RecorderRedactsAdversarialOutputChunks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	rec, err := newShellRecorder(dir, "node1", "sh-n1-chunks")
	if err != nil {
		t.Fatalf("newShellRecorder: %v", err)
	}
	chunks := []string{
		"Authorization: Basic dXNl",
		"cjpwYXNzc3dvcmQ=\r\n",
		"mysql -u root -p 'Super ",
		"Secret' db\r\n",
		"Bearer eyJhbGciOiJIUzI1NiJ9.",
		"eyJzdWIiOiJ1c2VyIn0.signatureValue123\r\n",
	}
	for _, chunk := range chunks {
		if err := rec.recordOutput("stdout", chunk); err != nil {
			t.Fatalf("recordOutput: %v", err)
		}
	}
	path := rec.Path()
	if err := rec.close("local_quit", ""); err != nil {
		t.Fatalf("close: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read recording: %v", err)
	}
	content := string(b)
	for _, leak := range []string{"dXNlcjpwYXNzc3dvcmQ=", "Super Secret", "eyJhbGciOiJIUzI1NiJ9", "signatureValue123"} {
		if strings.Contains(content, leak) {
			t.Fatalf("chunked recording leaked %q: %s", leak, content)
		}
	}
	if !strings.Contains(content, "[REDACTED]") {
		t.Fatalf("chunked recording missing redaction placeholder: %s", content)
	}
}

// errorsAs is a tiny local wrapper to keep imports explicit in this test file.
func errorsAs(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}
