package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const r0cMarker = "R0cFakeOnly7Jq9Z"

// Keep the marker out of failure messages, too.
func r0cClean(t *testing.T, sink, text string) {
	t.Helper()
	if strings.Contains(text, r0cMarker) {
		t.Errorf("synthetic credential in %s", sink)
	}
}

func TestFieldR0cDiagnostics(t *testing.T) {
	dir := t.TempDir()
	history := filepath.Join(dir, "history")
	audit := filepath.Join(dir, "audit.jsonl")
	ed := newEd()
	ed.LoadHistory(history)
	ed.recordHistory("nodes")
	secret := "exec tool --password " + r0cMarker
	ed.recordHistory(secret)
	reloaded := newEd()
	reloaded.LoadHistory(history)
	for _, e := range []*lineEditor{ed, reloaded} {
		if got := e.historyLines(10); len(got) != 1 || !strings.Contains(got[0], "nodes") {
			t.Fatal("unexpected history")
		}
	}
	newClientAuditLogger(audit).Log(clientAuditEntry{Source: "repl", Action: "exec", Target: secret, Decision: "cancelled", Error: "token=" + r0cMarker})
	for p, control := range map[string]string{history: "nodes", audit: "cancelled"} {
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), control) {
			t.Fatal("missing control record")
		}
		r0cClean(t, control, string(b))
	}
	msg := "cancelled: token=" + r0cMarker
	dec := gateDecision{Tier: tierConfirm, Cmd: secret, Reason: msg}
	display := RedactGateForOutput(dec)
	r0cClean(t, "terminal", display.Cmd+display.Reason+RedactForOutput(msg))
	printed := captureStdoutForTest(t, func() { emit(errOut{Error: msg, ErrorCode: "denied", Gate: &dec}) })
	if !json.Valid([]byte(printed)) || !strings.Contains(printed, "cancelled") || !strings.Contains(printed, "lyko.v1") || dec.Cmd != secret {
		t.Fatal("diagnostic contract changed")
	}
	r0cClean(t, "JSON", printed)
}

func TestFieldR0cRecording(t *testing.T) {
	for _, reason := range []string{"local_quit", "record_error", "cancelled"} {
		t.Run(reason, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "record")
			agent := "token=" + r0cMarker
			rec, err := newShellRecorder(dir, agent, "test-session")
			if err != nil {
				t.Fatal(err)
			}
			if rec.agent != agent {
				t.Fatal("routing identity changed")
			}
			if err := rec.recordInput("tool --password "+r0cMarker, gateDecision{}, "unsafe_send"); err != nil {
				t.Fatal(err)
			}
			for _, chunk := range []string{"control\npass", "word=" + r0cMarker[:6], r0cMarker[6:]} {
				if err := rec.recordOutput("stdout", chunk); err != nil {
					t.Fatal(err)
				}
			}
			if err := rec.close(reason, "token="+r0cMarker); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(rec.Path())
			if err != nil {
				t.Fatal(err)
			}
			r0cClean(t, "recording name", filepath.Base(rec.Path()))
			r0cClean(t, "recording metadata", string(b))
			var data strings.Builder
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				var ev shellRecordEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatal(err)
				}
				data.WriteString(ev.Data)
			}
			r0cClean(t, "reassembled stream", data.String())
			if !strings.Contains(data.String(), "control") || !strings.Contains(string(b), reason) {
				t.Fatal("missing normal output or close event")
			}
		})
	}
}

func TestFieldR0cTemporaryFiles(t *testing.T) {
	t.Run("config rename failure", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "existing-dir")
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := writeConfigAtomic(target, []byte("token="+r0cMarker)); err == nil {
			t.Fatal("expected rename failure")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 || !files[0].IsDir() {
			t.Fatal("config staging residue")
		}
	})
	for _, cancel := range []bool{false, true} {
		name := "write failure"
		if cancel {
			name = "cancel after write"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "target")
			if err := os.WriteFile(dst, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			ch := make(chan wa.Msg, 2)
			ch <- wa.Msg{T: "fbegin", ID: "x", OK: true, Size: int64(len(r0cMarker))}
			ch <- wa.Msg{T: "fchunk", ID: "x", D: base64.StdEncoding.EncodeToString([]byte(r0cMarker))}
			done := make(chan struct{})
			wrote := false
			ops := wa.DefaultFileCommitOps()
			ops.Write = func(h wa.CommitHandle, b []byte) (int, error) {
				n, err := h.Write(b)
				if err != nil {
					return n, err
				}
				wrote = n == len(r0cMarker)
				if cancel {
					close(done)
					return n, nil
				}
				return n, errors.New("write failed: token=" + r0cMarker)
			}
			_, err, code := runWSSDownloadImplAt("x", ch, done, nil, dst, "source", 0, 2*time.Second, false, nil, nil, waitBudget{}, wa.FileSnapshot{}, ops)
			want := exitFailed
			if cancel {
				want = exitNoAgent
			}
			if err == nil || code != want || !wrote {
				t.Fatalf("expected interrupted staged write, exit=%d wrote=%t", code, wrote)
			}
			r0cClean(t, "transfer error", RedactForOutput(err.Error()))
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 || files[0].Name() != "target" {
				t.Fatal("staging residue")
			}
			b, err := os.ReadFile(dst)
			if err != nil || string(b) != "old" {
				t.Fatal("original file changed")
			}
		})
	}
}

func TestFieldR0cAuditFailure(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "token="+r0cMarker)
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	logger := newClientAuditLogger(filepath.Join(blocker, "events.jsonl"))
	var warnings strings.Builder
	logger.warn = &warnings
	logger.Log(clientAuditEntry{Action: "exec", Decision: "cancelled"})
	if !strings.Contains(warnings.String(), "audit log") {
		t.Fatal("missing audit warning")
	}
	r0cClean(t, "audit failure warning", warnings.String())
}
