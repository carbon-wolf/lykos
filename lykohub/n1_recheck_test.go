package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func recheckWriteKeyFile(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write keysfile: %v", err)
	}
}

func recheckFindHubAudit(t *testing.T, path, reqID string) (hubAuditEntry, string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hub audit %s: %v", path, err)
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var e hubAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode hub audit line %q: %v", ln, err)
		}
		if e.ReqID == reqID {
			return e, string(b)
		}
	}
	t.Fatalf("hub audit entry for request %s not found in %s", reqID, string(b))
	return hubAuditEntry{}, ""
}

// recheckCloseClientsAndDrain closes the controller clients explicitly and
// waits for the hub to finish every accepted WebSocket handler, including its
// deferred ctrl_disconnect audit, before the test returns and TempDir cleanup
// runs. httptest.Server stops tracking a connection at StateHijacked, so
// Server.Close does not wait for upgraded WebSocket handlers; releaseConn runs
// only after the handler's audit/drop defers. The final audit Sync asserts the
// logger has no pending work before the TempDir holding the audit file is
// removed.
func recheckCloseClientsAndDrain(t *testing.T, env *testHubEnv, clients ...*wsClient) {
	t.Helper()
	for _, c := range clients {
		if c != nil && c.conn != nil {
			_ = c.conn.Close()
		}
	}
	if !env.h.waitNoConnections(3 * time.Second) {
		agents, ctrls := env.h.activeConnCount()
		t.Fatalf("hub handlers did not finish after closing clients: agents=%d ctrls=%d", agents, ctrls)
	}
	if err := env.h.audit.Sync(); err != nil {
		t.Fatalf("sync hub audit after handlers drained: %v", err)
	}
}

// S4 hub-side independent protection: a raw revoke request over the real hub
// must not put the complete hex target into the actual on-disk JSONL audit,
// regardless of client-side preprocessing. Revocation matching semantics stay
// exact (full 16/32-byte keys, uppercase, unique prefixes, labels).
func TestRecheckHubRevoke(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "hub-audit.jsonl")
	env := newTestHubWithConfig(t, func(h *hub) {
		h.audit = newHubAuditLogger(auditPath)
	})
	key16 := strings.Repeat("12", 16)
	key32 := strings.Repeat("34", 32)
	upper32 := strings.ToUpper(key32)
	prefixKey := strings.Repeat("56", 32)
	prefixTarget := prefixKey[:16]
	noMatch := strings.Repeat("78", 32)
	ambigPrefix := "a1b2c3d4e5f6"
	ambigA := ambigPrefix + strings.Repeat("01", 26)
	ambigB := ambigPrefix + strings.Repeat("02", 26)
	labelKey := strings.Repeat("90", 32)
	label := "node-alpha-keep"
	secretLabelKey := strings.Repeat("a0", 32)
	secretLabel := "ops --token 'Hub Label Secret'"
	roTargetKey := strings.Repeat("bc", 32)
	recheckWriteKeyFile(t, env.h.auth.file,
		env.ctrlROKey+" ctrl-ro test-readonly",
		key16+" agent k16",
		key32+" agent k32",
		prefixKey+" agent kprefix",
		ambigA+" agent ambig-a",
		ambigB+" agent ambig-b",
		labelKey+" agent "+label,
		secretLabelKey+" agent "+secretLabel,
		roTargetKey+" agent ro-target",
	)

	ctrl := connectCtrl(t, env)
	sendRevoke := func(t *testing.T, c *wsClient, id, target string, wantType string) *wa.Msg {
		t.Helper()
		c.send(&wa.Msg{T: "revoke", ID: id, Msg: target})
		m := c.nextType(wantType, 2*time.Second)
		if m == nil {
			t.Fatalf("request %s target type=%s: got no %s reply (readErr=%v)", id, target[:min(len(target), 8)], wantType, c.lastReadErr())
		}
		return m
	}
	checkAudit := func(t *testing.T, reqID, target, shown string, forbidden []string, event string) hubAuditEntry {
		t.Helper()
		e, raw := recheckFindHubAudit(t, auditPath, reqID)
		if e.Event != event || e.Action != "revoke" {
			t.Fatalf("request %s audit event/action = %s/%s, want %s/revoke", reqID, e.Event, e.Action, event)
		}
		if e.Summary != shown {
			t.Fatalf("request %s audit summary = %q, want display copy %q", reqID, e.Summary, shown)
		}
		for _, bad := range forbidden {
			if bad != "" && strings.Contains(raw, bad) {
				t.Fatalf("request %s actual hub JSONL leaked secret %q", reqID, bad)
			}
		}
		return e
	}

	// 1) Full 32-byte key, uppercase request: exact matching still revokes the
	// canonical lowercase keysfile entry, audit sees only prefix+ellipsis.
	resp := sendRevoke(t, ctrl, "rev-full32", upper32, "keys")
	if resp.Code != 1 {
		t.Fatalf("uppercase full 32-byte revoke Code=%d want 1", resp.Code)
	}
	checkAudit(t, "rev-full32", upper32, strings.ToLower(upper32)[:8]+"...", []string{upper32, key32}, "cmd_dispatch")
	if raw, _ := os.ReadFile(env.h.auth.file); strings.Contains(string(raw), key32) {
		t.Fatal("full 32-byte revoke did not remove the canonical keysfile entry")
	}

	// 2) Full 16-byte key: same protection.
	resp = sendRevoke(t, ctrl, "rev-full16", key16, "keys")
	if resp.Code != 1 {
		t.Fatalf("full 16-byte revoke Code=%d want 1", resp.Code)
	}
	checkAudit(t, "rev-full16", key16, key16[:8]+"...", []string{key16}, "cmd_dispatch")
	if raw, _ := os.ReadFile(env.h.auth.file); strings.Contains(string(raw), key16) {
		t.Fatal("full 16-byte revoke did not remove the entry")
	}

	// 3) Unique 16-hex prefix target: full prefix text must not reach JSONL.
	resp = sendRevoke(t, ctrl, "rev-prefix", prefixTarget, "keys")
	if resp.Code != 1 {
		t.Fatalf("prefix revoke Code=%d want 1", resp.Code)
	}
	checkAudit(t, "rev-prefix", prefixTarget, prefixTarget[:8]+"...", []string{prefixTarget}, "cmd_dispatch")
	if raw, _ := os.ReadFile(env.h.auth.file); strings.Contains(string(raw), prefixKey) {
		t.Fatal("prefix revoke did not remove the unique matched entry")
	}

	// 4) No match still gets a protected audit summary and writes no changes.
	beforeKeys, err := os.ReadFile(env.h.auth.file)
	if err != nil {
		t.Fatal(err)
	}
	resp = sendRevoke(t, ctrl, "rev-nomatch", noMatch, "keys")
	if resp.Code != 0 {
		t.Fatalf("no-match revoke Code=%d want 0", resp.Code)
	}
	checkAudit(t, "rev-nomatch", noMatch, noMatch[:8]+"...", []string{noMatch}, "cmd_dispatch")
	afterKeys, err := os.ReadFile(env.h.auth.file)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeKeys) != string(afterKeys) {
		t.Fatal("no-match revoke modified the keysfile")
	}

	// 5) Ambiguous prefix is rejected; audit protection holds for the error case.
	resp = sendRevoke(t, ctrl, "rev-ambiguous", ambigPrefix, "err")
	if !strings.Contains(resp.Msg, "ambiguous") {
		t.Fatalf("ambiguous prefix reply=%q", resp.Msg)
	}
	checkAudit(t, "rev-ambiguous", ambigPrefix, ambigPrefix[:8]+"...", []string{ambigPrefix}, "cmd_dispatch")
	if raw, _ := os.ReadFile(env.h.auth.file); !strings.Contains(string(raw), ambigA) || !strings.Contains(string(raw), ambigB) {
		t.Fatal("ambiguous prefix revoke modified matching keys")
	}

	// 6) Non-hex label stays visible; shared secret rules still redact it.
	resp = sendRevoke(t, ctrl, "rev-label", label, "keys")
	if resp.Code != 1 {
		t.Fatalf("unique label revoke Code=%d want 1", resp.Code)
	}
	checkAudit(t, "rev-label", label, label, []string{labelKey}, "cmd_dispatch")
	resp = sendRevoke(t, ctrl, "rev-secret-label", secretLabel, "keys")
	if resp.Code != 1 {
		t.Fatalf("secret label revoke Code=%d want 1", resp.Code)
	}
	checkAudit(t, "rev-secret-label", secretLabel, "ops --token [REDACTED]", []string{"Hub Label Secret", secretLabelKey}, "cmd_dispatch")

	// 7) Read-only controller denial also must not leak the revoke target.
	ro := connectCtrlRO(t, env)
	resp = sendRevoke(t, ro, "rev-ro", roTargetKey, "err")
	if !strings.Contains(resp.Msg, "read-only") {
		t.Fatalf("ctrl-ro revoke reply=%q", resp.Msg)
	}
	checkAudit(t, "rev-ro", roTargetKey, roTargetKey[:8]+"...", []string{roTargetKey}, "cmd_denied_ro")
	if raw, _ := os.ReadFile(env.h.auth.file); !strings.Contains(string(raw), roTargetKey) {
		t.Fatal("denied ctrl-ro revoke altered keysfile")
	}

	// 8) Direct summary helper and independent logger-level protection.
	direct := auditSummaryForMsg(&wa.Msg{T: "revoke", Msg: noMatch})
	if direct != noMatch[:8]+"..." || strings.Contains(direct, noMatch) {
		t.Fatalf("auditSummaryForMsg(revoke full hex)=%q", direct)
	}
	if got := auditSummaryForMsg(&wa.Msg{T: "revoke", Msg: "plain-label"}); got != "plain-label" {
		t.Fatalf("auditSummaryForMsg(revoke label)=%q want plain-label", got)
	}
	const sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := auditSummaryForMsg(&wa.Msg{T: "get", Path: sha}); got != sha {
		t.Fatalf("non-revoke business SHA changed: %q", got)
	}
	loggerPath := filepath.Join(t.TempDir(), "independent.jsonl")
	l := newHubAuditLogger(loggerPath)
	l.Log(hubAuditEntry{Event: "cmd_dispatch", Action: "revoke", Summary: noMatch})
	l.Log(hubAuditEntry{Event: "cmd_dispatch", Action: "exec", Summary: sha})
	b, err := os.ReadFile(loggerPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	if strings.Contains(raw, noMatch) {
		t.Fatalf("independent hub logger persisted raw revoke target: %s", raw)
	}
	if !strings.Contains(raw, noMatch[:8]+"...") {
		t.Fatalf("independent hub logger missing revoke display prefix: %s", raw)
	}
	if !strings.Contains(raw, sha) {
		t.Fatalf("independent hub logger altered non-revoke SHA: %s", raw)
	}
	recheckCloseClientsAndDrain(t, env, ctrl, ro)
}

func TestRecheckHubRevokeMixedTargets(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "hub-audit-mixed.jsonl")
	env := newTestHubWithConfig(t, func(h *hub) {
		h.audit = newHubAuditLogger(auditPath)
	})
	full64 := strings.Repeat("ab", 32)
	upper64 := strings.ToUpper(full64)
	full32 := strings.Repeat("1a", 16)
	upper32 := strings.ToUpper(full32)
	labelKey := strings.Repeat("fe", 32)
	labelTarget := "node-" + full64 + "-keep"
	recheckWriteKeyFile(t, env.h.auth.file,
		env.ctrlROKey+" ctrl-ro test-readonly",
		labelKey+" agent "+labelTarget,
	)
	ctrl := connectCtrl(t, env)

	cases := []struct {
		id          string
		target      string
		wantSummary string
		wantCode    int
	}{
		{id: "mix-extra", target: full64 + " extra", wantSummary: full64[:8] + "... extra", wantCode: 0},
		{id: "mix-0x", target: "0x" + full64, wantSummary: "0x" + full64[:8] + "...", wantCode: 0},
		{id: "mix-label-embedded", target: labelTarget, wantSummary: "node-" + full64[:8] + "...-keep", wantCode: 1},
		{id: "mix-upper-extra", target: upper64 + " extra", wantSummary: upper64[:8] + "... extra", wantCode: 0},
		{id: "mix-16-extra", target: full32 + " extra", wantSummary: full32[:8] + "... extra", wantCode: 0},
		{id: "mix-16-0x-upper", target: "0x" + upper32 + " note", wantSummary: "0x" + upper32[:8] + "... note", wantCode: 0},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			ctrl.send(&wa.Msg{T: "revoke", ID: tc.id, Msg: tc.target})
			resp := ctrl.nextType("keys", 2*time.Second)
			if resp == nil {
				t.Fatalf("no keys reply for %s (readErr=%v)", tc.id, ctrl.lastReadErr())
			}
			if resp.Code != tc.wantCode {
				t.Fatalf("%s Code=%d want %d", tc.id, resp.Code, tc.wantCode)
			}
			e, raw := recheckFindHubAudit(t, auditPath, tc.id)
			if e.Event != "cmd_dispatch" || e.Action != "revoke" || e.Summary != tc.wantSummary {
				t.Fatalf("%s audit = %+v, want summary %q", tc.id, e, tc.wantSummary)
			}
			lower := strings.ToLower(raw)
			if strings.Contains(lower, strings.ToLower(full64)) || strings.Contains(lower, strings.ToLower(full32)) {
				t.Fatalf("%s actual hub JSONL leaked a complete hex key", tc.id)
			}
		})
	}
	// The exact label target matched the associated entry; mixed non-exact
	// targets removed nothing.
	if raw, err := os.ReadFile(env.h.auth.file); err != nil || strings.Contains(string(raw), labelKey) {
		t.Fatalf("embedded label revoke did not remove the exact matching entry: raw=%q err=%v", string(raw), err)
	}

	// Summary helper applies the same mixed-target rule directly.
	for target, want := range map[string]string{
		full64 + " extra":       full64[:8] + "... extra",
		"0x" + full64:           "0x" + full64[:8] + "...",
		"node-" + full64 + "-x": "node-" + full64[:8] + "...-x",
		"0x" + upper32 + " x":   "0x" + upper32[:8] + "... x",
	} {
		if got := auditSummaryForMsg(&wa.Msg{T: "revoke", Msg: target}); got != want {
			t.Fatalf("auditSummaryForMsg(%q)=%q want %q", target, got, want)
		}
	}

	// The audit logger independently masks mixed revoke summaries, while
	// non-revoke business SHA summaries remain untouched.
	revokeLog := filepath.Join(t.TempDir(), "independent-revoke.jsonl")
	lr := newHubAuditLogger(revokeLog)
	lr.Log(hubAuditEntry{Event: "cmd_dispatch", Action: "revoke", Summary: "node-" + full64 + "-keep"})
	lr.Log(hubAuditEntry{Event: "cmd_dispatch", Action: "revoke", Summary: "0x" + full32 + " tail"})
	b, err := os.ReadFile(revokeLog)
	if err != nil {
		t.Fatal(err)
	}
	rawRevoke := string(b)
	for _, bad := range []string{full64, full32} {
		if strings.Contains(strings.ToLower(rawRevoke), strings.ToLower(bad)) {
			t.Fatalf("independent hub logger leaked mixed revoke secret: %s", rawRevoke)
		}
	}
	for _, want := range []string{"node-" + full64[:8] + "...-keep", "0x" + full32[:8] + "... tail"} {
		if !strings.Contains(rawRevoke, want) {
			t.Fatalf("independent hub logger missing masked summary %q: %s", want, rawRevoke)
		}
	}
	execLog := filepath.Join(t.TempDir(), "independent-exec.jsonl")
	le := newHubAuditLogger(execLog)
	le.Log(hubAuditEntry{Event: "cmd_dispatch", Action: "exec", Summary: "sha256=" + full64})
	be, err := os.ReadFile(execLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(be), full64) {
		t.Fatalf("non-revoke business SHA was altered by mixed revoke masking: %s", string(be))
	}
	recheckCloseClientsAndDrain(t, env, ctrl)
}
