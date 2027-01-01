package main

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestCtrlReadOnlyKeyAndMutationGuard(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	roKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(kf, []byte(roKey+" ctrl-ro auditor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	tok := wa.MakeToken(roKey)
	ent, ok := tc.verifyEntry(tok, "ctrl", time.Now())
	if !ok {
		t.Fatal("expected ctrl-ro key to authenticate for ctrl role")
	}
	if ent.role != "ctrl-ro" || ent.label != "auditor" {
		t.Fatalf("unexpected entry: %+v", ent)
	}

	// ctrl-ro key must NOT authenticate as agent
	tok2 := wa.MakeToken(roKey)
	if _, ok := tc.verifyEntry(tok2, "agent", time.Now()); ok {
		t.Fatal("ctrl-ro key must not authenticate as agent")
	}

	// Verify mutation guard
	if !ctrlMsgMutating(&wa.Msg{T: "exec", Cmd: "whoami"}) {
		t.Fatal("exec must be classified as mutating")
	}
	if !ctrlMsgMutating(&wa.Msg{T: "put", Path: "a.txt"}) {
		t.Fatal("put must be classified as mutating")
	}
	// 线上协议里 clip 的操作类型在 D 字段（get/set），Cmd 承载写入文本。
	if !ctrlMsgMutating(&wa.Msg{T: "clip", D: "set", Cmd: "secret"}) {
		t.Fatal("clip set must be classified as mutating")
	}
	if !ctrlMsgMutating(&wa.Msg{T: "clip", Cmd: "set"}) {
		t.Fatal("clip with unknown/missing D must be denied fail-closed")
	}
	if ctrlMsgMutating(&wa.Msg{T: "clip", D: "get"}) {
		t.Fatal("clip get should be read-only")
	}
	if ctrlMsgMutating(&wa.Msg{T: "ls", Path: "."}) || ctrlMsgMutating(&wa.Msg{T: "sysinfo"}) {
		t.Fatal("ls/sysinfo should be read-only")
	}
}

func TestHubAuditLogger(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "hub-audit.jsonl")
	l := newHubAuditLogger(p)
	l.Log(hubAuditEntry{
		Event:    "cmd_dispatch",
		Role:     "ctrl",
		Actor:    "ops-admin",
		ClientIP: "127.0.0.1",
		Agent:    "win-01",
		Action:   "exec",
		Summary:  "curl --token secret999 https://internal",
	})
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var got hubAuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &got); err != nil {
		t.Fatal(err)
	}
	if got.Event != "cmd_dispatch" || got.Actor != "ops-admin" || got.Agent != "win-01" {
		t.Fatalf("unexpected entry: %+v", got)
	}
	if strings.Contains(got.Summary, "secret999") {
		t.Fatalf("secret leaked in hub audit: %q", got.Summary)
	}
}

func assertHubNoSecrets(t *testing.T, label, text string, secrets []string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("%s leaked secret %q in %q", label, secret, text)
		}
	}
}

func TestHubAuditSharedRedactionAcrossFields(t *testing.T) {
	samples := wa.RedactionSamples()
	if len(samples) == 0 {
		t.Fatal("expected shared redaction samples")
	}
	for _, sample := range samples {
		t.Run(sample.Name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "hub-audit.jsonl")
			l := newHubAuditLogger(p)
			in := sample.Input
			l.Log(hubAuditEntry{
				Event: in, Role: in, Actor: in, ClientIP: in, Agent: in,
				Action: in, ReqID: in, Summary: in, Reason: in,
			})
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read hub audit: %v", err)
			}
			assertHubNoSecrets(t, "raw hub audit jsonl", string(b), sample.Secrets)
			var got hubAuditEntry
			if err := json.Unmarshal(bytes.TrimSpace(b), &got); err != nil {
				t.Fatalf("decode hub audit entry: %v", err)
			}
			for name, field := range map[string]string{
				"event": got.Event, "role": got.Role, "actor": got.Actor, "clientIp": got.ClientIP,
				"agent": got.Agent, "action": got.Action, "reqId": got.ReqID,
				"summary": got.Summary, "reason": got.Reason,
			} {
				assertHubNoSecrets(t, "hub audit field "+name, field, sample.Secrets)
				if field == "" {
					t.Errorf("hub audit field %s unexpectedly empty", name)
				}
			}
		})
	}
}

func TestHubAuditSummaryForMsgRedacts(t *testing.T) {
	for _, sample := range wa.RedactionSamples() {
		msgs := []*wa.Msg{
			{T: "exec", Cmd: sample.Input},
			{T: "exec_async", Cmd: sample.Input},
			{T: "get", Path: sample.Input},
			{T: "addkey", Msg: sample.Input},
			{T: "revoke", Msg: sample.Input},
			{T: "pf", Cmd: sample.Input, Path: sample.Input},
			{T: "clip", Cmd: sample.Input, D: "set"},
		}
		for _, m := range msgs {
			got := auditSummaryForMsg(m)
			assertHubNoSecrets(t, "auditSummaryForMsg "+sample.Name+"/"+m.T, got, sample.Secrets)
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("auditSummaryForMsg %s/%s missing [REDACTED]: %q", sample.Name, m.T, got)
			}
		}
	}
}

func TestHubAuditWriteFailureObservable(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := newHubAuditLogger(filepath.Join(blocker, "audit.jsonl"))
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	l.Log(hubAuditEntry{Event: "cmd_dispatch", Summary: "echo hi"})
	if strings.TrimSpace(buf.String()) == "" || !strings.Contains(buf.String(), "audit log") {
		t.Fatalf("hub audit write failure not observable: %q", buf.String())
	}
}

func TestFieldR0cHubAuditFailure(t *testing.T) {
	const marker = "R0cFakeOnly7Jq9Z"
	blocker := filepath.Join(t.TempDir(), "token="+marker)
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	old := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(old)
	newHubAuditLogger(filepath.Join(blocker, "events.jsonl")).Log(hubAuditEntry{Event: "cmd_dispatch"})
	if !strings.Contains(warnings.String(), "audit log") || strings.Contains(warnings.String(), marker) {
		t.Fatal("missing or unredacted hub audit failure warning")
	}
}
