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
