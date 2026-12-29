package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestRoleSeparatedKeysAndRevoke(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	kA := strings.Repeat("11", 32) // agent key
	kB := strings.Repeat("22", 32) // ctrl key
	os.WriteFile(kf, []byte(kA+" agent pc-alpha\n"+kB+" ctrl admin-1\n"), 0600)

	tc := &tokenChecker{
		static: []keyEntry{{key: mustHex(kB), hexStr: kB, role: "ctrl", label: "static", static: true}},
		file:   kf,
		seen:   map[string]int64{},
	}
	now := time.Now()

	// agent key 不能当 ctrl 用
	if tc.verify(wa.MakeToken(kA), "ctrl", now) {
		t.Fatal("agent key accepted for ctrl role")
	}
	// ctrl key 不能伪装成 agent
	if tc.verify(wa.MakeToken(kB), "agent", now) {
		t.Fatal("ctrl key accepted for agent role")
	}
	// 正确角色通过
	if !tc.verify(wa.MakeToken(kA), "agent", now) {
		t.Fatal("agent key rejected for agent role")
	}
	if !tc.verify(wa.MakeToken(kB), "ctrl", now) {
		t.Fatal("static ctrl key rejected for ctrl role")
	}

	// 按 label 吊销 agent key，控制端静态 key 不受影响
	n, err := tc.revoke("pc-alpha")
	if err != nil || n != 1 {
		t.Fatalf("revoke got n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(kA), "agent", now) {
		t.Fatal("revoked agent key still works")
	}
	if !tc.verify(wa.MakeToken(kB), "ctrl", now) {
		t.Fatal("static ctrl key lost after revoke")
	}
	// 还剩两把控制端 key（静态 -auth 一把 + 文件里一把），被吊销的 agent key 不在其中
	rem := tc.listKeys()
	if len(rem) != 2 {
		t.Fatalf("expected 2 remaining keys, got %d", len(rem))
	}
	for _, k := range rem {
		if k.Prefix == "11111111" {
			t.Fatalf("revoked key still listed")
		}
	}
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
