package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestKeysFileReadsCurrentSnapshot(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("11", 32)
	keyB := strings.Repeat("22", 32)
	if err := os.WriteFile(kf, []byte(keyA+" agent pc-a\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	got := tc.readFileEntriesFresh()
	if len(got) != 1 || got[0].hexStr != keyA {
		t.Fatalf("initial keys = %+v", got)
	}
	fi, err := os.Stat(kf)
	if err != nil {
		t.Fatal(err)
	}
	mod := fi.ModTime()

	if err := os.WriteFile(kf, []byte(keyB+" agent pc-b\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kf, mod, mod); err != nil {
		t.Fatal(err)
	}
	if got := tc.listKeys(); len(got) != 1 || got[0].Label != "pc-b" {
		t.Fatal("key listing did not reflect same-metadata update")
	}

	// 进程内 addKey 追加后新 key 校验通过。
	now := time.Now()
	added, _, err := tc.addKey("", "agent", "new-agent")
	if err != nil {
		t.Fatalf("addKey: %v", err)
	}
	if !tc.verify(wa.MakeToken(added), "agent", now) {
		t.Fatal("newly added key not accepted after addKey")
	}
	if got := tc.listKeys(); len(got) != 2 {
		t.Fatalf("keys after add = %d, want 2: %+v", len(got), got)
	}

	// revoke 删除后旧 key 立刻被拒。
	if n, err := tc.revoke("pc-b"); err != nil || n != 1 {
		t.Fatalf("revoke pc-b: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("revoked key still accepted after revoke")
	}

	// 文件被删除后拒绝文件凭据。
	if err := os.Remove(kf); err != nil {
		t.Fatal(err)
	}
	if got := tc.readFileEntriesFresh(); len(got) != 0 {
		t.Fatalf("missing keysfile returned file entries: %+v", got)
	}
	if tc.verify(wa.MakeToken(added), "agent", now) {
		t.Fatal("key accepted after keysfile removal")
	}
}

func TestKeysFileConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("33", 32)
	if err := os.WriteFile(kf, []byte(keyA+" agent pc-c\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	now := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if !tc.verify(wa.MakeToken(keyA), "agent", now) {
					t.Errorf("valid key rejected under concurrent file reads")
					return
				}
				_ = tc.listKeys()
			}
			if _, _, err := tc.addKey("", "agent", "tmp"); err != nil {
				t.Errorf("concurrent addKey: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestKeysFileReplacementRevokesAndDowngradesNewConnections(t *testing.T) {
	t.Run("atomic-replacement", func(t *testing.T) { testKeysFileRotation(t, true) })
	t.Run("in-place", func(t *testing.T) { testKeysFileRotation(t, false) })
}

func testKeysFileRotation(t *testing.T, replace bool) {
	env := newTestHub(t)
	revoked := strings.Repeat("44", 32)
	downgraded := strings.Repeat("55", 32)
	path := env.h.auth.file
	initial, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := string(initial) + revoked + " ctrl revoked\n" + downgraded + " ctrl admin-old\n"
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{revoked, downgraded} {
		c, _, err := wsDialRaw(env.srv.URL, "ctrl", key)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	after := string(initial) + strings.Repeat("#", len(revoked+" ctrl revoked")) + "\n" + downgraded + " ctrl-ro admin-\n"
	if len(after) != len(before) {
		t.Fatal("rotation fixture must preserve size")
	}
	target := path
	if replace {
		target += ".replacement"
	}
	if err := os.WriteFile(target, []byte(after), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if replace {
		if err := os.Rename(target, path); err != nil {
			t.Fatal(err)
		}
	}
	rotated, err := os.Stat(path)
	if err != nil || !rotated.ModTime().Equal(info.ModTime()) {
		t.Fatalf("rotation fixture must preserve mtime: %v", err)
	}

	t.Run("revoked", func(t *testing.T) {
		c, resp, err := wsDialRaw(env.srv.URL, "ctrl", revoked)
		if c != nil {
			_ = c.Close()
		}
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked credential must be rejected with HTTP 401, got %v (%v)", resp, err)
		}
	})
	t.Run("downgraded", func(t *testing.T) {
		c := dialClient(t, env.srv.URL, "ctrl", downgraded)
		c.send(&wa.Msg{T: "ctrl"})
		if c.nextType("agents", 2*time.Second) == nil {
			t.Fatal("downgraded credential cannot connect for read-only use")
		}
		c.send(&wa.Msg{T: "addkey", ID: "write-check", Msg: "should-not-exist"})
		m := c.nextNonAgents(2 * time.Second)
		if m == nil || m.T != "err" || m.ID != "write-check" || !strings.Contains(m.Msg, "read-only") {
			t.Fatal("downgraded credential must not be able to add a key")
		}
	})
}

func TestReadKeySnapshotRejectsDifferentPathTarget(t *testing.T) {
	dir := t.TempDir()
	oldPath, currentPath := filepath.Join(dir, "old"), filepath.Join(dir, "keys")
	for i, path := range []string{oldPath, currentPath} {
		contents := strings.Repeat([]string{"66", "77"}[i], 32) + " ctrl test\n"
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		mtime := time.Unix(1700000000, 0)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	f, info, err := openKeyFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	// Model the old handle remaining open after the pathname starts resolving
	// to a replacement. No concurrent rename is required on Windows.
	if entries, ok := readKeySnapshot(currentPath, f, info); ok || len(entries) != 0 {
		t.Fatal("read snapshot published bytes from a different file")
	}
}
