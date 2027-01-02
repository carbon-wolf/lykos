//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run on Windows with go test -tags integration -run TestFieldR0bWSS ./lyko.
// Real processes, TLS verification and disk commits. Only the test builds
// hold a completed fend in transit and force the same client ID across processes.
// The hub, its route IDs, and all deadlines are unmodified.
func TestFieldR0bWSS(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	wait := func(label string, ok func() bool) {
		t.Helper()
		for until := time.Now().Add(10 * time.Second); !ok(); {
			if time.Now().After(until) {
				t.Fatalf("waiting for %s", label)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	replace := map[string]string{}
	overlay := func(file, anchor, insert string) {
		src := filepath.Join(root, file)
		b := read(src)
		if strings.Count(b, anchor) != 1 {
			t.Fatalf("test hook anchor changed: %s", file)
		}
		dst := path(filepath.Base(file))
		write(dst, strings.Replace(b, anchor, insert+anchor, 1))
		replace[src] = dst
	}
	overlay("lyko/subscription.go", "return trackedRequestPrefix + c.nextID(kind)", `if kind == "g" { return trackedRequestPrefix + "g-reused" }
 `)
	// Hold the encoded response after the worker completes. Delaying the
	// worker itself would exercise cancellation, never a late receipt.
	const receipt = `&wa.Msg{T: "fend", ID: id, OK: true, Size: size, SHA256: hex.EncodeToString(h.Sum(nil))}`
	overlay("lykod/fs.go", "r.send("+receipt+")", `
 if _, err := os.Stat(p+".hold"); err == nil {
  wire := wa.EncodeMsg(`+receipt+`)
  go func() {
   if err := os.WriteFile(p+".ready", []byte(id), 0600); err != nil { panic(err) }
   for {
    if _, err := os.Stat(p+".hold"); os.IsNotExist(err) { break }
    time.Sleep(10 * time.Millisecond)
   }
   select { case r.lo <- wire: case <-r.done: }
  }()
  return
 }
 `)
	write(path("overlay.json"), mustJSON(map[string]any{"Replace": replace}))
	for _, name := range []string{"lyko", "lykod", "lykohub"} {
		cmd := exec.Command("go", "build", "-overlay", path("overlay.json"), "-o", path(name+".exe"), "./"+name)
		cmd.Dir = root
		cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", name, err, b)
		}
	}
	for _, env := range os.Environ() {
		k, _, _ := strings.Cut(env, "=")
		if strings.HasPrefix(strings.ToUpper(k), "LYKO") || strings.HasPrefix(strings.ToUpper(k), "AGCTL_") {
			t.Setenv(k, "")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	launch := func(name string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, path(name+".exe"), args...)
		cmd.Dir = dir
		if name == "lyko" {
			cmd.Stdout = new(bytes.Buffer)
		} else {
			f, err := os.Create(path(name + ".log"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			cmd.Stderr = f
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		return cmd
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	key := func() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
	nodeKey, ctrlKey := key(), key()
	write(path("keys"), nodeKey+" agent node\n"+ctrlKey+" ctrl tester\n")
	cfg := func(token string) string {
		return mustJSON(map[string]any{"urls": []string{"wss://" + addr + "/ws"}, "token": token, "id": "node1", "caCert": path("ca.pem"), "auditLog": path("ctrl.jsonl")})
	}
	write(path("node.json"), cfg(nodeKey))
	write(path("ctrl.json"), cfg(ctrlKey))
	launch("lykohub", "-addr", addr, "-tls-selfsign", "-tls-selfsign-out", path("ca.pem"), "-tls-host", "127.0.0.1", "-keysfile", path("keys"), "-audit", path("hub.jsonl"))
	wait("self-signed CA", func() bool { return read(path("ca.pem")) != "" })
	node := launch("lykod", "-config", path("node.json"), "-read-only")
	wait("node online", func() bool { return strings.Contains(read(path("hub.jsonl")), `"agent_online"`) })
	target := path("target")
	write(target, "original")
	start := func(name, timeout string, hold bool) *exec.Cmd {
		t.Helper()
		src := path(name)
		write(src, "data-"+name)
		if hold {
			write(src+".hold", "pause")
		}
		cmd := launch("lyko", "--config", path("ctrl.json"), "--json", "--relay", "-a", "node1", "--timeout", timeout, "get", src, target)
		if hold {
			wait("node paused before "+name+" receipt", func() bool { return read(src+".ready") != "" })
		}
		return cmd
	}
	release := func(name string) {
		if err := os.Remove(path(name + ".hold")); err != nil {
			t.Fatal(err)
		}
	}
	check := func(cmd *exec.Cmd, name string, want int, expected string) {
		t.Helper()
		_ = cmd.Wait()
		var out fileOut
		if err := json.Unmarshal(cmd.Stdout.(*bytes.Buffer).Bytes(), &out); err != nil {
			t.Fatalf("%s invalid JSON: %v exit=%d", name, err, cmd.ProcessState.ExitCode())
		}
		if got := cmd.ProcessState.ExitCode(); got != want || out.OK != (want == 0) || out.Mode != "wss-relay" {
			t.Fatalf("%s exit=%d want=%d ok=%t mode=%s err=%q", name, got, want, out.OK, out.Mode, out.Error)
		}
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(expected)))
		if read(target) != expected || (want == 0 && out.SHA256 != sum) {
			t.Fatalf("%s target bytes or digest changed", name)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".commit-") || strings.Contains(e.Name(), ".rx-") {
				t.Fatalf("%s leaked staging", name)
			}
		}
		t.Logf("%s exit=%d target sha256=%s", name, want, sum)
	}
	check(start("normal", "5s", false), "normal", 0, "data-normal")
	old := start("old", "2s", true)
	check(old, "old", exitTimeout, "data-normal")
	fresh := start("fresh", "10s", true)
	oldID := read(path("old.ready"))
	if oldID == read(path("fresh.ready")) {
		t.Fatal("hub reused internal id")
	}
	release("old")
	wait("unrouted old receipt", func() bool { return strings.Contains(read(path("lykohub.log")), "type=fend id="+oldID) })
	if read(target) != "data-normal" {
		t.Fatal("late reply committed a file")
	}
	release("fresh")
	check(fresh, "fresh", 0, "data-fresh")
	edited := start("edit", "5s", true)
	write(target, "user edit")
	release("edit")
	check(edited, "edit", exitFailed, "user edit")
	lost := start("lost", "2s", true)
	if err := node.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = node.Wait()
	check(lost, "lost", exitTimeout, "user edit")
	var gets []string
	for _, line := range strings.Split(strings.TrimSpace(read(path("hub.jsonl"))), "\n") {
		var e struct{ Event, Action, ReqID, Summary string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Event == "cmd_dispatch" && e.Action == "get" {
			if e.ReqID != trackedRequestPrefix+"g-reused" {
				t.Fatal("request ID changed")
			}
			gets = append(gets, filepath.Base(e.Summary))
		}
	}
	if strings.Join(gets, ",") != "normal,old,fresh,edit,lost" {
		t.Fatalf("unexpected get dispatches %q", gets)
	}
}
