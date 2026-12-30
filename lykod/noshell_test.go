//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

func boolPtr(b bool) *bool { return &b }

func TestResolveAllowShellPrecedence(t *testing.T) {
	cases := []struct {
		name   string
		cfg    *appCfg
		noFlag bool
		want   bool
	}{
		{"default_allows_shell", nil, false, true},
		{"omitted_config_allows_shell", &appCfg{}, false, true},
		{"config_false_disables", &appCfg{AllowShell: boolPtr(false)}, false, false},
		{"config_true_allows", &appCfg{AllowShell: boolPtr(true)}, false, true},
		{"cli_no_shell_overrides_config_true", &appCfg{AllowShell: boolPtr(true)}, true, false},
		{"cli_no_shell_cannot_reenable_config_false", &appCfg{AllowShell: boolPtr(false)}, true, false},
	}
	for _, tc := range cases {
		if got := resolveAllowShell(tc.cfg, tc.noFlag); got != tc.want {
			t.Errorf("%s: resolveAllowShell()=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAllowShellJSONAndEnv(t *testing.T) {
	var cfg appCfg
	if err := json.Unmarshal([]byte(`{"allowShell":false}`), &cfg); err != nil {
		t.Fatalf("decode allowShell false: %v", err)
	}
	if cfg.AllowShell == nil || *cfg.AllowShell {
		t.Fatalf("allowShell:false was not preserved: %+v", cfg.AllowShell)
	}
	var omitted appCfg
	if err := json.Unmarshal([]byte(`{}`), &omitted); err != nil {
		t.Fatalf("decode omitted allowShell: %v", err)
	}
	if omitted.AllowShell != nil {
		t.Fatal("omitted allowShell must remain nil to keep the default-enabled behavior")
	}

	path := filepath.Join(t.TempDir(), "lykod.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	t.Setenv("LYKOD_ALLOW_SHELL", "false")
	loaded, err := loadCfg(path)
	if err != nil {
		t.Fatalf("loadCfg: %v", err)
	}
	if loaded.AllowShell == nil || *loaded.AllowShell {
		t.Fatalf("LYKOD_ALLOW_SHELL=false not applied: %+v", loaded.AllowShell)
	}

	t.Setenv("LYKOD_ALLOW_SHELL", "flase")
	if _, err := loadCfg(path); err == nil {
		t.Fatal("invalid LYKOD_ALLOW_SHELL must fail closed with an error, not fall back to default-enabled")
	}
}

func TestNoShellBlocksOnlyShellEntryMessages(t *testing.T) {
	a := &agent{noShell: true}
	for _, typ := range []string{"shell_start", "sin"} {
		if !a.blocksShell(&wa.Msg{T: typ}) {
			t.Errorf("no-shell must block %q", typ)
		}
	}
	for _, typ := range []string{"exec", "exec_async", "shell_stop", "ping", "ls"} {
		if a.blocksShell(&wa.Msg{T: typ}) {
			t.Errorf("no-shell must not block %q", typ)
		}
	}
	if (&agent{}).blocksShell(&wa.Msg{T: "shell_start"}) {
		t.Fatal("shell must remain allowed by default when no-shell is not enabled")
	}
}

type noShellStdin struct {
	writes int
	closed bool
}

func (w *noShellStdin) Write(p []byte) (int, error) { w.writes++; return len(p), nil }
func (w *noShellStdin) Close() error                { w.closed = true; return nil }

func TestNoShellBlocksShellSinBeforeWritingStdin(t *testing.T) {
	stdin := &noShellStdin{}
	a := &agent{
		conn:    &websocket.Conn{},
		noShell: true,
		shellIn: map[string]io.WriteCloser{"sh-1": stdin},
		hiQ:     make(chan []byte, 1),
		wDone:   make(chan struct{}),
	}
	msg := &wa.Msg{T: "sin", Agent: "node1", ID: "sh-1", D: "whoami"}

	a.handle(msg)

	if stdin.writes != 0 || stdin.closed {
		t.Fatalf("no-shell agent wrote to shell stdin: writes=%d closed=%v", stdin.writes, stdin.closed)
	}
	select {
	case b := <-a.hiQ:
		reply, err := wa.DecodeMsg(b)
		if err != nil {
			t.Fatalf("decode no-shell error reply: %v", err)
		}
		if reply.T != "err" || reply.ID != msg.ID || reply.Msg == "" {
			t.Fatalf("unexpected no-shell error reply: %+v", reply)
		}
	default:
		t.Fatal("no-shell agent did not return an error for sin")
	}
}
