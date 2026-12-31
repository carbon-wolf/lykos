package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestGate_Tier0GitAndRgRemoved(t *testing.T) {
	cases := []string{
		"git branch newbranch",
		"git branch --move a b",
		"git diff --output=out.txt",
		"git diff --no-index --output=out.txt A B",
		"git log --output=out.txt -p",
		"git show --output=out.txt HEAD",
		"git show --ext-diff HEAD",
		"git status",
		"rg pattern .",
		"rg --pre powershell.exe x y",
	}
	for _, cmd := range cases {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestGate_Tier0OutputAndStdinGuards(t *testing.T) {
	mustConfirm := []string{
		"uniq in.txt out.txt",
		"uniq",
		"sort",
		"sort --compress-program=evil file.txt",
		"more",
		"findstr foo",
		`find "foo"`,
		"netsh interface portproxy add v4tov4 listenport=8080 connectaddress=1.2.3.4 show",
		"netsh -f script.txt show",
	}
	for _, cmd := range mustConfirm {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
	mustAllow := []string{
		"uniq file.txt",
		"dir | uniq",
		"sort file.txt",
		"dir | sort",
		"more file.txt",
		"dir | more",
		"findstr foo file.txt",
		"netstat -ano | findstr 443",
		`find "foo" file.txt`,
		"find /var/log -name '*.log'",
		"netsh show",
	}
	for _, cmd := range mustAllow {
		dec := evaluateExec(cmd)
		if dec.Tier != tierAllow {
			t.Errorf("%q: expected Tier 0 allow, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestGate_IpconfigWhitelistAndUnixGuards(t *testing.T) {
	mustConfirm := []string{
		"ipconfig /release6",
		"ipconfig /renew6",
		"ipconfig /setclassid Ethernet test",
		"ipconfig /flushdns",
		"ipconfig /registerdns",
		"ipconfig Ethernet",
		"ifconfig",
		"ifconfig eth0 down",
		"ifconfig eth0 10.0.0.1 netmask 255.0.0.0",
		"file -C -m /tmp/x",
		"file -C",
		"file -m /tmp/x",
		"arp -a -d 1.2.3.4",
		"arp -a -s 1.2.3.4 00:11:22:33:44:55",
		"arp -d 1.2.3.4",
	}
	for _, cmd := range mustConfirm {
		dec := evaluateExec(cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("%q: expected Tier 1 confirm, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
	mustAllow := []string{
		"ipconfig",
		"ipconfig /all",
		"ipconfig /allcompartments",
		"ipconfig /displaydns",
		"ipconfig /showclassid Ethernet",
		"file /tmp/x",
		"arp -a",
		"arp -a 192.0.2.1",
		"arp -n 192.0.2.1",
	}
	for _, cmd := range mustAllow {
		dec := evaluateExec(cmd)
		if dec.Tier != tierAllow {
			t.Errorf("%q: expected Tier 0 allow, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestRawShellNormalCloseAudited(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		close  func(*replShellHarness)
	}{
		{"local_quit", "local_quit", func(h *replShellHarness) { h.r.handleLine(":quit") }},
		{"remote_exit", "remote_exit", func(h *replShellHarness) { h.r.asyncMsg(wa.Msg{T: "shell_exit", ID: "sh-test-1"}) }},
		{"remote_error", "remote_error", func(h *replShellHarness) { h.r.asyncMsg(wa.Msg{T: "err", ID: "sh-test-1", Msg: "denied"}) }},
		{"agent_offline", "agent_offline", func(h *replShellHarness) { h.r.getC().routeMsg(wa.Msg{T: "agents"}); h.r.asyncMsg(wa.Msg{T: "agents"}) }},
		{"repl_exit", "repl_exit", func(h *replShellHarness) {
			h.r.finishRawShellReport("repl_exit", "REPL exited")
		}},
		{"session_changed", "session_changed", func(h *replShellHarness) {
			h.r.finishRawShellReport("session_changed", "session changed")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newShellHarness(t, strings.NewReader(""))
			recPath := h.r.shellRec.Path()

			tc.close(h)

			entries := h.auditEntries(t)
			if len(entries) != 1 {
				t.Fatalf("expected 1 shell_close audit entry, got %d: %+v", len(entries), entries)
			}
			e := entries[0]
			if e.Source != "repl-shell" || e.Action != "shell_close" || e.Decision != tc.reason || !e.OK || e.ExitCode != exitOK {
				t.Fatalf("unexpected shell_close audit entry: %+v", e)
			}
			if e.Agent != "node1" || e.Session != "sh-test-1" || e.Recording != recPath {
				t.Fatalf("shell_close audit missing metadata: %+v", e)
			}
		})
	}
}

func TestDefaultShellRecordDirNoHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if got := defaultShellRecordDir(); got != "" {
		t.Fatalf("expected no implicit relative recording directory without a home directory, got %q", got)
	}
}

func TestRawShellRefusesWithoutHomeAndExplicitRecordDir(t *testing.T) {
	h := newShellHarness(t, strings.NewReader(""))
	resetShellHarnessToREPL(t, h)
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	h.r.opts.shellRecordDir = ""

	h.r.handleLine("shell --unsafe")

	if msgs := h.barrier(t); len(msgs) != 0 {
		t.Fatalf("raw shell started without a determinable recording directory: %s", formatShellWire(msgs))
	}
	if h.r.shellOn || h.r.shellRec != nil {
		t.Fatal("raw shell entered without a recording directory")
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Action != "shell_open" || entries[0].Decision != "error" || entries[0].OK {
		t.Fatalf("expected shell_open error audit without a home directory: %+v", entries)
	}
}

func TestShellRecordDirRejectsBroadPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows DACL is inherited and not verifiable via os.FileMode")
	}
	dir := filepath.Join(t.TempDir(), "shared-recordings")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("create shared recording directory: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod shared recording directory: %v", err)
	}
	rec, err := newShellRecorder(dir, "node1", "sh-test-1")
	if rec != nil {
		_ = rec.close("test_cleanup", "")
	}
	if err == nil {
		t.Fatalf("newShellRecorder accepted group/other-accessible directory %q", dir)
	}
}
