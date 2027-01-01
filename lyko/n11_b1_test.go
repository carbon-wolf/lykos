package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- B1: shared CLI/REPL intent parity ----------

func n11IntentFingerprint(in parsedIntent) string {
	var b strings.Builder
	b.WriteString("action=" + in.Action)
	b.WriteString("|execLike=")
	if in.ExecLike {
		b.WriteString("1")
	} else {
		b.WriteString("0")
	}
	b.WriteString("|body=" + in.Body)
	b.WriteString("|args=" + strings.Join(in.Args, "\x00"))
	b.WriteString("|rawTarget=" + in.RawTarget)
	var bools []string
	for k, v := range in.Bools {
		if v {
			bools = append(bools, k)
		}
	}
	for i := 1; i < len(bools); i++ {
		for j := i; j > 0 && bools[j] < bools[j-1]; j-- {
			bools[j], bools[j-1] = bools[j-1], bools[j]
		}
	}
	b.WriteString("|bools=" + strings.Join(bools, ","))
	var vals []string
	for k, v := range in.Values {
		vals = append(vals, k+"="+v)
	}
	for i := 1; i < len(vals); i++ {
		for j := i; j > 0 && vals[j] < vals[j-1]; j-- {
			vals[j], vals[j-1] = vals[j-1], vals[j]
		}
	}
	b.WriteString("|values=" + strings.Join(vals, ","))
	var lists []string
	for k, vs := range in.Lists {
		lists = append(lists, k+"="+strings.Join(vs, "\x00"))
	}
	for i := 1; i < len(lists); i++ {
		for j := i; j > 0 && lists[j] < lists[j-1]; j-- {
			lists[j], lists[j-1] = lists[j-1], lists[j]
		}
	}
	b.WriteString("|lists=" + strings.Join(lists, ","))
	b.WriteString("|path=")
	if in.Path.RelayOnly {
		b.WriteString("relay")
	}
	if in.Path.URelayOnly {
		b.WriteString("urelay")
	}
	return b.String()
}

func n11ParseREPLLine(t *testing.T, line string) (parsedIntent, error) {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) == 0 {
		t.Fatalf("empty REPL line")
	}
	return parseREPLIntent(fields[0], strings.TrimSpace(line[len(fields[0]):]))
}

func TestN11IntentParity(t *testing.T) {
	hexTarget := n11SyntheticKeyHex(7)
	type tc struct {
		name string
		cli  []string
		repl string
	}
	cases := []tc{
		{name: "exec alias run yes timeout callback", cli: []string{"run", "-y", "--timeout", "5s", "echo", "hi"}, repl: "run -y --timeout 5s echo hi"},
		{name: "exec body keeps dry-run after positional", cli: []string{"exec", "-y", "hostname", "--dry-run"}, repl: "exec -y hostname --dry-run"},
		{name: "exec dash-dash starts body", cli: []string{"exec", "-y", "--", "--dry-run"}, repl: "exec -y -- --dry-run"},
		{name: "exec quoted body", cli: []string{"exec", "-y", `echo "hello world" && echo bye`}, repl: `exec -y echo "hello world" && echo bye`},
		{name: "get alias download before-positional flags", cli: []string{"download", "-r", "--resume", "--parallel", "4", "remote", "local"}, repl: "download -r --resume --parallel 4 remote local"},
		{name: "get flags after positionals", cli: []string{"get", "remote", "local", "--resume"}, repl: "get remote local --resume"},
		{name: "get explicit timeout", cli: []string{"get", "--timeout", "5s", "remote", "local"}, repl: "get --timeout 5s remote local"},
		{name: "get relay policy", cli: []string{"get", "--relay", "remote", "local"}, repl: "get --relay remote local"},
		{name: "get urelay policy", cli: []string{"get", "--urelay", "remote", "local"}, repl: "get --urelay remote local"},
		{name: "put alias upload compress", cli: []string{"upload", "--gzip", "local", "remote"}, repl: "upload --gzip local remote"},
		{name: "put relay policy", cli: []string{"put", "--relay", "local", "remote"}, repl: "put --relay local remote"},
		{name: "ls alias dir recursive", cli: []string{"dir", "-r", "."}, repl: "dir -r ."},
		{name: "stat hash", cli: []string{"stat", "path", "--hash"}, repl: "stat path --hash"},
		{name: "jobs", cli: []string{"jobs"}, repl: "jobs"},
		{name: "joblog alias log follow", cli: []string{"log", "j1", "--follow"}, repl: "log j1 --follow"},
		{name: "update yes", cli: []string{"update", "-y", "lykod.exe"}, repl: "update -y lykod.exe"},
		{name: "stop alias bye yes", cli: []string{"stop", "--yes"}, repl: "bye --yes"},
		{name: "revoke hex yes", cli: []string{"revoke", "-y", hexTarget}, repl: "revoke -y " + hexTarget},
		{name: "revoke label yes", cli: []string{"revoke", "-y", "node-alpha-keep"}, repl: "revoke -y node-alpha-keep"},
		{name: "pf list flags", cli: []string{"pf", "-L", "18080:127.0.0.1:80", "-R", "127.0.0.1:8080:127.0.0.1:80"}, repl: "pf -L 18080:127.0.0.1:80 -R 127.0.0.1:8080:127.0.0.1:80"},
		{name: "vnc values", cli: []string{"vnc", "--fps", "15", "--q", "60", "--scale", "0.5", "--view", "--port", "9000"}, repl: "vnc --fps 15 --q 60 --scale 0.5 --view --port 9000"},
		{name: "clip set text", cli: []string{"clip", "set", "hello", "world"}, repl: "clip set hello world"},
		{name: "keys", cli: []string{"keys"}, repl: "keys"},
		{name: "nodes alias list", cli: []string{"list"}, repl: "list"},
		{name: "whoami alias status", cli: []string{"status"}, repl: "status"},
		{name: "elevate yes", cli: []string{"elevate", "-y"}, repl: "elevate -y"},
		{name: "screenshot out alias normalized to path", cli: []string{"screenshot", "-o", "shot.png"}, repl: "screenshot shot.png"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliIn, cliErr := parseCLIIntent(tc.cli)
			if cliErr != nil {
				t.Fatalf("CLI intent rejected valid %v: %v", tc.cli, cliErr)
			}
			replIn, replErr := n11ParseREPLLine(t, tc.repl)
			if replErr != nil {
				t.Fatalf("REPL intent rejected valid %q: %v", tc.repl, replErr)
			}
			if got, want := n11IntentFingerprint(cliIn), n11IntentFingerprint(replIn); got != want {
				t.Fatalf("CLI/REPL intent mismatch:\nCLI : %s\nREPL: %s", got, want)
			}
			if cliIn.Source != "cli" || replIn.Source != "repl" {
				t.Fatalf("source labels = %q/%q, want cli/repl", cliIn.Source, replIn.Source)
			}
			if !cliIn.Known || !cliIn.Implemented || !replIn.Known || !replIn.Implemented {
				t.Fatalf("valid intent marked unknown/unimplemented: cli=%+v repl=%+v", cliIn, replIn)
			}
			if cliIn.Path != replIn.Path {
				t.Fatalf("path policy mismatch: cli=%+v repl=%+v", cliIn.Path, replIn.Path)
			}
		})
	}
}

func TestN11IntentRejectsInvalidOptions(t *testing.T) {
	cases := []struct {
		name    string
		cli     []string
		repl    string
		wantSub string
	}{
		{name: "unknown option", cli: []string{"exec", "--bogus", "hostname"}, repl: "exec --bogus hostname", wantSub: "bogus"},
		{name: "unsupported per-command option cli", cli: []string{"ls", "--rate", "10", "."}, repl: "ls --rate 10 .", wantSub: "rate"},
		{name: "unsupported put delete", cli: []string{"put", "--delete", "local", "remote"}, repl: "put --delete local remote", wantSub: "delete"},
		{name: "missing value", cli: []string{"get", "--parallel"}, repl: "get --parallel", wantSub: "value"},
		{name: "malformed timeout", cli: []string{"exec", "--timeout", "nope", "hostname"}, repl: "exec --timeout nope hostname", wantSub: "timeout"},
		{name: "malformed fps", cli: []string{"vnc", "--fps", "0"}, repl: "vnc --fps 0", wantSub: "fps"},
		{name: "bool with value", cli: []string{"get", "--resume=1", "remote", "local"}, repl: "get --resume=1 remote local", wantSub: "value"},
		{name: "relay and urelay combined", cli: []string{"get", "--relay", "--urelay", "remote", "local"}, repl: "get --relay --urelay remote local", wantSub: "cannot be used together"},
		{name: "relay unsupported on ls", cli: []string{"ls", "--relay", "."}, repl: "ls --relay .", wantSub: "relay"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCLIIntent(tc.cli); err == nil {
				t.Fatalf("CLI accepted invalid %v", tc.cli)
			} else if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) && !strings.Contains(strings.ToLower(err.Error()), "not supported") {
				t.Fatalf("CLI error %q does not explain rejection (%q)", err, tc.wantSub)
			}
			if _, err := n11ParseREPLLine(t, tc.repl); err == nil {
				t.Fatalf("REPL accepted invalid %q", tc.repl)
			} else if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) && !strings.Contains(strings.ToLower(err.Error()), "not supported") {
				t.Fatalf("REPL error %q does not explain rejection (%q)", err, tc.wantSub)
			}
		})
	}
	// CLI executable rejects unsupported flags/combinations before config,
	// audit, or dialing (no hub configured in this isolated workspace).
	t.Run("cli child rejects before side effects", func(t *testing.T) {
		w := n11NewWorkspace(t)
		for _, args := range [][]string{
			{"--json", "get", "--relay", "--urelay", "remote", "local"},
			{"--json", "put", "--delete", "local", "remote"},
			{"--json", "ls", "--rate", "10", "."},
			{"--text", "get", "--relay", "--urelay", "remote", "local"},
		} {
			stdout, stderr, code := runCLI(t, w.Work, w.Env, "", args...)
			if code != exitUsage {
				t.Fatalf("args %v exit=%d want %d stdout=%s stderr=%s", args, code, exitUsage, stdout, stderr)
			}
			if strings.Contains(stdout, "no hub URL configured") || strings.Contains(stderr, "no hub URL configured") {
				t.Fatalf("args %v reached dial/config path before rejection: stdout=%s stderr=%s", args, stdout, stderr)
			}
			if !strings.Contains(stdout+stderr, "--relay") && !strings.Contains(stdout+stderr, "--urelay") && !strings.Contains(stdout+stderr, "--delete") && !strings.Contains(stdout+stderr, "--rate") {
				t.Fatalf("args %v rejection output did not identify the option: stdout=%s stderr=%s", args, stdout, stderr)
			}
		}
		if _, err := os.Stat(w.Audit); !os.IsNotExist(err) {
			t.Fatalf("invalid CLI intent wrote audit log: %v", err)
		}
	})
}

// ---------- B1: per-operation path policy, no process globals ----------

func TestN11PathPolicyRelayURelayIsolation(t *testing.T) {
	t.Run("buildXferOpts reads per-operation options", func(t *testing.T) {
		o1 := newOptions()
		o1.relay = true
		x1 := buildXferOpts(o1, false)
		if !x1.Path.RelayOnly || x1.Path.URelayOnly {
			t.Fatalf("--relay xfer opts path = %+v", x1.Path)
		}
		o2 := newOptions()
		o2.urelay = true
		x2 := buildXferOpts(o2, true)
		if x2.Path.RelayOnly || !x2.Path.URelayOnly {
			t.Fatalf("--urelay xfer opts path = %+v", x2.Path)
		}
		if x1.Path == x2.Path {
			t.Fatal("different per-operation policies collapsed")
		}
	})

	t.Run("relay put skips p2p and reports actual wss path", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "hello relay")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		var p2pCalls, policyCalls, wssCalls atomic.Int32
		var wssPath pathPolicy
		putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("p2p must not be called with --relay")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			policyCalls.Add(1)
			return p2pRes{}, errors.New("p2p policy path must not be called with --relay")
		}
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			wssPath = opts.Path
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code != exitOK || !res.OK || res.Mode != "wss-relay" {
			t.Fatalf("relay put result code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 0 || policyCalls.Load() != 0 || wssCalls.Load() != 1 {
			t.Fatalf("relay path calls p2p=%d policyP2P=%d wss=%d, want 0/0/1", p2pCalls.Load(), policyCalls.Load(), wssCalls.Load())
		}
		if !wssPath.RelayOnly || wssPath.URelayOnly {
			t.Fatalf("WSS did not receive the per-op --relay policy: %+v", wssPath)
		}
		if !strings.Contains(res.P2PNote, "--relay") || !strings.Contains(res.P2PNote, "wss-relay") {
			t.Fatalf("relay actual-path notice missing: %q", res.P2PNote)
		}
	})

	t.Run("urelay propagates to p2p policy hook", func(t *testing.T) {
		local, sum, size := n1LocalInput(t, "hello urelay")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		var p2pCalls, policyCalls, wssCalls atomic.Int32
		var gotPath pathPolicy
		putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("legacy hook must not be used for nonzero policy")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			policyCalls.Add(1)
			gotPath = path
			return p2pRes{SHA256: sum, Size: size, Mode: "udp-relay"}, nil
		}
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			return res, exitFailed
		}
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "remote/x", 0, time.Second, xferOpts{Path: pathPolicy{URelayOnly: true}})
		if code != exitOK || !res.OK || res.Mode != "udp-relay" {
			t.Fatalf("urelay put result code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 0 || policyCalls.Load() != 1 || wssCalls.Load() != 0 {
			t.Fatalf("urelay path calls legacyP2P=%d policyP2P=%d wss=%d, want 0/1/0", p2pCalls.Load(), policyCalls.Load(), wssCalls.Load())
		}
		if !gotPath.URelayOnly || gotPath.RelayOnly {
			t.Fatalf("p2p policy hook received wrong path: %+v", gotPath)
		}
	})

	t.Run("relay get skips p2p hooks and sends wss get", func(t *testing.T) {
		oldP2P, oldPolicy := p2pGetRangeHook, p2pPolicyGetRangeHook
		t.Cleanup(func() { p2pGetRangeHook, p2pPolicyGetRangeHook = oldP2P, oldPolicy })
		var legacyCalls, policyCalls atomic.Int32
		p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			legacyCalls.Add(1)
			return p2pRes{}, errors.New("--relay must not call legacy p2p range")
		}
		p2pPolicyGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			policyCalls.Add(1)
			return p2pRes{}, errors.New("--relay must not call p2p policy range")
		}
		h := newN11TestHub(t)
		local := filepath.Join(t.TempDir(), "target.bin")
		type call struct {
			res  *fileOut
			code int
		}
		done := make(chan call, 1)
		go func() {
			res, code := h.Ctl.getJSON("agent-1", "remote/x", local, 0, 0, 2*time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
			done <- call{res, code}
		}()
		frame := h.Next(t, "wss get frame")
		if frame.T != "get" || frame.Agent != "agent-1" {
			t.Fatalf("unexpected first frame for --relay get: %+v", frame)
		}
		h.Ctl.routeMsg(wa.Msg{T: "err", ID: frame.ID, Agent: "agent-1", Msg: "test abort"})
		select {
		case got := <-done:
			if got.code == exitOK || (got.res != nil && got.res.OK) {
				t.Fatalf("aborted WSS get unexpectedly succeeded: code=%d res=%+v", got.code, got.res)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("relay get did not return after route err")
		}
		if legacyCalls.Load() != 0 || policyCalls.Load() != 0 {
			t.Fatalf("--relay get called p2p hooks legacy=%d policy=%d", legacyCalls.Load(), policyCalls.Load())
		}
	})

	t.Run("urelay with rate only reports wss", func(t *testing.T) {
		local, _, _ := n1LocalInput(t, "hello rate")
		oldP2P, oldPolicy, oldSnap, oldWSS := putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() {
			putP2PFileHook, putP2PPolicyFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldPolicy, oldSnap, oldWSS
		})
		var p2pCalls, policyCalls, wssCalls atomic.Int32
		putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			p2pCalls.Add(1)
			return p2pRes{}, errors.New("unexpected")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			policyCalls.Add(1)
			return p2pRes{}, errors.New("unexpected")
		}
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			return res, exitOK
		}
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.putJSON("agent-1", local, "remote/x", 1024, time.Second, xferOpts{Path: pathPolicy{URelayOnly: true}})
		if code != exitOK || !res.OK || res.Mode != "wss-relay" {
			t.Fatalf("rate-limited urelay put result code=%d res=%+v", code, res)
		}
		if p2pCalls.Load() != 0 || policyCalls.Load() != 0 || wssCalls.Load() != 1 {
			t.Fatalf("rate-limited urelay calls p2p=%d policy=%d wss=%d, want 0/0/1", p2pCalls.Load(), policyCalls.Load(), wssCalls.Load())
		}
		if !strings.Contains(res.P2PNote, "wss-relay") || !strings.Contains(res.P2PNote, "--urelay skipped") {
			t.Fatalf("rate-limited path notice missing actual wss path: %q", res.P2PNote)
		}
	})

	t.Run("urelay pool lease never reuses direct link", func(t *testing.T) {
		now := time.Now()
		direct := &fastLink{agentID: "agent-1", mode: "direct", lastUse: now}
		relay := &fastLink{agentID: "agent-1", mode: "udp-relay", lastUse: now}
		pool := &fastPool{links: map[string][]*fastLink{"agent-1": {direct, relay}}}
		if got := pool.leaseWithPolicy("agent-1", pathPolicy{RelayOnly: true}); got != nil {
			t.Fatalf("--relay leased a UDP link: %+v", got)
		}
		if direct.busy || relay.busy {
			t.Fatal("--relay lease mutated pool links")
		}
		if got := pool.leaseWithPolicy("agent-1", pathPolicy{URelayOnly: true}); got != relay {
			t.Fatalf("--urelay leased %+v, want only the udp-relay link", got)
		}
		pool.mu.Lock()
		directBusy := direct.busy
		pool.mu.Unlock()
		if directBusy {
			t.Fatal("--urelay marked the direct link busy")
		}
		if got := pool.leaseWithPolicy("agent-1", pathPolicy{}); got != direct {
			t.Fatalf("default policy leased %+v, want direct link", got)
		}
	})

	t.Run("p2pRun refuses relay before any frame", func(t *testing.T) {
		h := newN11TestHub(t)
		called := false
		_, err := h.Ctl.p2pRun("agent-1", p2pOp{op: "put", policy: pathPolicy{RelayOnly: true}}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
			called = true
			return p2pRes{}, nil
		})
		if err == nil || called || !strings.Contains(err.Error(), "relay-forbids-p2p") {
			t.Fatalf("relay p2pRun error=%v called=%v, want relay-forbids-p2p without transfer", err, called)
		}
		h.AssertNoExtraFrames(t)
	})
}

func TestN11WatchIntentValidation(t *testing.T) {
	in, err := watchIntentFromOptions(&options{watchAny: true, watchCount: 2, watchExec: "echo hi", yes: true, timeoutSet: true, timeout: 10 * time.Second, agent: "node1"})
	if err != nil {
		t.Fatalf("valid watch options rejected: %v", err)
	}
	if in.Action != "watch" || !in.Bools["any"] || !in.Bools["yes"] || in.Values["count"] != "2" || in.Values["exec"] != "echo hi" || in.Values["timeout"] != "10s" {
		t.Fatalf("unexpected watch intent: %+v", in)
	}
	for _, tc := range []struct {
		name string
		o    *options
		want string
	}{
		{"dry-run", &options{dryRun: true}, "--dry-run"},
		{"relay", &options{relay: true}, "--relay"},
		{"urelay", &options{urelay: true}, "--urelay"},
		{"bad count", &options{watchCount: -1}, "count"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := watchIntentFromOptions(tc.o); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("watch options %+v error=%v, want mention %q", tc.o, err, tc.want)
			}
		})
	}
}

// ---------- B1: approval object binding ----------

func n11ValidPlanForTest(t *testing.T, root, agent, remoteRoot string) *syncPlan {
	t.Helper()
	p := &syncPlan{
		Version: syncPlanVersion, Agent: agent,
		RemoteRoot: remoteRoot, LocalRoot: root,
		RemoteSnapshot: "snap",
		Skipped:        1,
		Items: []syncPlanItem{{
			Action: syncActionKeep, Path: "a.txt", Size: 1,
			SHA256: strings.Repeat("ab", 32),
			Remote: joinRemote(remoteRoot, "a.txt"),
			Local:  filepath.Join(root, "a.txt"),
		}},
	}
	p.PlanSHA256 = p.digest()
	return p
}

func TestN11ApprovalBinding(t *testing.T) {
	t.Run("target connection action scope options", func(t *testing.T) {
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r := &replState{c: c}
		opts := xferOpts{Resume: true, Path: pathPolicy{URelayOnly: true}, AuditSource: "repl"}
		ap, err := newApproval(c, r, "node1", "put", "remote", "local", opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := ap.validateFor("put", "remote", "local", opts); err != nil {
			t.Fatalf("fresh approval rejected: %v", err)
		}
		if err := ap.validateFor("get", "remote", "local", opts); err == nil {
			t.Fatal("approval accepted a different action")
		}
		if err := ap.validateFor("put", "remote-other", "local", opts); err == nil {
			t.Fatal("approval accepted a different remote target")
		}
		if err := ap.validateFor("put", "remote", "local-other", opts); err == nil {
			t.Fatal("approval accepted a different local target")
		}
		c.setCurrentAgent("node2")
		if err := ap.validate(opts); err == nil || !strings.Contains(err.Error(), "target changed") {
			t.Fatalf("node switch did not invalidate approval: %v", err)
		}
		c.setCurrentAgent("node1")
		other := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r.setC(other)
		if err := ap.validate(opts); err == nil || !strings.Contains(err.Error(), "connection generation") {
			t.Fatalf("connection generation change did not invalidate approval: %v", err)
		}
		r.setC(c)
		changed := opts
		changed.Path = pathPolicy{RelayOnly: true}
		if err := ap.validate(changed); err == nil || !strings.Contains(err.Error(), "options changed") {
			t.Fatalf("option change did not invalidate approval: %v", err)
		}
	})

	t.Run("plan digest and agent are checked separately", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		remoteRoot := "remote/tree"
		p := n11ValidPlanForTest(t, root, "node1", remoteRoot)
		opts := xferOpts{Sync: true, Delete: true, DeletePlan: p, Path: pathPolicy{URelayOnly: true}}
		c := &ctl{cur: "node1"}
		ap, err := newApproval(c, nil, "node1", "sync-delete", remoteRoot, root, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := ap.validateFor("sync-delete", remoteRoot, root, opts); err != nil {
			t.Fatalf("valid plan approval rejected: %v", err)
		}
		// A plan with a valid digest but bound to another agent is not
		// authorized by its digest alone.
		wrongAgent := n11ValidPlanForTest(t, root, "node2", remoteRoot)
		wrongAgent.PlanSHA256 = wrongAgent.digest()
		wopts := xferOpts{Sync: true, Delete: true, DeletePlan: wrongAgent}
		apWrong, err := newApproval(c, nil, "node1", "sync-delete", remoteRoot, root, wopts)
		if err != nil {
			t.Fatal(err)
		}
		if err := apWrong.validateFor("sync-delete", remoteRoot, root, wopts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent") {
			t.Fatalf("valid digest for wrong agent was accepted: %v", err)
		}
		// A copied plan with identical digest is still a different approval object.
		cp := *p
		cp.Items = append([]syncPlanItem(nil), p.Items...)
		copts := opts
		copts.DeletePlan = &cp
		if err := ap.validateFor("sync-delete", remoteRoot, root, copts); err == nil || !strings.Contains(err.Error(), "replaced") {
			t.Fatalf("replaced plan was accepted: %v", err)
		}
	})

	t.Run("mutated plan or options invalidate", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		remoteRoot := "remote/tree"
		p := n11ValidPlanForTest(t, root, "node1", remoteRoot)
		opts := xferOpts{Sync: true, Delete: true, DeletePlan: p}
		c := &ctl{cur: "node1"}
		ap, err := newApproval(c, nil, "node1", "sync-delete", remoteRoot, root, opts)
		if err != nil {
			t.Fatal(err)
		}
		mutated := *p
		mutated.PlanSHA256 = strings.Repeat("cd", 32)
		mopts := opts
		mopts.DeletePlan = &mutated
		if err := ap.validateFor("sync-delete", remoteRoot, root, mopts); err == nil {
			t.Fatal("mutated plan digest was accepted")
		}
		changedOpts := opts
		changedOpts.Parallel = 3
		if err := ap.validateFor("sync-delete", remoteRoot, root, changedOpts); err == nil || !strings.Contains(err.Error(), "options changed") {
			t.Fatalf("changed plan options did not invalidate: %v", err)
		}
		// Mutating the approved plan in place changes its computed digest.
		p.Items = append(p.Items, syncPlanItem{Action: syncActionKeep, Path: "b.txt", Size: 1, SHA256: strings.Repeat("ef", 32), Remote: joinRemote(remoteRoot, "b.txt"), Local: filepath.Join(root, "b.txt")})
		if err := ap.validateFor("sync-delete", remoteRoot, root, opts); err == nil || !strings.Contains(err.Error(), "digest changed") {
			t.Fatalf("in-place mutated plan was accepted: %v", err)
		}
	})

	t.Run("background work uses frozen target not changed cur", func(t *testing.T) {
		oldP2P, oldSnap, oldWSS := putP2PFileHook, putSnapshotRemoteHook, putWSSHook
		t.Cleanup(func() { putP2PFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldSnap, oldWSS })
		putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			return p2pRes{}, errors.New("--relay must skip p2p")
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		wssDone := make(chan struct{})
		var once, releaseOnce sync.Once
		releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
		var snapAgent, wssAgent string
		var mu sync.Mutex
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			mu.Lock()
			snapAgent = agentID
			mu.Unlock()
			return n1AbsentSnapshot()
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			mu.Lock()
			wssAgent = agentID
			mu.Unlock()
			// The operation has passed approval and is now in flight. Block it
			// here while the interactive target switches; an in-flight attempt
			// may finish against the frozen target, but no new dispatch may start.
			once.Do(func() { close(entered) })
			<-release
			res.OK, res.Mode, res.Result = true, "wss-relay", putResultCommitted
			close(wssDone)
			return res, exitOK
		}
		local, _, _ := n1LocalInput(t, "frozen target")
		h := newN11TestHub(t)
		c := h.Ctl
		c.setCurrentAgent("node1")
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		oldConsole := console
		console = &lockedBuffer{}
		t.Cleanup(func() { console = oldConsole })
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		bgBefore := atomic.LoadInt32(&replBgRun)
		t.Cleanup(func() {
			releaseFn()
			deadline := time.Now().Add(3 * time.Second)
			for atomic.LoadInt32(&replBgRun) != bgBefore && time.Now().Before(deadline) {
				runtime.Gosched()
			}
		})
		r.handleLine("put --bg --relay " + local + " remote/x")
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("background put did not reach the in-flight WSS attempt")
		}
		// Switch the interactive target while the approved WSS attempt is in
		// flight; the in-flight task must keep using its frozen agent ID, never
		// the mutable c.cur, while any new dispatch would be approval-blocked.
		c.setCurrentAgent("node2")
		releaseFn()
		select {
		case <-wssDone:
		case <-time.After(3 * time.Second):
			t.Fatal("background put did not finish")
		}
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&replBgRun) != bgBefore {
			if time.Now().After(deadline) {
				t.Fatal("background task did not settle")
			}
			runtime.Gosched()
		}
		mu.Lock()
		gotSnap, gotWSS := snapAgent, wssAgent
		mu.Unlock()
		if gotSnap != "node1" || gotWSS != "node1" {
			t.Fatalf("background task used mutable target: snapshot=%q wss=%q, want node1", gotSnap, gotWSS)
		}
		if h.Total() != 0 {
			t.Fatalf("background put unexpectedly sent %d frame(s) through the real hub", h.Total())
		}
	})
}

// TestN11CLIGlobalOptionsCompatibility guards against the B1 regression where
// commands without command-specific flags (notably nodes/keys/help/wait) had
// no allowed-flag map entry and therefore rejected documented global options
// such as --config. Global connection/output/audit options must be accepted by
// every command; unknown options and command-specific options on the wrong
// command must still be rejected, and exec body boundaries are unchanged.
func TestN11CLIGlobalOptionsCompatibility(t *testing.T) {
	globalFlags := [][]string{
		{"--config", "cfg.json"}, {"--json"}, {"--text"}, {"--help"}, {"-h"},
		{"-u", "wss://example.test/"}, {"--url", "wss://example.test/"}, {"--ip", "127.0.0.1"},
		{"--user", "u"}, {"--pass", "p"}, {"--tok", "t"}, {"--stun", "127.0.0.1:3478"},
		{"--ca-cert", "ca.pem"}, {"--insecure"}, {"--insecure=false"},
		{"--audit-log", "audit.jsonl"}, {"--shell-record-dir", "sessions"},
		{"-a", "node1"}, {"--agent", "node1"}, {"--id", "node1"},
		{"-t", "5s"}, {"--timeout", "5s"}, {"--max", "1024"}, {"-y"}, {"--yes"},
	}
	commands := []string{
		"nodes", "list", "agents", "status", "keys", "help", "wait", "watch", "p2p-diag",
		"exec", "run", "gate-check", "get", "download", "put", "upload", "ls", "dir",
		"stat", "jobs", "joblog", "log", "jobkill", "update", "stop", "bye", "revoke",
		"elevate", "generate", "gen", "pf", "vnc", "clip", "ping", "screenshot", "sysinfo",
	}
	for _, cmd := range commands {
		for _, gf := range globalFlags {
			argv := append([]string{cmd}, gf...)
			in, err := parseCLIIntent(argv)
			if err != nil {
				t.Errorf("command %q rejected documented global option %v: %v", cmd, gf, err)
				continue
			}
			if !in.Known || !in.Implemented {
				t.Errorf("command %q with global %v marked unknown/unimplemented: %+v", cmd, gf, in)
			}
		}
	}
	// Global options before the command are accepted too.
	if in, err := parseCLIIntent([]string{"--config", "cfg.json", "--json", "nodes", "--text"}); err != nil {
		t.Fatalf("global flags before command rejected: %v", err)
	} else if in.Action != "nodes" || !in.Bools["json"] || !in.Bools["text"] || in.Values["config"] != "cfg.json" {
		t.Fatalf("global flags before command not captured: %+v", in)
	}

	// Truly unknown or command-specific options on other commands remain rejected.
	for _, argv := range [][]string{
		{"nodes", "--rate", "10"},
		{"keys", "--relay"},
		{"ls", "--delete"},
		{"put", "--delete", "local", "remote"},
		{"get", "--bogus"},
		{"generate", "--relay"},
		{"nodes", "--config"},
		{"nodes", "--json=true"},
		{"nodes", "--config", "cfg", "--dry-run"},
	} {
		if _, err := parseCLIIntent(argv); err == nil {
			t.Errorf("CLI accepted unsupported/malformed option combination %v", argv)
		}
	}
	// exec body boundary: global options after the first positional stay remote text.
	bodyIn, err := parseCLIIntent([]string{"exec", "--config", "cfg.json", "echo", "--json", "--config", "remote.json"})
	if err != nil {
		t.Fatalf("exec with local global option + remote body rejected: %v", err)
	}
	if bodyIn.Values["config"] != "cfg.json" || bodyIn.Body != "echo --json --config remote.json" {
		t.Fatalf("exec body boundary changed: values=%v body=%q", bodyIn.Values, bodyIn.Body)
	}
	// Same for a global option placed after exec's -- delimiter.
	if in, err := parseCLIIntent([]string{"exec", "--", "--json", "hostname"}); err != nil || in.Body != "--json hostname" {
		t.Fatalf("exec -- body changed: in=%+v err=%v", in, err)
	}

	// Real child-process main flow: old usage `nodes --config <file>` and
	// `keys --config <file>` must reach dial/logic and succeed against the
	// synthetic TLS hub, not fail in option validation.
	hub := newRecheckCLIHub(t)
	w := n11NewWorkspace(t)
	cfgPath := filepath.Join(w.Root, "lyko-config.json")
	raw, jerr := json.Marshal(clientFileConfig{URLs: []string{hub.url}, Tok: n11SyntheticKeyHex(9), CACert: hub.ca})
	if jerr != nil {
		t.Fatal(jerr)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--json", "nodes", "--config", cfgPath},
		{"--json", "keys", "--config", cfgPath},
		{"nodes", "--config", cfgPath, "--json"},
	} {
		stdout, stderr, code := runCLI(t, w.Work, w.Env, "", args...)
		if code != exitOK {
			t.Fatalf("old global usage %v rejected: exit=%d stdout=%s stderr=%s", args, code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "not supported by command") {
			t.Fatalf("old global usage %v hit option-table rejection: stdout=%s stderr=%s", args, stdout, stderr)
		}
		m := decodeJSONObject(t, stdout)
		if m["ok"] != true || m["schema"] != jsonSchemaVersion {
			t.Fatalf("unexpected success JSON for %v: %s", args, stdout)
		}
	}
	for _, tc := range []struct {
		args []string
		sub  string
	}{
		{[]string{"--json", "nodes", "--config", cfgPath, "--rate", "10"}, "rate"},
		{[]string{"--json", "nodes", "--config", cfgPath, "--dry-run"}, "--dry-run"},
		{[]string{"--json", "put", "--config", cfgPath, "--delete", "local", "remote"}, "delete"},
	} {
		stdout, stderr, code := runCLI(t, w.Work, w.Env, "", tc.args...)
		if code != exitUsage {
			t.Fatalf("unsupported usage %v exit=%d want %d stdout=%s stderr=%s", tc.args, code, exitUsage, stdout, stderr)
		}
		if !strings.Contains(strings.ToLower(stdout+stderr), strings.ToLower(tc.sub)) {
			t.Fatalf("unsupported usage %v error missing %q: stdout=%s stderr=%s", tc.args, tc.sub, stdout, stderr)
		}
	}
}
