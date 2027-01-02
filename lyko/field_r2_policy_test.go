package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// R2 remaining matrix: --urelay must reach every per-file/per-segment worker
// of directory, sync and segmented downloads, not just the single-file path.
// A worker that silently loses the policy would collect candidates or probe a
// direct path despite the explicit relay-only request.

func TestFieldR2URelayReachesTreeAndSegmentWorkers(t *testing.T) {
	t.Run("putTree worker keeps --urelay policy", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h := newN11TestHub(t)
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		var mu sync.Mutex
		var seen []pathPolicy
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			mu.Lock()
			seen = append(seen, path)
			mu.Unlock()
			data, err := os.ReadFile(local)
			if err != nil {
				return p2pRes{}, err
			}
			return p2pRes{SHA256: n1SHA(string(data)), Size: int64(len(data)), Mode: "udp-relay"}, nil
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			t.Error("--urelay tree worker fell back to WSS")
			return res, exitFailed
		}
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, time.Minute, xferOpts{Path: pathPolicy{URelayOnly: true}, Parallel: 1})
		if code != exitOK || res == nil || !res.OK || res.Files != 2 {
			t.Fatalf("putTree code=%d res=%+v", code, res)
		}
		if len(seen) != 2 {
			t.Fatalf("policy workers=%d, want 2", len(seen))
		}
		for i, p := range seen {
			if !p.URelayOnly || p.RelayOnly {
				t.Fatalf("putTree worker %d policy=%+v, want URelayOnly", i, p)
			}
		}
	})

	t.Run("getTree worker keeps --urelay policy", func(t *testing.T) {
		oldHook := p2pPolicyGetRangeHook
		t.Cleanup(func() { p2pPolicyGetRangeHook = oldHook })
		payloads := map[string]string{"a.txt": "aaa", "b.txt": "bbb"}
		n11B8OverrideListing(t,
			jEntry{Name: "a.txt", Size: 3, MTime: 1},
			jEntry{Name: "b.txt", Size: 3, MTime: 1},
		)
		var mu sync.Mutex
		var seen []pathPolicy
		p2pPolicyGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			mu.Lock()
			seen = append(seen, path)
			mu.Unlock()
			var data string
			for rel, body := range payloads {
				if remote == "remote/tree/"+rel {
					data = body
				}
			}
			if data == "" {
				return p2pRes{}, errors.New("unexpected remote " + remote)
			}
			f, err := os.OpenFile(partPath, os.O_WRONLY, 0o644)
			if err != nil {
				return p2pRes{}, err
			}
			_, werr := f.WriteAt([]byte(data), offset)
			cerr := f.Close()
			if werr != nil {
				return p2pRes{}, werr
			}
			if cerr != nil {
				return p2pRes{}, cerr
			}
			return p2pRes{SHA256: n1SHA(data), Size: int64(len(data)), Mode: "udp-relay"}, nil
		}
		local := t.TempDir()
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.getTree("agent-1", "remote/tree", local, 0, time.Minute, xferOpts{Path: pathPolicy{URelayOnly: true}, Parallel: 1})
		if code != exitOK || res == nil || !res.OK || res.Files != 2 {
			t.Fatalf("getTree code=%d res=%+v", code, res)
		}
		if len(seen) != 2 {
			t.Fatalf("policy workers=%d, want 2", len(seen))
		}
		for i, p := range seen {
			if !p.URelayOnly || p.RelayOnly {
				t.Fatalf("getTree worker %d policy=%+v, want URelayOnly", i, p)
			}
		}
		for rel, want := range payloads {
			got, err := os.ReadFile(filepath.Join(local, rel))
			if err != nil || string(got) != want {
				t.Fatalf("downloaded %s=%q err=%v", rel, got, err)
			}
		}
	})

	t.Run("segmented download keeps --urelay policy on every segment", func(t *testing.T) {
		oldHook := p2pPolicyGetRangeHook
		t.Cleanup(func() { p2pPolicyGetRangeHook = oldHook })
		data := []byte("0123456789abcdef")
		fullSHA := n1SHA(string(data))
		var mu sync.Mutex
		var seen []pathPolicy
		var calls atomic.Int32
		p2pPolicyGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			calls.Add(1)
			mu.Lock()
			seen = append(seen, path)
			mu.Unlock()
			if offset < 0 || length <= 0 || offset+length > int64(len(data)) {
				return p2pRes{}, errors.New("bad segment range")
			}
			f, err := os.OpenFile(partPath, os.O_WRONLY, 0o644)
			if err != nil {
				return p2pRes{}, err
			}
			_, werr := f.WriteAt(data[offset:offset+length], offset)
			cerr := f.Close()
			if werr != nil {
				return p2pRes{}, werr
			}
			if cerr != nil {
				return p2pRes{}, cerr
			}
			return p2pRes{SHA256: "", Size: length, Mode: "udp-relay"}, nil
		}
		target := filepath.Join(t.TempDir(), "target.bin")
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, err := c.p2pGetSegmentsPolicyWithOps("agent-1", "remote/x", target, int64(len(data)), fullSHA, 3, 2*time.Second, nil, nil, pathPolicy{URelayOnly: true}, wa.FileSnapshot{}, wa.DefaultFileCommitOps())
		if err != nil || res.Size != int64(len(data)) || res.SHA256 != fullSHA || res.Mode != "udp-relay-seg3" {
			t.Fatalf("segmented get res=%+v err=%v", res, err)
		}
		if calls.Load() != 3 || len(seen) != 3 {
			t.Fatalf("segment calls=%d seen=%d, want 3/3", calls.Load(), len(seen))
		}
		for i, p := range seen {
			if !p.URelayOnly || p.RelayOnly {
				t.Fatalf("segment %d policy=%+v, want URelayOnly", i, p)
			}
		}
		got, rerr := os.ReadFile(target)
		if rerr != nil || string(got) != string(data) {
			t.Fatalf("target=%q err=%v", got, rerr)
		}
	})

	t.Run("sync download worker keeps --urelay policy", func(t *testing.T) {
		const keepContent = "remote-new"
		root := n1SyncTempRoot(t)
		n11B8Write(t, root, "extra.txt", "extra")
		remote := n1RemoteEntries(map[string]string{"keep.txt": keepContent})
		c := n1SyncCtl()
		var gotOpts xferOpts
		downloadCalls, removeCalls := 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
			func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
				downloadCalls++
				gotOpts = opts
				if err := os.WriteFile(local, []byte(keepContent), 0o644); err != nil {
					return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
				}
				return &fileOut{Agent: agentID, Remote: remote, Local: local, OK: true, Size: int64(len(keepContent)), SHA256: n1SHA(keepContent)}, exitOK
			},
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		opts := xferOpts{Sync: true, Delete: true, Path: pathPolicy{URelayOnly: true}}
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, time.Minute, opts)
		if err != nil {
			t.Fatal(err)
		}
		opts.DeletePlan = plan
		res, code := c.getTreeSyncDelete("agent-1", "C:\\remote\\tree", root, 0, time.Minute, opts)
		if code != exitOK || !res.OK {
			t.Fatalf("sync delete code=%d res=%+v", code, res)
		}
		if downloadCalls != 1 || removeCalls != 1 {
			t.Fatalf("sync calls download=%d remove=%d, want 1/1", downloadCalls, removeCalls)
		}
		if !gotOpts.Path.URelayOnly || gotOpts.Path.RelayOnly {
			t.Fatalf("sync download worker policy=%+v, want URelayOnly", gotOpts.Path)
		}
	})
}
