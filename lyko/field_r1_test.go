package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type fieldR1TreeResult struct {
	res  *treeOut
	code int
}

func fieldR1WaitTree(t *testing.T, done <-chan fieldR1TreeResult, what string) fieldR1TreeResult {
	t.Helper()
	select {
	case r := <-done:
		if r.res == nil {
			t.Fatalf("%s returned nil result", what)
		}
		return r
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return", what)
		return fieldR1TreeResult{}
	}
}

func fieldR1RootEntries(t *testing.T, root string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read local root %s: %v", root, err)
	}
	return entries
}

// TestFieldR1TreeSharedBudget verifies one recursive operation owns one
// absolute deadline. Expiry during the first file must not reset per file and
// dispatch the second file or a trailing chtimes frame.
func TestFieldR1TreeSharedBudget(t *testing.T) {
	t.Run("put timeout during first upload dispatches no second file", func(t *testing.T) {
		saveRecursivePutHooks(t)
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		const timeout = time.Minute
		done := make(chan fieldR1TreeResult, 1)
		go func() {
			res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
			done <- fieldR1TreeResult{res: res, code: code}
		}()
		m := h.Next(t, "first put request")
		if m.T != "put" {
			t.Fatalf("expected first put request, got %+v", m)
		}
		clk.Advance(timeout)
		r := fieldR1WaitTree(t, done, "putTree timeout")
		if r.code != exitTimeout || r.res.OK || !r.res.TimedOut {
			t.Fatalf("put timeout result code=%d res=%+v, want timeout and TimedOut", r.code, r.res)
		}
		if r.res.TreePlanned != 2 || r.res.Files != 0 || r.res.TreeFailed != 1 || r.res.TreeNotDone != 1 {
			t.Fatalf("put tree counts planned=%d files=%d failed=%d notDone=%d, want 2/0/1/1",
				r.res.TreePlanned, r.res.Files, r.res.TreeFailed, r.res.TreeNotDone)
		}
		if got := h.Count("put"); got != 1 {
			t.Fatalf("put dispatches after total-budget expiry = %d, want 1", got)
		}
		if got := h.Count("chtimes"); got != 0 {
			t.Fatalf("chtimes frames after failed upload = %d, want 0", got)
		}
		if got := h.Count("stat"); got != 0 {
			t.Fatalf("stat frames after total-budget expiry = %d, want 0", got)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("get timeout during first download leaves no target or temp and dispatches no second file", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		local := t.TempDir()
		n11B8OverrideListing(t,
			jEntry{Name: "a.txt", Size: 3, MTime: 1},
			jEntry{Name: "b.txt", Size: 3, MTime: 1},
		)
		const timeout = time.Minute
		done := make(chan fieldR1TreeResult, 1)
		go func() {
			res, code := h.Ctl.getTree("agent-1", "remote/tree", local, 0, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
			done <- fieldR1TreeResult{res: res, code: code}
		}()
		m := h.Next(t, "first get request")
		if m.T != "get" {
			t.Fatalf("expected first get request, got %+v", m)
		}
		clk.Advance(timeout)
		r := fieldR1WaitTree(t, done, "getTree timeout")
		if r.code != exitTimeout || r.res.OK || !r.res.TimedOut {
			t.Fatalf("get timeout result code=%d res=%+v, want timeout and TimedOut", r.code, r.res)
		}
		if r.res.TreePlanned != 2 || r.res.Files != 0 || r.res.TreeFailed != 1 || r.res.TreeNotDone != 1 {
			t.Fatalf("get tree counts planned=%d files=%d failed=%d notDone=%d, want 2/0/1/1",
				r.res.TreePlanned, r.res.Files, r.res.TreeFailed, r.res.TreeNotDone)
		}
		if got := h.Count("get"); got != 1 {
			t.Fatalf("get dispatches after total-budget expiry = %d, want 1", got)
		}
		if entries := fieldR1RootEntries(t, local); len(entries) != 0 {
			t.Fatalf("timed-out download left files or staging entries: %v", entries)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("get expiry immediately after remote listing dispatches nothing", func(t *testing.T) {
		h := newN11TestHub(t)
		clk := newFakeBudgetClock()
		h.Ctl.budgetClk = clk
		local := t.TempDir()
		const timeout = time.Minute
		old := getTreeListDir
		getTreeListDir = func(c *ctl, agentID, remoteDir string, timeout time.Duration) (*lsOut, int) {
			clk.Advance(timeout)
			return &lsOut{OK: true, Complete: true, manifestState: "complete", Entries: []jEntry{{Name: "a.txt", Size: 3, MTime: 1}}}, exitOK
		}
		t.Cleanup(func() { getTreeListDir = old })
		res, code := h.Ctl.getTree("agent-1", "remote/tree", local, 0, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code != exitTimeout || res.OK || !res.TimedOut {
			t.Fatalf("pre-dispatch expiry result code=%d res=%+v, want timeout and TimedOut", code, res)
		}
		if got := h.Count("get"); got != 0 {
			t.Fatalf("get dispatch after listing expired = %d, want 0", got)
		}
		if entries := fieldR1RootEntries(t, local); len(entries) != 0 {
			t.Fatalf("pre-dispatch expired get wrote local entries: %v", entries)
		}
		h.AssertNoExtraFrames(t)
	})
}

// TestFieldR1SyncDeleteSharedBudget proves a completed download cannot bypass
// the enclosing operation deadline: expiry before the delete barrier aborts all
// planned removals.
func TestFieldR1SyncDeleteSharedBudget(t *testing.T) {
	const keepContent = "remote-new"
	t.Run("expiry during download barrier aborts deletes", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		n11B8Write(t, root, "extra.txt", "extra")
		remote := n1RemoteEntries(map[string]string{"keep.txt": keepContent})
		clk := newFakeBudgetClock()
		c := n1SyncCtl()
		c.budgetClk = clk
		const timeout = time.Minute
		removeCalls := 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
			func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
				if err := os.WriteFile(local, []byte(keepContent), 0o644); err != nil {
					return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
				}
				clk.Advance(time.Minute)
				return &fileOut{Agent: agentID, Remote: remote, Local: local, OK: true, Size: int64(len(keepContent)), SHA256: n1SHA(keepContent)}, exitOK
			},
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, timeout, xferOpts{Sync: true, Delete: true})
		if err != nil {
			t.Fatal(err)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, timeout, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code != exitTimeout || res.OK || !res.TimedOut {
			t.Fatalf("download-time budget expiry code=%d res=%+v, want timeout and TimedOut", code, res)
		}
		if removeCalls != 0 || res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
			t.Fatalf("expired delete phase removed=%d res=%+v, want all planned deletes aborted", removeCalls, res)
		}
		n1MustExist(t, filepath.Join(root, "extra.txt"), true)
		n1MustContent(t, filepath.Join(root, "keep.txt"), keepContent)
	})

	t.Run("expiry during remote recheck aborts deletes", func(t *testing.T) {
		root := n1SyncTempRoot(t)
		n11B8Write(t, root, "extra.txt", "extra")
		remote := n1RemoteEntries(map[string]string{"keep.txt": keepContent})
		clk := newFakeBudgetClock()
		c := n1SyncCtl()
		c.budgetClk = clk
		const timeout = time.Minute
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				if fetchCalls == 2 {
					clk.Advance(time.Minute)
				}
				return remote, nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": keepContent}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, timeout, xferOpts{Sync: true, Delete: true})
		if err != nil {
			t.Fatal(err)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, timeout, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code != exitTimeout || res.OK || !res.TimedOut {
			t.Fatalf("recheck-time budget expiry code=%d res=%+v, want timeout and TimedOut", code, res)
		}
		if fetchCalls != 2 || downloadCalls != 1 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/1/0", fetchCalls, downloadCalls, removeCalls)
		}
		if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
			t.Fatalf("expired recheck res=%+v, want all planned deletes aborted", res)
		}
		n1MustExist(t, filepath.Join(root, "extra.txt"), true)
		n1MustContent(t, filepath.Join(root, "keep.txt"), keepContent)
	})
}

// TestFieldR1TreeSharedBudgetControl keeps a success control adjacent to the
// expiry cases so a build that simply refuses every recursive transfer cannot
// pass this file.
func TestFieldR1TreeSharedBudgetControl(t *testing.T) {
	saveRecursivePutHooks(t)
	h := newN11TestHub(t)
	clk := newFakeBudgetClock()
	h.Ctl.budgetClk = clk
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		return n1AbsentSnapshot()
	}
	dir := t.TempDir()
	n11B8Write(t, dir, "a.txt", "aaa")
	n11B8Write(t, dir, "b.txt", "aaa")
	const timeout = time.Minute
	done := make(chan fieldR1TreeResult, 1)
	go func() {
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		done <- fieldR1TreeResult{res: res, code: code}
	}()
	for i := 0; i < 2; i++ {
		m := h.Next(t, "put upload handshake")
		if i > 0 {
			if m.T != "chtimes" || filepath.Base(m.Path) != "a.txt" {
				t.Fatalf("expected chtimes after first upload before put request #%d, got %+v", i+1, m)
			}
			m = h.Next(t, "put upload handshake")
		}
		if m.T != "put" {
			t.Fatalf("expected put request #%d, got %+v", i+1, m)
		}
		h.Route(wa.Msg{T: "fack", ID: m.ID, OK: true})
		frame := h.Next(t, "put data frame")
		if frame.T != "fchunk" && frame.T != "fend" {
			t.Fatalf("expected fchunk/fend, got %+v", frame)
		}
		for frame.T != "fend" {
			frame = h.Next(t, "put end frame")
		}
		h.Route(wa.Msg{T: "fend", ID: m.ID, OK: true, Size: int64(len("aaa")), SHA256: n1SHA("aaa")})
	}
	r := fieldR1WaitTree(t, done, "successful putTree")
	if r.code != exitOK || !r.res.OK || r.res.Files != 2 || r.res.TreeFailed != 0 {
		t.Fatalf("control putTree code=%d res=%+v, want success with 2 files", r.code, r.res)
	}
	for i := 0; i < 1; i++ {
		if m := h.Next(t, "remaining chtimes after successful putTree"); m.T != "chtimes" {
			t.Fatalf("unexpected trailing frame after successful putTree: %+v", m)
		}
	}
	h.AssertNoExtraFrames(t)
}

// TestFieldR1TarCommitStopsAtSharedBudget advances the operation clock from a
// controlled rename boundary. The first file may commit, but expiry before the
// next file must leave that target untouched and report it as not attempted.
func TestFieldR1TarCommitStopsAtSharedBudget(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	n11B8Write(t, dest, "a.txt", "old-a")
	n11B8Write(t, dest, "b.txt", "old-b")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range []string{"a.txt", "b.txt"} {
		body := []byte("new-" + name)
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	wire := buf.Bytes()
	wireDir := n1IsolateTarWireTemp(t)
	clk := newFakeBudgetClock()
	c := n1SyncCtl()
	c.budgetClk = clk
	const timeout = time.Minute
	sub, err := c.openRequest(n1TarID, "agent-1", "fbegin", "fchunk", "fend", "err")
	if err != nil {
		t.Fatal(err)
	}
	budget := c.budgetFrom(timeout, true)
	oldCommit := tarCommitStageBudget
	calls := 0
	tarCommitStageBudget = func(stage, root string, b waitBudget) (int, int64, error) {
		calls++
		// Expire immediately after the budget has been checked for the first
		// commit target. The next loop boundary must refuse to touch b.txt.
		b.expired()
		old := tarRenameFile
		var commits int
		tarRenameFile = func(from, to string) error {
			commits++
			err := old(from, to)
			if err == nil && commits == 1 {
				clk.Advance(timeout)
			}
			return err
		}
		defer func() { tarRenameFile = old }()
		return tarCommitStageWithStop(stage, root, tarFileCommitOps(), func() bool { return b.expired() })
	}
	t.Cleanup(func() { tarCommitStageBudget = oldCommit })
	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		for _, m := range n1TarMsgs(n1TarID, wire) {
			// The send below blocks once the subscription queue becomes full;
			// ctl.routeMsg is the production delivery path and preserves
			// framing/ownership semantics.
			c.routeMsg(m)
		}
	}()
	type tarResult struct {
		out  *treeOut
		err  error
		code int
	}
	done := make(chan tarResult, 1)
	go func() {
		out, derr, code := runTarGetImpl(n1TarID, nil, nil, sub, dest, "remote/tree", false, timeout, budget)
		done <- tarResult{out: out, err: derr, code: code}
	}()
	var got tarResult
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		sub.release()
		t.Fatal("tar commit-budget test did not return")
	}
	sub.release()
	<-replyDone
	if calls != 1 || got.err == nil || got.code != exitTimeout {
		t.Fatalf("tar commit expiry calls=%d err=%v code=%d, want 1/timeout", calls, got.err, got.code)
	}
	if got.out == nil || got.out.OK || !got.out.TimedOut || got.out.Files != 1 || got.out.TreeFailed != 0 || got.out.TreeNotDone != 1 {
		t.Fatalf("tar partial counts = %+v, want files=1 failed=0 notDone=1 timedOut", got.out)
	}
	n1MustContent(t, filepath.Join(dest, "a.txt"), "new-a.txt")
	n1MustContent(t, filepath.Join(dest, "b.txt"), "old-b")
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "dest" {
		t.Fatalf("tar staging left in target parent: %v", entries)
	}
	if left, _ := os.ReadDir(wireDir); len(left) != 0 {
		t.Fatalf("tar wire temp left behind: %v", left)
	}
}

func TestFieldR1SyncDeleteInvalidatedDuringHash(t *testing.T) {
	for _, event := range []string{"switch-back", "disconnect", "timeout"} {
		t.Run(event, func(t *testing.T) {
			root := n1SyncTempRoot(t)
			n11B8Write(t, root, "extra.txt", "extra")
			n11B8Write(t, root, "keep.txt", "keep")
			c := n1SyncCtl()
			c.setCurrentAgent("agent-1")
			clk := newFakeBudgetClock()
			c.budgetClk = clk
			removed := 0
			n1InstallSyncHooks(t, func(string, string) ([]manifestEntry, error) {
				return n1RemoteEntries(map[string]string{"keep.txt": "keep"}), nil
			}, nil, func(string) error { removed++; return nil }, nil)
			opts := xferOpts{Sync: true, Delete: true}
			const remote = "C:\\remote\\tree"
			plan, err := c.planSyncDelete("agent-1", remote, root, time.Minute, opts)
			if err != nil {
				t.Fatal(err)
			}
			opts.DeletePlan = plan
			old := syncCheckDeleteFile
			t.Cleanup(func() { syncCheckDeleteFile = old })
			checked := false
			syncCheckDeleteFile = func(root string, it syncPlanItem) (manifestEntry, error) {
				entry, err := old(root, it)
				checked = true
				switch event {
				case "switch-back":
					c.setCurrentAgent("other")
					c.setCurrentAgent("agent-1")
				case "disconnect":
					close(c.doneCh)
				case "timeout":
					clk.Advance(time.Minute)
				}
				return entry, err
			}
			res, code := c.getTree("agent-1", remote, root, 0, time.Minute, opts)
			if !checked || code == exitOK || res.OK || removed != 0 || res.Deleted != 0 || res.DeleteNotDone != 1 || res.DeleteStoppedAt != "extra.txt" || res.TimedOut != (event == "timeout") {
				t.Fatalf("checked=%v calls=%d code=%d result=%+v", checked, removed, code, res)
			}
			n1MustContent(t, filepath.Join(root, "extra.txt"), "extra")
		})
	}
}

func TestFieldR1QueuedChtimesUsesTreeBudget(t *testing.T) {
	saveRecursivePutHooks(t)
	h := newN11TestHub(t)
	clk := newFakeBudgetClock()
	h.Ctl.budgetClk = clk
	putSnapshotRemoteHook = func(*ctl, string, string, time.Duration) remoteSnapshot { return n1AbsentSnapshot() }
	dir := t.TempDir()
	n11B8Write(t, dir, "a.txt", "aaa")
	const timeout = time.Minute
	// Advance after the timestamp write obtains the shared token. The upload
	// already completed, so a timeout must not report the file as unsent.
	h.Ctl.writeAcquireCheck = func() {
		if h.Count("fend") > 0 {
			clk.Advance(time.Second)
		}
	}
	done := make(chan fieldR1TreeResult, 1)
	go func() {
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		done <- fieldR1TreeResult{res: res, code: code}
	}()
	m := h.Next(t, "put")
	if m.T != "put" {
		t.Fatal(m.T)
	}
	h.Route(wa.Msg{T: "fack", ID: m.ID, OK: true})
	for frame := h.Next(t, "upload"); frame.T != "fend"; frame = h.Next(t, "upload") {
		if frame.T != "fchunk" {
			t.Fatal(frame.T)
		}
	}
	clk.Advance(timeout - time.Second)
	h.Route(wa.Msg{T: "fend", ID: m.ID, OK: true, Size: 3, SHA256: n1SHA("aaa")})
	r := fieldR1WaitTree(t, done, "timestamp")
	if r.code != exitTimeout || !r.res.TimedOut || r.res.OK || r.res.Files != 1 {
		t.Fatalf("code=%d result=%+v", r.code, r.res)
	}
	h.AssertNoExtraFrames(t)
}
