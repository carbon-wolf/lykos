package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type n1DlFail struct {
	msg  string
	code int
}

func n1SyncCtl() *ctl {
	return &ctl{
		msgCh:  make(chan wa.Msg, 8),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
	}
}

func n1InstallSyncHooks(
	t *testing.T,
	fetch func(agentID, remoteDir string) ([]manifestEntry, error),
	download func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int),
	remove func(string) error,
	scan func(root string) ([]manifestEntry, error),
) {
	t.Helper()
	oldFetch, oldDownload, oldRemove, oldScan := syncFetchRemoteManifest, syncDownloadFile, syncRemoveFile, syncScanLocalTree
	t.Cleanup(func() {
		syncFetchRemoteManifest, syncDownloadFile, syncRemoveFile, syncScanLocalTree = oldFetch, oldDownload, oldRemove, oldScan
	})
	if fetch != nil {
		syncFetchRemoteManifest = func(c *ctl, agentID, remoteDir string, timeout time.Duration) ([]manifestEntry, error) {
			return fetch(agentID, remoteDir)
		}
	}
	if download != nil {
		syncDownloadFile = download
	}
	if remove != nil {
		syncRemoveFile = remove
	}
	if scan != nil {
		syncScanLocalTree = scan
	}
}

// Plans bind to resolved paths. On Windows, TempDir can contain an 8.3
// alias even when the directory itself is not a symlink.
func n1SyncTempRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func n1FakeDownloader(root string, content map[string]string, failures map[string]n1DlFail, calls *int) func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
	return func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
		if calls != nil {
			*calls++
		}
		// Use the same path spelling as the planned download, even when
		// the caller intentionally passed the raw temporary directory.
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
		}
		rel, err := filepath.Rel(resolved, local)
		if err != nil {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "bad local path: " + err.Error()}, exitFailed
		}
		rel = filepath.ToSlash(rel)
		if f, ok := failures[rel]; ok {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: f.msg}, f.code
		}
		data, ok := content[rel]
		if !ok {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "unexpected download " + rel}, exitFailed
		}
		sum := n1SHA(data)
		if exp != nil && (exp.Size != int64(len(data)) || !strings.EqualFold(exp.SHA256, sum)) {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: "remote changed: does not match approved plan digest"}, exitFailed
		}
		if err := os.MkdirAll(filepath.Dir(local), 0755); err != nil {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
		}
		if err := os.WriteFile(local, []byte(data), 0644); err != nil {
			return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
		}
		return &fileOut{Agent: agentID, Remote: remote, Local: local, OK: true, Size: int64(len(data)), SHA256: sum}, exitOK
	}
}

func n1RemoteEntries(files map[string]string) []manifestEntry {
	out := make([]manifestEntry, 0, len(files))
	for rel, content := range files {
		out = append(out, manifestEntry{Path: rel, Size: int64(len(content)), MTime: 1700000000, SHA256: n1SHA(content)})
	}
	sortManifestEntries(out)
	return out
}

func n1MustExist(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Stat(path)
	if want && err != nil {
		t.Fatalf("expected %s to exist: %v", path, err)
	}
	if !want && err == nil {
		t.Fatalf("expected %s to be absent", path)
	}
}

func TestN1SyncDeleteRefusesWithoutApprovedPlan(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("local-extra"), 0644); err != nil {
		t.Fatal(err)
	}
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, time.Second, xferOpts{Sync: true, Delete: true})
	if code != exitDenied || res.OK {
		t.Fatalf("delete without approved plan: code=%d res=%+v", code, res)
	}
	if !strings.Contains(res.Error, "plan") {
		t.Fatalf("error should mention plan: %q", res.Error)
	}
	if fetchCalls != 0 || downloadCalls != 0 || removeCalls != 0 {
		t.Fatalf("refused delete must have zero side effects: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustExist(t, extra, true)
}

func TestN1SyncDeleteRequiresSyncFlag(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("local-extra"), 0644); err != nil {
		t.Fatal(err)
	}
	removeCalls := 0
	n1InstallSyncHooks(t, func(agentID, remoteDir string) ([]manifestEntry, error) {
		return nil, errors.New("must not fetch")
	}, nil, func(p string) error { removeCalls++; return os.Remove(p) }, nil)
	c := n1SyncCtl()
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, time.Second, xferOpts{Delete: true, DeletePlan: &syncPlan{}})
	if code == exitOK || res.OK {
		t.Fatalf("Delete without Sync must be refused: %+v", res)
	}
	if removeCalls != 0 {
		t.Fatal("no removal allowed")
	}
	n1MustExist(t, extra, true)
}

func TestN1SyncPlanRefusesImplicitOrCurrentDirectoryRoot(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("local-extra"), 0644); err != nil {
		t.Fatal(err)
	}
	fetchCalls := 0
	n1InstallSyncHooks(t, func(agentID, remoteDir string) ([]manifestEntry, error) {
		fetchCalls++
		return n1RemoteEntries(map[string]string{"keep.txt": "remote"}), nil
	}, nil, nil, nil)
	t.Chdir(root)
	c := n1SyncCtl()
	for _, local := range []string{"", ".", root, filepath.Join(root, ".")} {
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", local, time.Second, xferOpts{Sync: true, Delete: true})
		if err == nil || plan != nil {
			t.Fatalf("local=%q: expected refusal for implicit/current directory root, got plan=%+v err=%v", local, plan, err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "explicit") && !strings.Contains(strings.ToLower(err.Error()), "current") {
			t.Fatalf("local=%q: error should explain explicit root requirement: %v", local, err)
		}
	}
	if fetchCalls != 0 {
		t.Fatalf("root validation must happen before remote access, fetch calls=%d", fetchCalls)
	}
	n1MustExist(t, extra, true)
}

func TestN1SyncManifestValidationAndAttestation(t *testing.T) {
	valid := &lsOut{
		OK:            true,
		Complete:      true,
		manifestState: "complete",
		Entries: []jEntry{
			{Name: "sub\\f.txt", Size: 3, MTime: 5},
			{Name: "sub", Dir: true},
		},
	}
	got, err := manifestEntriesFromListing(valid, true)
	if err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if len(got) != 2 || got[0].Path != "sub" || !got[0].Dir || got[1].Path != "sub/f.txt" || got[1].Size != 3 {
		t.Fatalf("canonical manifest = %+v", got)
	}

	// Legacy node (no attestation) and explicitly incomplete listings must be refused for delete.
	for _, state := range []string{"", "incomplete", "partial"} {
		lr := &lsOut{OK: true, manifestState: state, Entries: []jEntry{{Name: "a.txt", Size: 1}}}
		if _, err := manifestEntriesFromListing(lr, true); err == nil {
			t.Fatalf("manifest state %q must not be accepted for delete", state)
		}
	}
	if _, err := manifestEntriesFromListing(&lsOut{OK: false, Complete: true, manifestState: "complete"}, true); err == nil {
		t.Fatal("listing with OK=false must be rejected")
	}
	// Downloads (requireComplete=false) still accept legacy listings but validate paths.
	if got, err := manifestEntriesFromListing(&lsOut{OK: true, Entries: []jEntry{{Name: "a.txt", Size: 1}}}, false); err != nil || len(got) != 1 {
		t.Fatalf("legacy download listing rejected: got=%+v err=%v", got, err)
	}

	bad := map[string][]jEntry{
		"parent":         {{Name: "../evil.txt", Size: 1}},
		"parent-mid":     {{Name: "a/../../evil.txt", Size: 1}},
		"absolute":       {{Name: "/etc/passwd", Size: 1}},
		"drive":          {{Name: "C:\\Windows\\evil.txt", Size: 1}},
		"unc":            {{Name: "\\\\server\\share\\evil.txt", Size: 1}},
		"dot":            {{Name: "a/./b.txt", Size: 1}},
		"empty":          {{Name: "", Size: 1}},
		"empty-segment":  {{Name: "a//b.txt", Size: 1}},
		"newline":        {{Name: "a\nb.txt", Size: 1}},
		"duplicate":      {{Name: "a.txt", Size: 1}, {Name: "a.txt", Size: 1}},
		"case-collision": {{Name: "A.txt", Size: 1}, {Name: "a.txt", Size: 1}},
		"file-dir":       {{Name: "a", Size: 1}, {Name: "a/b.txt", Size: 1}},
		"dir-case":       {{Name: "Dir", Dir: true}, {Name: "dir", Dir: true}},
	}
	for name, entries := range bad {
		lr := &lsOut{OK: true, Complete: true, manifestState: "complete", Entries: entries}
		if _, err := manifestEntriesFromListing(lr, true); err == nil {
			t.Fatalf("%s manifest should be rejected: %+v", name, entries)
		}
	}
}

func TestN1SyncPlanRefusesEmptyRemoteManifestWithLocalFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("local-extra"), 0644); err != nil {
		t.Fatal(err)
	}
	local, err := syncScanLocalTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := computeSyncPlan("agent-1", "C:\\remote\\tree", root, nil, local); err == nil {
		t.Fatal("empty remote manifest must not plan deletion of local files")
	}
	// A non-empty manifest with the same local state is fine.
	if plan, err := computeSyncPlan("agent-1", "C:\\remote\\tree", root, n1RemoteEntries(map[string]string{"keep.txt": "remote"}), local); err != nil || plan == nil {
		t.Fatalf("non-empty manifest should plan: plan=%+v err=%v", plan, err)
	}

	removeCalls := 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return []manifestEntry{}, nil },
		nil,
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	if plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, time.Second, xferOpts{Sync: true, Delete: true}); err == nil || plan != nil {
		t.Fatalf("plan with empty remote manifest must fail: plan=%+v err=%v", plan, err)
	}
	if removeCalls != 0 {
		t.Fatal("no remove calls allowed")
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
}

func TestN1SyncDeleteNormalApprovedDeletionAndAuditBinding(t *testing.T) {
	root := n1SyncTempRoot(t)
	files := map[string]string{
		"keep.txt":       "old",
		"unchanged.txt":  "same",
		"extra.txt":      "extra",
		"sub/extra2.txt": "extra2",
	}
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep", "unchanged.txt": "same"})
	downloadCalls := 0
	removeCalls := map[string]int{}
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote-keep", "unchanged.txt": "same"}, nil, &downloadCalls),
		func(p string) error {
			removeCalls[filepath.Base(p)]++
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.LocalRoot != root {
		t.Fatalf("plan.LocalRoot = %q, want %q", plan.LocalRoot, root)
	}
	if plan.Skipped != 1 {
		t.Fatalf("plan.Skipped = %d, want 1", plan.Skipped)
	}
	downloads, deletes := 0, 0
	for _, it := range plan.Items {
		switch it.Action {
		case syncActionDownload:
			downloads++
		case syncActionDelete:
			deletes++
		}
	}
	if downloads != 1 || deletes != 2 {
		t.Fatalf("plan downloads=%d deletes=%d, want 1/2: %+v", downloads, deletes, plan.Items)
	}
	dec := syncDeletePlanDecision(plan)
	if dec.Tier != tierConfirm || dec.Action != "sync-delete" || dec.Rule != "sync-delete" {
		t.Fatalf("gate decision = %+v", dec)
	}
	if dec.Cmd != plan.gateTarget() {
		t.Fatalf("gate cmd %q != plan target %q", dec.Cmd, plan.gateTarget())
	}
	for _, want := range []string{"C:\\remote\\tree", root, plan.PlanSHA256} {
		if !strings.Contains(dec.Cmd, want) {
			t.Fatalf("gate cmd %q missing %q", dec.Cmd, want)
		}
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	oldAudit := activeAudit
	activeAudit = &clientAuditLogger{path: auditPath, actor: "n1-test", warn: io.Discard}
	t.Cleanup(func() { activeAudit = oldAudit })

	opts := xferOpts{Sync: true, Delete: true, DeletePlan: plan}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, opts)
	if code != exitOK || !res.OK {
		t.Fatalf("approved deletion failed: code=%d res=%+v", code, res)
	}
	if res.Deleted != 2 || res.DeletePlanned != 2 || res.DeleteFailed != 0 || res.DeleteNotDone != 0 {
		t.Fatalf("delete counts wrong: %+v", res)
	}
	if res.Files != 1 || res.Skipped != 1 || res.Local != plan.LocalRoot || res.PlanSHA256 != plan.PlanSHA256 {
		t.Fatalf("tree result wrong: %+v", res)
	}
	n1MustContent(t, filepath.Join(root, "keep.txt"), "remote-keep")
	n1MustContent(t, filepath.Join(root, "unchanged.txt"), "same")
	n1MustExist(t, filepath.Join(root, "extra.txt"), false)
	n1MustExist(t, filepath.Join(root, "sub", "extra2.txt"), false)
	if removeCalls["extra.txt"] != 1 || removeCalls["extra2.txt"] != 1 {
		t.Fatalf("remove calls = %v", removeCalls)
	}
	if downloadCalls != 1 {
		t.Fatalf("download calls = %d, want 1", downloadCalls)
	}

	raw, rerr := os.ReadFile(auditPath)
	if rerr != nil {
		t.Fatalf("read audit: %v", rerr)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e clientAuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad audit json %q: %v", line, err)
		}
		if e.Action == "sync-delete" && e.Agent == "agent-1" {
			found = true
			if e.Target != plan.gateTarget() {
				t.Fatalf("audit target = %q, want %q", e.Target, plan.gateTarget())
			}
			if !e.OK || e.Decision != syncAuditDecisionApplied {
				t.Fatalf("audit record = %+v", e)
			}
			if !strings.Contains(e.Target, plan.RemoteRoot) || !strings.Contains(e.Target, plan.LocalRoot) || !strings.Contains(e.Target, plan.PlanSHA256) {
				t.Fatalf("audit target does not bind roots+plan: %q", e.Target)
			}
		}
	}
	if !found {
		t.Fatalf("no sync-delete audit record written; audit=%s", string(raw))
	}
	out, jerr := json.Marshal(res)
	if jerr != nil {
		t.Fatalf("marshal treeOut: %v", jerr)
	}
	for _, f := range []string{`"planSha256"`, `"deletePlanned"`} {
		if !strings.Contains(string(out), f) {
			t.Fatalf("treeOut JSON missing compatible extension %s: %s", f, string(out))
		}
	}
}

func TestN1SyncDeleteNewAndModifiedFilesAreNotDeleted(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"keep.txt":   "old",
		"extra1.txt": "e1",
		"extra2.txt": "e2",
	} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"})
	downloadCalls := 0
	removed := map[string]int{}
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote-keep"}, nil, &downloadCalls),
		func(p string) error { removed[filepath.Base(p)]++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	// State changes after the plan was approved.
	if err := os.WriteFile(filepath.Join(root, "newfile.txt"), []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra2.txt"), []byte("changed!!!"), 0644); err != nil {
		t.Fatal(err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("changed planned item must be reported, got code=%d res=%+v", code, res)
	}
	if res.Deleted != 1 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 2 {
		t.Fatalf("counts wrong: %+v", res)
	}
	if out, jerr := json.Marshal(res); jerr != nil || !strings.Contains(string(out), `"deleteNotDone"`) {
		t.Fatalf("treeOut JSON missing deleteNotDone extension: %s err=%v", string(out), jerr)
	}
	if !strings.Contains(strings.Join(res.Errors, ";"), "extra2.txt") {
		t.Fatalf("errors should name changed item: %+v", res.Errors)
	}
	n1MustExist(t, filepath.Join(root, "extra1.txt"), false)
	n1MustContent(t, filepath.Join(root, "extra2.txt"), "changed!!!")
	n1MustContent(t, filepath.Join(root, "newfile.txt"), "new")
	n1MustContent(t, filepath.Join(root, "keep.txt"), "remote-keep")
	if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 0 || removed["newfile.txt"] != 0 {
		t.Fatalf("remove calls = %v", removed)
	}
}

func TestN1SyncDeleteRemoteChangedAfterPlanAbortsDeletes(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	v1 := n1RemoteEntries(map[string]string{"keep.txt": "remote-v1"})
	v2 := n1RemoteEntries(map[string]string{"keep.txt": "remote-v2"})
	fetchCalls := 0
	downloadCalls, removeCalls := 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			if fetchCalls == 1 {
				return v1, nil
			}
			return v2, nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote-v1"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("remote change after plan must abort deletion: %+v", res)
	}
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("counts wrong: %+v", res)
	}
	if removeCalls != 0 {
		t.Fatalf("remove calls = %d, want 0", removeCalls)
	}
	if fetchCalls != 2 {
		t.Fatalf("fetch calls = %d, want 2 (plan + recheck)", fetchCalls)
	}
	if !strings.Contains(strings.ToLower(res.Error), "changed") && !strings.Contains(strings.ToLower(strings.Join(res.Errors, ";")), "changed") {
		t.Fatalf("error should mention remote change: err=%q errors=%v", res.Error, res.Errors)
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
}

func TestN1SyncDeletePartialFailureReportedAndNotRetried(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"keep.txt":   "same",
		"extra1.txt": "e1",
		"extra2.txt": "e2",
		"extra3.txt": "e3",
	} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "same"})
	removed := map[string]int{}
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"keep.txt": "same"}, nil, nil),
		func(p string) error {
			base := filepath.Base(p)
			removed[base]++
			if base == "extra1.txt" {
				return errors.New("injected remove failure")
			}
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	opts := xferOpts{Sync: true, Delete: true, DeletePlan: plan}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, opts)
	if code == exitOK || res.OK {
		t.Fatalf("partial removal failure must fail: %+v", res)
	}
	// REFACTOR-N1.1 §8.4 requires the delete loop to stop at the first failure
	// ("出错立刻停，记录实际已删除、剩余与失败项"). The old expectation here
	// (deleted=2, notDone=0) asserted that extra2/extra3 were still deleted after
	// extra1 failed; that contradicted §8.4 and is replaced below. Safety
	// assertions (failed item preserved, at-most-once attempts, no automatic
	// retry, unplanned later file never deleted) are kept and strengthened.
	if res.Deleted != 0 || res.DeleteFailed != 1 || res.DeleteNotDone != 2 || res.DeletePlanned != 3 {
		t.Fatalf("counts wrong: %+v", res)
	}
	if res.DeleteStoppedAt != "extra1.txt" {
		t.Fatalf("DeleteStoppedAt = %q, want extra1.txt", res.DeleteStoppedAt)
	}
	out, jerr := json.Marshal(res)
	if jerr != nil {
		t.Fatalf("marshal partial result: %v", jerr)
	}
	for _, f := range []string{`"deletePlanned"`, `"deleteFailed"`, `"deleteNotDone"`, `"deleteStoppedAt"`} {
		if !strings.Contains(string(out), f) {
			t.Fatalf("failure JSON missing compatible extension %s: %s", f, string(out))
		}
	}
	if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 0 || removed["extra3.txt"] != 0 {
		t.Fatalf("delete loop must stop at the first failure (no later attempts): %v", removed)
	}
	if !strings.Contains(strings.Join(res.Errors, ";"), "extra1.txt") {
		t.Fatalf("errors should name failed item: %v", res.Errors)
	}
	n1MustExist(t, filepath.Join(root, "extra1.txt"), true)
	n1MustContent(t, filepath.Join(root, "extra2.txt"), "e2")
	n1MustContent(t, filepath.Join(root, "extra3.txt"), "e3")

	// A new file created later is not in the approved plan and must never be deleted.
	if err := os.WriteFile(filepath.Join(root, "later.txt"), []byte("later"), 0644); err != nil {
		t.Fatal(err)
	}
	res2, code2 := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, opts)
	if code2 == exitOK || res2.OK {
		t.Fatalf("second run should still report the failed planned item: %+v", res2)
	}
	if res2.Deleted != 0 || res2.DeleteFailed != 1 || res2.DeleteNotDone != 2 || res2.DeletePlanned != 3 {
		t.Fatalf("second-run counts wrong: %+v", res2)
	}
	if removed["extra1.txt"] != 2 || removed["extra2.txt"] != 0 || removed["extra3.txt"] != 0 || removed["later.txt"] != 0 {
		t.Fatalf("calls after repeat: %v", removed)
	}
	n1MustContent(t, filepath.Join(root, "later.txt"), "later")
	n1MustExist(t, filepath.Join(root, "extra1.txt"), true)
	n1MustContent(t, filepath.Join(root, "extra2.txt"), "e2")
	n1MustContent(t, filepath.Join(root, "extra3.txt"), "e3")
}

func TestN1SyncDeleteDownloadFailureOrCancelNeverDeletes(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail n1DlFail
		code int
	}{
		{"download-error", n1DlFail{msg: "injected download failure", code: exitFailed}, exitFailed},
		{"cancelled", n1DlFail{msg: "connection closed", code: exitNoAgent}, exitNoAgent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
				t.Fatal(err)
			}
			remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"})
			downloadCalls, removeCalls := 0, 0
			n1InstallSyncHooks(t,
				func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
				n1FakeDownloader(root, map[string]string{"keep.txt": "remote-keep"}, map[string]n1DlFail{"keep.txt": tc.fail}, &downloadCalls),
				func(p string) error { removeCalls++; return os.Remove(p) },
				nil,
			)
			c := n1SyncCtl()
			plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
			if err != nil {
				t.Fatal(err)
			}
			res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
			if code != tc.code || res.OK {
				t.Fatalf("code=%d res=%+v, want code=%d failure", code, res, tc.code)
			}
			if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
				t.Fatalf("counts wrong: %+v", res)
			}
			if removeCalls != 0 {
				t.Fatalf("remove calls = %d, want 0", removeCalls)
			}
			n1MustExist(t, filepath.Join(root, "extra.txt"), true)
		})
	}
}

func TestN1SyncDeleteLocalScanErrorRefusesPlan(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("remote-keep"), 0644); err != nil {
		t.Fatal(err)
	}
	removeCalls := 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			return n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"}), nil
		},
		nil,
		func(p string) error { removeCalls++; return os.Remove(p) },
		func(root string) ([]manifestEntry, error) {
			return nil, errors.New("injected local directory read denied")
		},
	)
	c := n1SyncCtl()
	if plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true}); err == nil || plan != nil {
		t.Fatalf("local scan error must refuse plan: plan=%+v err=%v", plan, err)
	}
	if removeCalls != 0 {
		t.Fatal("no removals allowed")
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
}

func TestN1SyncDeleteRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(extra, link); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			return n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"}), nil
		},
		nil, nil, nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err == nil || plan != nil {
		t.Fatalf("local symlink must refuse delete plan: plan=%+v err=%v", plan, err)
	}
	n1MustExist(t, extra, true)
	n1MustExist(t, link, true)
}

func TestN1SyncApprovedPlanIntegrityAndRootBindings(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(outFile, []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"})
	removeCalls := 0
	downloadCalls := 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote-keep"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil || plan2.PlanSHA256 != plan.PlanSHA256 || plan2.gateTarget() != plan.gateTarget() {
		t.Fatalf("plan is not deterministic: %q vs %q (%v)", plan.PlanSHA256, plan2.PlanSHA256, err)
	}

	// Tampered digest.
	tampered := *plan
	tampered.PlanSHA256 = "deadbeef"
	if res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: &tampered}); code == exitOK || res.OK {
		t.Fatalf("tampered plan digest must be refused: %+v", res)
	}
	// Plan for another local root.
	otherRoot := t.TempDir()
	if res, code := c.getTree("agent-1", "C:\\remote\\tree", otherRoot, 0, time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan}); code == exitOK || res.OK {
		t.Fatalf("plan bound to different local root must be refused: %+v", res)
	}
	// Plan for another remote root.
	if res, code := c.getTree("agent-1", "C:\\remote\\other", root, 0, time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan}); code == exitOK || res.OK {
		t.Fatalf("plan bound to different remote root must be refused: %+v", res)
	}

	// Injected delete item pointing outside the root, with a re-sealed (valid) digest.
	evil := *plan
	evil.Items = append([]syncPlanItem{}, plan.Items...)
	evil.Items = append(evil.Items, syncPlanItem{
		Action: syncActionDelete, Path: "../../outside.txt", Local: outFile, Size: 7, SHA256: n1SHA("outside"),
	})
	evil.PlanSHA256 = evil.digest()
	if res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: &evil}); code == exitOK || res.OK {
		t.Fatalf("out-of-root delete item must be refused: %+v", res)
	}
	n1MustExist(t, outFile, true)
	n1MustContent(t, outFile, "outside")
	if removeCalls != 0 || downloadCalls != 0 {
		t.Fatalf("refused plans must have zero side effects: remove=%d download=%d", removeCalls, downloadCalls)
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
}

func TestN1SyncPlanDigestChangesWithContentAndNames(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	local, err := syncScanLocalTree(root)
	if err != nil {
		t.Fatal(err)
	}
	remoteA := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep"})
	remoteB := n1RemoteEntries(map[string]string{"keep.txt": "remote-keep-changed"})
	pa, err := computeSyncPlan("agent-1", "C:\\remote\\tree", root, remoteA, local)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := computeSyncPlan("agent-1", "C:\\remote\\tree", root, remoteB, local)
	if err != nil {
		t.Fatal(err)
	}
	if pa.PlanSHA256 == pb.PlanSHA256 {
		t.Fatal("plan digest must cover target size/digest")
	}
	pc, err := computeSyncPlan("agent-1", "C:\\remote\\other", root, remoteA, local)
	if err != nil {
		t.Fatal(err)
	}
	if pa.PlanSHA256 == pc.PlanSHA256 {
		t.Fatal("plan digest must cover remote root")
	}
}

func TestN1SyncDeleteCaseFoldingConflictNeverDeletes(t *testing.T) {
	root := t.TempDir()
	content := "hello-case!!"
	const mtime = int64(1700000000)
	localPath := filepath.Join(root, "readme.md")
	if err := os.WriteFile(localPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	mt := time.Unix(mtime, 0)
	if err := os.Chtimes(localPath, mt, mt); err != nil {
		t.Fatal(err)
	}
	// Remote manifest uses different case for the same logical path, same content+mtime
	// (the state left by a previous sync on a case-insensitive filesystem).
	remote := []manifestEntry{{Path: "README.md", Size: int64(len(content)), MTime: mtime, SHA256: n1SHA(content)}}
	downloadCalls, removeCalls := 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"README.md": content}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, time.Second, xferOpts{Sync: true, Delete: true})
	if err == nil || plan != nil {
		t.Fatalf("case-fold conflict must refuse a plan (never download+delete same logical path): plan=%+v err=%v", plan, err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "case") {
		t.Fatalf("error should explain case-insensitive conflict: %v", err)
	}
	// Without an approved plan getTree must not download/delete or report success.
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, time.Second, xferOpts{Sync: true, Delete: true})
	if code == exitOK || res.OK {
		t.Fatalf("case-fold conflict must not report success: code=%d res=%+v", code, res)
	}
	if downloadCalls != 0 || removeCalls != 0 {
		t.Fatalf("case-fold refusal must have zero side effects: download=%d remove=%d", downloadCalls, removeCalls)
	}
	n1MustContent(t, localPath, content)

	// Directory case mismatch (local sub/ vs remote Sub/) is likewise refused.
	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root2, "sub", "f.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	local2, serr := syncScanLocalTree(root2)
	if serr != nil {
		t.Fatal(serr)
	}
	remote2 := []manifestEntry{
		{Path: "Sub", Dir: true, MTime: mtime},
		{Path: "Sub/f.txt", Size: 1, MTime: mtime, SHA256: n1SHA("x")},
	}
	if _, cerr := computeSyncPlan("agent-1", "C:\\remote\\tree", root2, remote2, local2); cerr == nil || !strings.Contains(strings.ToLower(cerr.Error()), "case") {
		t.Fatalf("directory case conflict must be refused with a case error, got %v", cerr)
	}
	n1MustContent(t, filepath.Join(root2, "sub", "f.txt"), "x")

	// Exact same spelling is not a case conflict and remains a normal sync.
	if rerr := os.Remove(localPath); rerr != nil {
		t.Fatal(rerr)
	}
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("same"), 0644); err != nil {
		t.Fatal(err)
	}
	remote3 := []manifestEntry{{Path: "README.md", Size: 4, MTime: mtime, SHA256: n1SHA("same")}}
	local3, serr := syncScanLocalTree(root)
	if serr != nil {
		t.Fatal(serr)
	}
	if p, perr := computeSyncPlan("agent-1", "C:\\remote\\tree", root, remote3, local3); perr != nil || p == nil ||
		p.Skipped != 1 || countPlanAction(p.Items, syncActionKeep) != 1 ||
		countPlanAction(p.Items, syncActionDownload) != 0 || countPlanAction(p.Items, syncActionDelete) != 0 {
		t.Fatalf("same-case identical content should be retained as one keep item with no download/delete: plan=%+v err=%v", p, perr)
	}
}

func TestN1SyncDeleteDownloadBaselineChangeSkipsOverwriteAndDeletes(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(keep, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	keepInfo, err := os.Stat(keep)
	if err != nil {
		t.Fatal(err)
	}
	baseMTime := keepInfo.ModTime()
	remote := n1RemoteEntries(map[string]string{"keep.txt": "REMOTE-NEW"})
	downloadCalls, removeCalls := 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root, map[string]string{"keep.txt": "REMOTE-NEW"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	var dl *syncPlanItem
	for i := range plan.Items {
		if plan.Items[i].Action == syncActionDownload {
			dl = &plan.Items[i]
		}
	}
	if dl == nil || !dl.BaseExists || dl.BaseSize != 3 || !strings.EqualFold(dl.BaseSHA256, n1SHA("old")) || dl.BaseMTime != baseMTime.UnixNano() {
		t.Fatalf("download item lacks local baseline: %+v", dl)
	}
	// User edits the local target after plan approval: same size, same restored mtime,
	// different content. Execution must detect the changed digest and not overwrite.
	if err := os.WriteFile(keep, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keep, baseMTime, baseMTime); err != nil {
		t.Fatal(err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("changed local baseline must fail without overwrite: code=%d res=%+v", code, res)
	}
	if downloadCalls != 0 || removeCalls != 0 {
		t.Fatalf("changed baseline must skip download and abort deletes: download=%d remove=%d", downloadCalls, removeCalls)
	}
	n1MustContent(t, keep, "new")
	n1MustExist(t, extra, true)
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("delete counts on aborted plan wrong: %+v", res)
	}
	if !strings.Contains(strings.Join(res.Errors, ";"), "keep.txt") || !strings.Contains(strings.ToLower(strings.Join(res.Errors, ";")), "baseline") {
		t.Fatalf("errors should explain baseline change for keep.txt: %v", res.Errors)
	}

	// Plan digest binds the local baseline: same remote but a different local baseline
	// produces a different plan digest.
	if err := os.WriteFile(keep, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keep, baseMTime, baseMTime); err != nil {
		t.Fatal(err)
	}
	planA, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keep, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keep, baseMTime, baseMTime); err != nil {
		t.Fatal(err)
	}
	planB, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	if planA.PlanSHA256 == planB.PlanSHA256 {
		t.Fatal("plan digest must cover download local baseline")
	}

	// Local target created after a plan that recorded it as absent is also refused.
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	downloadCalls2, removeCalls2 := 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		n1FakeDownloader(root2, map[string]string{"keep.txt": "REMOTE-NEW"}, nil, &downloadCalls2),
		func(p string) error { removeCalls2++; return os.Remove(p) },
		nil,
	)
	c2 := n1SyncCtl()
	plan2, err := c2.planSyncDelete("agent-1", "C:\\remote\\tree", root2, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	created := filepath.Join(root2, "keep.txt")
	if err := os.WriteFile(created, []byte("created-by-user"), 0644); err != nil {
		t.Fatal(err)
	}
	res2, code2 := c2.getTree("agent-1", "C:\\remote\\tree", root2, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan2})
	if code2 == exitOK || res2.OK {
		t.Fatalf("created local target must fail without overwrite: %+v", res2)
	}
	if downloadCalls2 != 0 || removeCalls2 != 0 {
		t.Fatalf("created baseline must skip download and abort deletes: download=%d remove=%d", downloadCalls2, removeCalls2)
	}
	n1MustContent(t, created, "created-by-user")
	n1MustExist(t, filepath.Join(root2, "extra.txt"), true)
}

func TestN1ApprovedPlanRevalidatesCaseFoldingAndActions(t *testing.T) {
	root := n1SyncTempRoot(t)
	remoteRoot := "C:\\remote\\tree"
	// A resealed plan that contains both a download of README.md and a delete of
	// readme.md must be rejected by validateApprovedSyncPlan's case-fold recheck.
	plan := &syncPlan{
		Version:        syncPlanVersion,
		Agent:          "agent-1",
		RemoteRoot:     remoteRoot,
		LocalRoot:      root,
		RemoteSnapshot: "snapshot",
		Items: []syncPlanItem{
			{
				Action: syncActionDownload, Path: "README.md", Size: 4, SHA256: n1SHA("same"),
				Remote: joinRemote(remoteRoot, "README.md"), Local: filepath.Join(root, "README.md"),
			},
			{
				Action: syncActionDelete, Path: "readme.md", Size: 4, SHA256: n1SHA("same"),
				MTime: 123, Local: filepath.Join(root, "readme.md"),
			},
		},
	}
	plan.PlanSHA256 = plan.digest()
	if _, err := validateApprovedSyncPlan(plan, "agent-1", remoteRoot, root); err == nil || !strings.Contains(strings.ToLower(err.Error()), "case") {
		t.Fatalf("case-fold conflict in approved plan must be rejected: %v", err)
	}

	// Same exact path as both download and delete is rejected as conflicting actions.
	conflict := &syncPlan{
		Version:        syncPlanVersion,
		Agent:          "agent-1",
		RemoteRoot:     remoteRoot,
		LocalRoot:      root,
		RemoteSnapshot: "snapshot",
		Items: []syncPlanItem{
			{
				Action: syncActionDownload, Path: "same.txt", Size: 1, SHA256: n1SHA("x"),
				Remote: joinRemote(remoteRoot, "same.txt"), Local: filepath.Join(root, "same.txt"),
			},
			{
				Action: syncActionDelete, Path: "same.txt", Size: 1, SHA256: n1SHA("x"),
				MTime: 123, Local: filepath.Join(root, "same.txt"),
			},
		},
	}
	conflict.PlanSHA256 = conflict.digest()
	if _, err := validateApprovedSyncPlan(conflict, "agent-1", remoteRoot, root); err == nil || !strings.Contains(err.Error(), "conflicting actions") {
		t.Fatalf("same path with conflicting actions must be rejected: %v", err)
	}
}

func TestN1SyncDownloadExpectationCarriesLocalBaseline(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(keep, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(keep)
	if err != nil {
		t.Fatal(err)
	}
	baseMTime := fi.ModTime().UnixNano()
	remote := n1RemoteEntries(map[string]string{"keep.txt": "REMOTE-NEW"})
	var captured *fileExpectation
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
			cp := *exp
			captured = &cp
			if exp.Size != int64(len("REMOTE-NEW")) || !strings.EqualFold(exp.SHA256, n1SHA("REMOTE-NEW")) {
				return &fileOut{Error: "unexpected plan expectation"}, exitFailed
			}
			if err := os.WriteFile(local, []byte("REMOTE-NEW"), 0644); err != nil {
				return &fileOut{Error: err.Error()}, exitFailed
			}
			return &fileOut{OK: true, Size: exp.Size, SHA256: exp.SHA256}, exitOK
		},
		func(p string) error { return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	if res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan}); code != exitOK || !res.OK {
		t.Fatalf("approved sync failed: code=%d res=%+v", code, res)
	}
	if captured == nil {
		t.Fatal("sync download did not receive an expectation")
	}
	if !captured.CheckBase || !captured.BaseExists || captured.BaseSize != 3 ||
		captured.BaseMTime != baseMTime || !strings.EqualFold(captured.BaseSHA256, n1SHA("old")) {
		t.Fatalf("download expectation does not carry the approved local baseline: %+v", captured)
	}
	n1MustContent(t, keep, "REMOTE-NEW")
}

func TestN1SyncDownloadCreatesMissingParentDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extra.txt"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	remote := n1RemoteEntries(map[string]string{"newdir/keep.txt": "remote-nested"})
	removeCalls := 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) { return remote, nil },
		func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
			// Unlike the shared fake downloader, do NOT create missing directories:
			// getTreeSyncDelete must create the safe parent before downloading.
			if fi, err := os.Stat(filepath.Dir(local)); err != nil || !fi.IsDir() {
				return &fileOut{Error: "download parent directory missing"}, exitFailed
			}
			if err := os.WriteFile(local, []byte("remote-nested"), 0644); err != nil {
				return &fileOut{Error: err.Error()}, exitFailed
			}
			return &fileOut{OK: true, Size: exp.Size, SHA256: exp.SHA256}, exitOK
		},
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatal(err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code != exitOK || !res.OK {
		t.Fatalf("sync with new nested remote file failed: code=%d res=%+v", code, res)
	}
	n1MustContent(t, filepath.Join(root, "newdir", "keep.txt"), "remote-nested")
	n1MustExist(t, filepath.Join(root, "extra.txt"), false)
	if removeCalls != 1 {
		t.Fatalf("remove calls = %d, want 1", removeCalls)
	}
}
