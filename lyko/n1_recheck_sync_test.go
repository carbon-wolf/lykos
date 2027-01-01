package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRecheckSyncAfterSkippedChanged reproduces AUDIT-0.5 §9.2 F4: a local file
// that matched the remote manifest when the plan was approved is rewritten by the
// user before execution. The remote is unchanged. The old implementation only
// counted the skipped file (Skipped=1) and never kept it in the plan, so the
// first-delete barrier did not notice the rewrite and happily deleted the
// planned extra file, reporting ok=true / skipped=1 / deleted=1.
//
// Required behavior: the plan retains every expected-present file, the barrier
// re-checks all of them against a fresh complete remote manifest, and any
// changed/missing retained file aborts ALL deletions (remove calls stay 0)
// and demands a re-plan.
func TestRecheckSyncAfterSkippedChanged(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.txt")
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(keep, []byte("same"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "same"})
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return remote, nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "same"}, nil, &downloadCalls),
		func(p string) error {
			removeCalls++
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Skipped != 1 {
		t.Fatalf("plan.Skipped = %d, want 1", plan.Skipped)
	}
	if got := countPlanAction(plan.Items, syncActionKeep); got != 1 {
		t.Fatalf("plan must retain the skipped file as a keep item, got %d keep item(s): %+v", got, plan.Items)
	}
	if got := countPlanAction(plan.Items, syncActionDelete); got != 1 {
		t.Fatalf("plan delete items = %d, want 1: %+v", got, plan.Items)
	}
	if fetchCalls != 1 {
		t.Fatalf("plan fetch calls = %d, want 1", fetchCalls)
	}
	// Rewrite the originally identical local file after approval with same-length
	// different bytes; the remote manifest stays unchanged.
	if err := os.WriteFile(keep, []byte("evil"), 0644); err != nil {
		t.Fatal(err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("changed skipped file must fail the sync and abort deletions: code=%d res=%+v", code, res)
	}
	if res.Skipped != 1 {
		t.Fatalf("res.Skipped = %d, want 1", res.Skipped)
	}
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("delete counts wrong: %+v", res)
	}
	if removeCalls != 0 {
		t.Fatalf("remove calls = %d, want 0 (no deletion may start when a retained file changed)", removeCalls)
	}
	if downloadCalls != 0 {
		t.Fatalf("download calls = %d, want 0", downloadCalls)
	}
	if fetchCalls != 2 {
		t.Fatalf("fetch calls = %d, want 2 (plan + fresh recheck manifest)", fetchCalls)
	}
	n1MustContent(t, keep, "evil")
	n1MustExist(t, extra, true)
	if !strings.Contains(res.Error, "keep.txt") {
		t.Fatalf("error should name the changed retained file: %q", res.Error)
	}
	if !strings.Contains(strings.ToLower(res.Error), "re-plan") {
		t.Fatalf("error should ask for re-planning: %q", res.Error)
	}
}

// TestRecheckSyncDownloadedFileModifiedAfterDownload covers a file that was
// genuinely downloaded according to the approved plan and then modified on disk
// (same length, different digest) before the first delete. The download result
// struct still claims success with the expected digest, so only the on-disk
// check at the delete barrier can catch it.
func TestRecheckSyncDownloadedFileModifiedAfterDownload(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.txt")
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(keep, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-new"})
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			if fetchCalls == 2 {
				// Deterministic barrier: the download phase has finished and no
				// delete has run yet; an external writer rewrites the downloaded
				// file with same-length tampered bytes.
				if err := os.WriteFile(keep, []byte("REMOTE-NEW"), 0644); err != nil {
					return nil, err
				}
			}
			return remote, nil
		},
		n1FakeDownloader(root, map[string]string{"keep.txt": "remote-new"}, nil, &downloadCalls),
		func(p string) error {
			removeCalls++
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Skipped != 0 || countPlanAction(plan.Items, syncActionDownload) != 1 || countPlanAction(plan.Items, syncActionDelete) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("modified downloaded file must fail the sync and abort deletions: code=%d res=%+v", code, res)
	}
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("delete counts wrong: %+v", res)
	}
	if res.Files != 1 {
		t.Fatalf("res.Files = %d, want 1 (the download itself succeeded)", res.Files)
	}
	if fetchCalls != 2 || downloadCalls != 1 || removeCalls != 0 {
		t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/1/0", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustContent(t, keep, "REMOTE-NEW")
	n1MustExist(t, extra, true)
	if !strings.Contains(res.Error, "keep.txt") {
		t.Fatalf("error should name the changed downloaded file: %q", res.Error)
	}
	if !strings.Contains(strings.ToLower(res.Error), "downloaded") || !strings.Contains(strings.ToLower(res.Error), "re-plan") {
		t.Fatalf("error should explain the downloaded-file mismatch and re-plan: %q", res.Error)
	}
}

// TestRecheckSyncRetainedFileMissingOrWrongTypeAbortsDeletes covers retained
// files (originally skipped or downloaded) that are missing or no longer a
// regular file at the first-delete barrier. Deletion calls must remain zero.
func TestRecheckSyncRetainedFileMissingOrWrongTypeAbortsDeletes(t *testing.T) {
	tests := []struct {
		name          string
		localFiles    map[string]string
		remoteFiles   map[string]string
		afterPlan     func(t *testing.T, root string)
		onRecheck     func(t *testing.T, root string)
		wantDownloads int
		wantError     []string
	}{
		{
			name:        "skipped-file-removed",
			localFiles:  map[string]string{"keep.txt": "same"},
			remoteFiles: map[string]string{"keep.txt": "same"},
			afterPlan: func(t *testing.T, root string) {
				if err := os.Remove(filepath.Join(root, "keep.txt")); err != nil {
					t.Fatal(err)
				}
			},
			wantDownloads: 0,
			wantError:     []string{"keep.txt", "missing", "re-plan"},
		},
		{
			name:        "skipped-file-replaced-by-directory",
			localFiles:  map[string]string{"keep.txt": "same"},
			remoteFiles: map[string]string{"keep.txt": "same"},
			afterPlan: func(t *testing.T, root string) {
				keep := filepath.Join(root, "keep.txt")
				if err := os.Remove(keep); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(keep, 0755); err != nil {
					t.Fatal(err)
				}
			},
			wantDownloads: 0,
			wantError:     []string{"keep.txt", "directory", "re-plan"},
		},
		{
			name:        "downloaded-file-removed-after-download",
			localFiles:  map[string]string{"keep.txt": "old"},
			remoteFiles: map[string]string{"keep.txt": "remote-new"},
			onRecheck: func(t *testing.T, root string) {
				// Barrier: download finished, first delete not started yet.
				if err := os.Remove(filepath.Join(root, "keep.txt")); err != nil {
					t.Fatal(err)
				}
			},
			wantDownloads: 1,
			wantError:     []string{"keep.txt", "missing", "re-plan"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.localFiles {
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), []byte(content), 0644); err != nil {
					t.Fatal(err)
				}
			}
			extra := filepath.Join(root, "extra.txt")
			if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
				t.Fatal(err)
			}
			remote := n1RemoteEntries(tc.remoteFiles)
			fetchCalls, downloadCalls, removeCalls := 0, 0, 0
			n1InstallSyncHooks(t,
				func(agentID, remoteDir string) ([]manifestEntry, error) {
					fetchCalls++
					if fetchCalls == 2 && tc.onRecheck != nil {
						tc.onRecheck(t, root)
					}
					return remote, nil
				},
				n1FakeDownloader(root, tc.remoteFiles, nil, &downloadCalls),
				func(p string) error {
					removeCalls++
					return os.Remove(p)
				},
				nil,
			)
			c := n1SyncCtl()
			plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			if tc.afterPlan != nil {
				tc.afterPlan(t, root)
			}
			res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
			if code == exitOK || res.OK {
				t.Fatalf("missing/changed retained file must fail the sync and abort deletions: code=%d res=%+v", code, res)
			}
			if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
				t.Fatalf("delete counts wrong: %+v", res)
			}
			if fetchCalls != 2 || downloadCalls != tc.wantDownloads || removeCalls != 0 {
				t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/%d/0", fetchCalls, downloadCalls, removeCalls, tc.wantDownloads)
			}
			n1MustExist(t, extra, true)
			for _, want := range tc.wantError {
				if !strings.Contains(strings.ToLower(res.Error), strings.ToLower(want)) {
					t.Fatalf("error %q missing %q", res.Error, want)
				}
			}
		})
	}
}

// TestRecheckSyncDownloadResultWithoutFileAbortsDeletes verifies the barrier
// checks the bytes on disk instead of trusting a download result that claims
// success but left no file behind.
func TestRecheckSyncDownloadResultWithoutFileAbortsDeletes(t *testing.T) {
	root := t.TempDir()
	extra := filepath.Join(root, "extra.txt")
	if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	remote := n1RemoteEntries(map[string]string{"keep.txt": "remote-new"})
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return remote, nil
		},
		func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
			downloadCalls++
			// Claims success with the expected size/digest but never writes the file.
			return &fileOut{Agent: agentID, Remote: remote, Local: local, OK: true, Size: exp.Size, SHA256: exp.SHA256}, exitOK
		},
		func(p string) error {
			removeCalls++
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
	if code == exitOK || res.OK {
		t.Fatalf("download result without a local file must abort deletions: code=%d res=%+v", code, res)
	}
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("delete counts wrong: %+v", res)
	}
	if fetchCalls != 2 || downloadCalls != 1 || removeCalls != 0 {
		t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/1/0", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustExist(t, extra, true)
	n1MustExist(t, filepath.Join(root, "keep.txt"), false)
	if !strings.Contains(res.Error, "keep.txt") || !strings.Contains(strings.ToLower(res.Error), "missing") {
		t.Fatalf("error should report the missing downloaded file: %q", res.Error)
	}
}

// TestRecheckSyncLegacyOrIncompleteManifestAbortsDeletes covers old nodes that
// cannot attest a complete listing, explicitly incomplete manifests, and fresh
// manifests that drop or add entries relative to the approved snapshot. Every
// case must abort all deletions with zero remove calls.
func TestRecheckSyncLegacyOrIncompleteManifestAbortsDeletes(t *testing.T) {
	tests := []struct {
		name        string
		localFiles  map[string]string
		remoteFiles map[string]string
		recheck     func(t *testing.T) ([]manifestEntry, error)
		wantError   []string
	}{
		{
			name:        "legacy-node-no-attestation",
			localFiles:  map[string]string{"keep.txt": "same"},
			remoteFiles: map[string]string{"keep.txt": "same"},
			recheck: func(t *testing.T) ([]manifestEntry, error) {
				_, err := manifestEntriesFromListing(&lsOut{OK: true, Complete: true, manifestState: ""}, true)
				if err == nil {
					t.Fatal("empty manifestState must be refused for delete")
				}
				return nil, err
			},
			wantError: []string{"remote recheck failed", "legacy", "re-plan"},
		},
		{
			name:        "incomplete-manifest-state",
			localFiles:  map[string]string{"keep.txt": "same"},
			remoteFiles: map[string]string{"keep.txt": "same"},
			recheck: func(t *testing.T) ([]manifestEntry, error) {
				_, err := manifestEntriesFromListing(&lsOut{OK: true, Complete: true, manifestState: "incomplete"}, true)
				if err == nil {
					t.Fatal("incomplete manifestState must be refused for delete")
				}
				return nil, err
			},
			wantError: []string{"remote recheck failed", "incomplete", "re-plan"},
		},
		{
			name:        "fresh-manifest-omits-planned-file",
			localFiles:  map[string]string{"keep.txt": "same", "same2.txt": "same2"},
			remoteFiles: map[string]string{"keep.txt": "same", "same2.txt": "same2"},
			recheck: func(t *testing.T) ([]manifestEntry, error) {
				// Incomplete/omitted entry: same2.txt silently missing from recheck.
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			wantError: []string{"changed", "re-plan"},
		},
		{
			name:        "fresh-manifest-adds-extra-file",
			localFiles:  map[string]string{"keep.txt": "same"},
			remoteFiles: map[string]string{"keep.txt": "same"},
			recheck: func(t *testing.T) ([]manifestEntry, error) {
				return n1RemoteEntries(map[string]string{"keep.txt": "same", "added.txt": "added"}), nil
			},
			wantError: []string{"changed", "re-plan"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.localFiles {
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), []byte(content), 0644); err != nil {
					t.Fatal(err)
				}
			}
			extra := filepath.Join(root, "extra.txt")
			if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
				t.Fatal(err)
			}
			remote := n1RemoteEntries(tc.remoteFiles)
			fetchCalls, downloadCalls, removeCalls := 0, 0, 0
			n1InstallSyncHooks(t,
				func(agentID, remoteDir string) ([]manifestEntry, error) {
					fetchCalls++
					if fetchCalls == 1 {
						return remote, nil
					}
					return tc.recheck(t)
				},
				n1FakeDownloader(root, tc.remoteFiles, nil, &downloadCalls),
				func(p string) error {
					removeCalls++
					return os.Remove(p)
				},
				nil,
			)
			c := n1SyncCtl()
			plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
			if code == exitOK || res.OK {
				t.Fatalf("legacy/incomplete/changed remote recheck must abort deletions: code=%d res=%+v", code, res)
			}
			if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
				t.Fatalf("delete counts wrong: %+v", res)
			}
			if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 0 {
				t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
			}
			n1MustExist(t, extra, true)
			for _, want := range tc.wantError {
				if !strings.Contains(strings.ToLower(res.Error), strings.ToLower(want)) {
					t.Fatalf("error %q missing %q", res.Error, want)
				}
			}
		})
	}
}

// TestRecheckSyncPreservesUnplannedNewFiles proves that files created after the
// plan are never deleted or required to be in the plan: a healthy delete still
// succeeds and leaves them untouched, while an aborted delete leaves both the
// planned extra file and the new files in place.
func TestRecheckSyncPreservesUnplannedNewFiles(t *testing.T) {
	t.Run("healthy-delete-keeps-new-files", func(t *testing.T) {
		root := t.TempDir()
		keep := filepath.Join(root, "keep.txt")
		extra := filepath.Join(root, "extra.txt")
		if err := os.WriteFile(keep, []byte("same"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
			t.Fatal(err)
		}
		remote := n1RemoteEntries(map[string]string{"keep.txt": "same"})
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		var removed []string
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return remote, nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": "same"}, nil, &downloadCalls),
			func(p string) error {
				removeCalls++
				removed = append(removed, filepath.ToSlash(p))
				return os.Remove(p)
			},
			nil,
		)
		c := n1SyncCtl()
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		// New files appear after approval; they are outside the plan.
		newFile := filepath.Join(root, "newfile.txt")
		newNested := filepath.Join(root, "newdir", "new2.txt")
		if err := os.WriteFile(newFile, []byte("new"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(newNested), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(newNested, []byte("new2"), 0644); err != nil {
			t.Fatal(err)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code != exitOK || !res.OK {
			t.Fatalf("healthy plan with unplanned new files must succeed: code=%d res=%+v", code, res)
		}
		if res.Deleted != 1 || res.DeletePlanned != 1 || res.DeleteFailed != 0 || res.DeleteNotDone != 0 {
			t.Fatalf("delete counts wrong: %+v", res)
		}
		if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 1 {
			t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/0/1", fetchCalls, downloadCalls, removeCalls)
		}
		if len(removed) != 1 || filepath.Base(removed[0]) != "extra.txt" {
			t.Fatalf("only the planned extra file may be removed, got %v", removed)
		}
		n1MustExist(t, extra, false)
		n1MustContent(t, keep, "same")
		n1MustContent(t, newFile, "new")
		n1MustContent(t, newNested, "new2")
	})

	t.Run("aborted-delete-keeps-new-files", func(t *testing.T) {
		root := t.TempDir()
		keep := filepath.Join(root, "keep.txt")
		extra := filepath.Join(root, "extra.txt")
		if err := os.WriteFile(keep, []byte("same"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extra, []byte("extra"), 0644); err != nil {
			t.Fatal(err)
		}
		remote := n1RemoteEntries(map[string]string{"keep.txt": "same"})
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return remote, nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": "same"}, nil, &downloadCalls),
			func(p string) error {
				removeCalls++
				return os.Remove(p)
			},
			nil,
		)
		c := n1SyncCtl()
		plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		if err := os.WriteFile(keep, []byte("evil"), 0644); err != nil {
			t.Fatal(err)
		}
		newFile := filepath.Join(root, "newfile.txt")
		if err := os.WriteFile(newFile, []byte("new"), 0644); err != nil {
			t.Fatal(err)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("changed skipped file must abort deletions: code=%d res=%+v", code, res)
		}
		if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
			t.Fatalf("delete counts wrong: %+v", res)
		}
		if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls wrong: fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustContent(t, keep, "evil")
		n1MustExist(t, extra, true)
		n1MustContent(t, newFile, "new")
	})
}

// TestRecheckSyncPlanRetainsCompleteExpectedSet verifies the plan carries every
// expected-present file (keep + download) and that a re-sealed plan missing a
// retained file is still refused at the delete barrier because the fresh remote
// manifest covers a file the plan does not. It also checks structural validation
// of keep items (baseline/remote binding/skipped count).
func TestRecheckSyncPlanRetainsCompleteExpectedSet(t *testing.T) {
	root := n1SyncTempRoot(t)
	localContent := map[string]string{
		"keep1.txt": "same-1",
		"keep2.txt": "same-2",
		"old.txt":   "old",
		"extra.txt": "extra",
	}
	for rel, content := range localContent {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	remoteContent := map[string]string{
		"keep1.txt": "same-1",
		"keep2.txt": "same-2",
		"old.txt":   "remote-old",
	}
	remote := n1RemoteEntries(remoteContent)
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return remote, nil
		},
		n1FakeDownloader(root, remoteContent, nil, &downloadCalls),
		func(p string) error {
			removeCalls++
			return os.Remove(p)
		},
		nil,
	)
	c := n1SyncCtl()
	plan, err := c.planSyncDelete("agent-1", "C:\\remote\\tree", root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Skipped != 2 ||
		countPlanAction(plan.Items, syncActionKeep) != 2 ||
		countPlanAction(plan.Items, syncActionDownload) != 1 ||
		countPlanAction(plan.Items, syncActionDelete) != 1 {
		t.Fatalf("plan must retain the complete expected-present set: skipped=%d items=%+v", plan.Skipped, plan.Items)
	}
	for _, path := range []string{"keep1.txt", "keep2.txt"} {
		var found *syncPlanItem
		for i := range plan.Items {
			if plan.Items[i].Action == syncActionKeep && plan.Items[i].Path == path {
				found = &plan.Items[i]
			}
		}
		if found == nil {
			t.Fatalf("plan lacks keep item for %q: %+v", path, plan.Items)
		}
		if found.Size != int64(len(remoteContent[path])) || !strings.EqualFold(found.SHA256, n1SHA(remoteContent[path])) || found.MTime != 1700000000 {
			t.Fatalf("keep item %q does not carry the remote baseline: %+v", path, *found)
		}
		if found.Remote != joinRemote("C:\\remote\\tree", path) || filepath.Clean(found.Local) != filepath.Clean(filepath.Join(root, path)) {
			t.Fatalf("keep item %q targets wrong paths: %+v", path, *found)
		}
	}
	if _, err := validateApprovedSyncPlan(plan, "agent-1", "C:\\remote\\tree", root); err != nil {
		t.Fatalf("plan with keep items must validate: %v", err)
	}

	// A re-sealed plan that drops the retained file (old skipped++-only semantics)
	// must be refused before the first delete because the fresh remote manifest
	// contains a file the plan does not cover.
	missing := *plan
	missing.Items = missing.Items[:0:0]
	for _, it := range plan.Items {
		if it.Action != syncActionKeep {
			missing.Items = append(missing.Items, it)
		}
	}
	missing.Skipped = 0
	missing.PlanSHA256 = missing.digest()
	if _, verr := validateApprovedSyncPlan(&missing, "agent-1", "C:\\remote\\tree", root); verr != nil {
		t.Fatalf("structurally valid resealed plan should reach the delete barrier: %v", verr)
	}
	removeBefore := removeCalls
	res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: &missing})
	if code == exitOK || res.OK {
		t.Fatalf("plan missing a retained file must not delete: code=%d res=%+v", code, res)
	}
	if res.Deleted != 0 || res.DeleteFailed != 0 || res.DeleteNotDone != 1 || res.DeletePlanned != 1 {
		t.Fatalf("delete counts wrong: %+v", res)
	}
	if removeCalls != removeBefore {
		t.Fatalf("remove calls = %d, want %d (no deletion for an incomplete plan)", removeCalls, removeBefore)
	}
	n1MustExist(t, filepath.Join(root, "extra.txt"), true)
	if !strings.Contains(res.Error, "keep1.txt") || !strings.Contains(strings.ToLower(res.Error), "cover") {
		t.Fatalf("error should name the uncovered remote file: %q", res.Error)
	}

	// Structural tampering with keep items must be rejected by validation even
	// when the plan digest is recomputed.
	badKeepBase := *plan
	badKeepBase.Items = append([]syncPlanItem(nil), plan.Items...)
	for i := range badKeepBase.Items {
		if badKeepBase.Items[i].Action == syncActionKeep {
			badKeepBase.Items[i].BaseExists = true
			badKeepBase.Items[i].BaseSize = 4
			badKeepBase.Items[i].BaseSHA256 = n1SHA("same")
		}
	}
	badKeepBase.PlanSHA256 = badKeepBase.digest()
	if _, verr := validateApprovedSyncPlan(&badKeepBase, "agent-1", "C:\\remote\\tree", root); verr == nil || !strings.Contains(strings.ToLower(verr.Error()), "baseline") {
		t.Fatalf("keep item with a local baseline must be rejected: %v", verr)
	}

	badKeepRemote := *plan
	badKeepRemote.Items = append([]syncPlanItem(nil), plan.Items...)
	for i := range badKeepRemote.Items {
		if badKeepRemote.Items[i].Action == syncActionKeep {
			badKeepRemote.Items[i].Remote = ""
		}
	}
	badKeepRemote.PlanSHA256 = badKeepRemote.digest()
	if _, verr := validateApprovedSyncPlan(&badKeepRemote, "agent-1", "C:\\remote\\tree", root); verr == nil || !strings.Contains(strings.ToLower(verr.Error()), "remote") {
		t.Fatalf("keep item without remote target must be rejected: %v", verr)
	}

	badSkipped := *plan
	badSkipped.Items = append([]syncPlanItem(nil), plan.Items...)
	badSkipped.Skipped = 0
	badSkipped.PlanSHA256 = badSkipped.digest()
	if _, verr := validateApprovedSyncPlan(&badSkipped, "agent-1", "C:\\remote\\tree", root); verr == nil || !strings.Contains(strings.ToLower(verr.Error()), "skipped") {
		t.Fatalf("skipped count inconsistent with keep items must be rejected: %v", verr)
	}

	emptyEvidence := *plan
	emptyEvidence.Items = nil
	for _, it := range plan.Items {
		if it.Action == syncActionDelete {
			emptyEvidence.Items = append(emptyEvidence.Items, it)
		}
	}
	emptyEvidence.Skipped = 0
	emptyEvidence.PlanSHA256 = emptyEvidence.digest()
	if _, verr := validateApprovedSyncPlan(&emptyEvidence, "agent-1", "C:\\remote\\tree", root); verr == nil || !strings.Contains(strings.ToLower(verr.Error()), "empty") {
		t.Fatalf("delete plan without any expected-present file must be rejected: %v", verr)
	}
}
