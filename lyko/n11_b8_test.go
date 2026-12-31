package main

import (
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func n11B8Write(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func n11B8Plan(t *testing.T, c *ctl, root, remoteRoot string) *syncPlan {
	t.Helper()
	plan, err := c.planSyncDelete("agent-1", remoteRoot, root, 2*time.Second, xferOpts{Sync: true, Delete: true})
	if err != nil {
		t.Fatalf("planSyncDelete: %v", err)
	}
	if plan == nil {
		t.Fatal("planSyncDelete returned nil plan")
	}
	return plan
}

func n11B8DeleteCounts(t *testing.T, res *treeOut, planned, deleted, failed, notDone int) {
	t.Helper()
	if res.DeletePlanned != planned || res.Deleted != deleted || res.DeleteFailed != failed || res.DeleteNotDone != notDone {
		t.Fatalf("delete counts planned/deleted/failed/notDone = %d/%d/%d/%d, want %d/%d/%d/%d (res=%+v)",
			res.DeletePlanned, res.Deleted, res.DeleteFailed, res.DeleteNotDone, planned, deleted, failed, notDone, res)
	}
}

func n11B8ErrorText(res *treeOut) string {
	return strings.ToLower(res.Error + "; " + strings.Join(res.Errors, "; "))
}

// TestN11PlanDigestDeterministicAcrossConnections guards the E2E contract from
// audit M-B8-PLANDIGEST: PlanSHA256 must be a deterministic content digest, so
// the same logical plan built in separate processes / ctl instances (e.g. the
// non-interactive gate preview process and the later `-y` execution process)
// produces the same plan digest shown by the gate, returned as planSha256 and
// written into the audit target. ConnGen/TargetEpoch remain session bindings
// checked at execution and must not leak into the public plan digest.
func TestN11PlanDigestDeterministicAcrossConnections(t *testing.T) {
	root := t.TempDir()
	n11B8Write(t, root, "keep.txt", "same")
	n11B8Write(t, root, "old.txt", "old")
	extra := n11B8Write(t, root, "extra.txt", "extra")
	remote := n1RemoteEntries(map[string]string{"keep.txt": "same", "old.txt": "remote-old"})
	fetchCalls, downloadCalls, removeCalls := 0, 0, 0
	n1InstallSyncHooks(t,
		func(agentID, remoteDir string) ([]manifestEntry, error) {
			fetchCalls++
			return remote, nil
		},
		n1FakeDownloader(root, map[string]string{"old.txt": "remote-old"}, nil, &downloadCalls),
		func(p string) error { removeCalls++; return os.Remove(p) },
		nil,
	)
	c1 := n1SyncCtl()
	c2 := n1SyncCtl()
	plan1 := n11B8Plan(t, c1, root, "C:\\remote\\tree")
	plan2 := n11B8Plan(t, c2, root, "C:\\remote\\tree")

	if plan1.PlanSHA256 == "" || plan1.PlanSHA256 != plan2.PlanSHA256 {
		t.Fatalf("same logical plan across ctl instances must have identical PlanSHA256: %q vs %q", plan1.PlanSHA256, plan2.PlanSHA256)
	}
	if plan1.digest() != plan2.digest() {
		t.Fatalf("same logical plan digest differs: %q vs %q", plan1.digest(), plan2.digest())
	}
	if plan1.ConnGen == "" || plan2.ConnGen == "" {
		t.Fatalf("session bindings must be populated: connGen1=%q connGen2=%q", plan1.ConnGen, plan2.ConnGen)
	}
	if plan1.ConnGen == plan2.ConnGen {
		t.Fatalf("different ctl instances should produce distinct session bindings: %q", plan1.ConnGen)
	}
	if dec1, dec2 := syncDeletePlanDecision(plan1), syncDeletePlanDecision(plan2); dec1.Cmd != dec2.Cmd || dec1.Reason != dec2.Reason {
		t.Fatalf("gate decision must be identical for the same logical plan: %q vs %q", dec1.Cmd, dec2.Cmd)
	}
	if !strings.Contains(syncDeletePlanDecision(plan1).Cmd, "plan="+plan1.PlanSHA256) {
		t.Fatalf("gate command does not display the deterministic plan digest: %q", syncDeletePlanDecision(plan1).Cmd)
	}

	// Session binding fields are not part of the public digest; only content is.
	rebound := *plan1
	rebound.ConnGen = strings.Repeat("0", 64)
	rebound.TargetEpoch = 42
	if rebound.digest() != plan1.digest() || rebound.PlanSHA256 != plan1.PlanSHA256 {
		t.Fatalf("ConnGen/TargetEpoch must not change the content digest: digest=%q plan=%q", rebound.digest(), plan1.PlanSHA256)
	}
	contentChanged := *plan1
	contentChanged.RemoteSnapshot = "different-remote-snapshot"
	if contentChanged.digest() == plan1.digest() {
		t.Fatal("content digest must still cover the remote snapshot/items")
	}
	// Content tampering still breaks PlanSHA256==digest() or the root/agent checks.
	badDigest := *plan1
	badDigest.PlanSHA256 = "deadbeef"
	if _, err := validateApprovedSyncPlan(&badDigest, "agent-1", "C:\\remote\\tree", plan1.LocalRoot); err == nil {
		t.Fatal("tampered PlanSHA256 must be rejected")
	}
	badSnapshot := *plan1
	badSnapshot.RemoteSnapshot = "changed-snapshot-without-reseal"
	if _, err := validateApprovedSyncPlan(&badSnapshot, "agent-1", "C:\\remote\\tree", plan1.LocalRoot); err == nil {
		t.Fatal("tampered remote snapshot without resealing must be rejected")
	}
	badItem := *plan1
	badItem.Items = append([]syncPlanItem(nil), plan1.Items...)
	for i := range badItem.Items {
		if badItem.Items[i].Action == syncActionDownload {
			badItem.Items[i].Size++
		}
	}
	if _, err := validateApprovedSyncPlan(&badItem, "agent-1", "C:\\remote\\tree", plan1.LocalRoot); err == nil {
		t.Fatal("tampered plan item without resealing must be rejected")
	}
	if _, err := validateApprovedSyncPlan(plan1, "agent-1", "C:\\remote\\other", plan1.LocalRoot); err == nil {
		t.Fatal("tampered/other remote root must be rejected")
	}

	// Executing c1's plan on c2 (another connection generation) is refused before
	// any download/recheck/remove, even though the public plan digest matches.
	beforeFetch, beforeDownload, beforeRemove := fetchCalls, downloadCalls, removeCalls
	resBad, codeBad := c2.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan1})
	if codeBad != exitDenied || resBad.OK {
		t.Fatalf("plan bound to another ctl instance must be refused: code=%d res=%+v", codeBad, resBad)
	}
	if fetchCalls != beforeFetch || downloadCalls != beforeDownload || removeCalls != beforeRemove {
		t.Fatalf("cross-generation refusal had side effects: fetch=%d/%d download=%d/%d remove=%d/%d",
			fetchCalls, beforeFetch, downloadCalls, beforeDownload, removeCalls, beforeRemove)
	}
	if resBad.DeletePlanned != 1 || resBad.Deleted != 0 || resBad.DeleteFailed != 0 || resBad.DeleteNotDone != 1 {
		t.Fatalf("cross-generation refusal counts wrong: %+v", resBad)
	}
	if !strings.Contains(n11B8ErrorText(resBad), "connection") || !strings.Contains(n11B8ErrorText(resBad), "re-plan") {
		t.Fatalf("cross-generation refusal should explain binding + re-plan: %q / %v", resBad.Error, resBad.Errors)
	}

	// The plan's own connection generation executes it, and the approved
	// execution result carries the same planSha256 the gate displayed.
	res, code := c1.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan1})
	if code != exitOK || !res.OK {
		t.Fatalf("plan on its own connection must execute: code=%d res=%+v", code, res)
	}
	if res.PlanSHA256 != plan1.PlanSHA256 || res.PlanSHA256 != plan2.PlanSHA256 {
		t.Fatalf("execution planSha256=%q differs from gate/logical plan digest %q", res.PlanSHA256, plan2.PlanSHA256)
	}
	if res.Files != 1 || res.Skipped != 1 || res.Deleted != 1 || res.DeletePlanned != 1 || res.DeleteFailed != 0 || res.DeleteNotDone != 0 {
		t.Fatalf("execution result counts wrong: %+v", res)
	}
	if downloadCalls != beforeDownload+1 || removeCalls != beforeRemove+1 || fetchCalls != beforeFetch+1 {
		t.Fatalf("execution side effects wrong: fetch=%d download=%d remove=%d", fetchCalls, downloadCalls, removeCalls)
	}
	n1MustExist(t, extra, false)
	n1MustContent(t, filepath.Join(root, "keep.txt"), "same")
	n1MustContent(t, filepath.Join(root, "old.txt"), "remote-old")
}

// TestN11DeleteBarrier is the B8 delete-barrier matrix. It exercises the only
// delete entry (getTreeSyncDelete) with the fresh complete remote manifest,
// plan identity/connection-generation/target-epoch binding, local retained-file
// checks, stop-on-first-failure/cancel, accurate planned/deleted/failed/notDone
// counts and the healthy positive path with unplanned new files preserved.
//
// Naming distinction (to avoid misreading §8.3): a LOCAL file created after
// approval that is not in the plan is an "unplanned new local file": it is
// never deleted and does not block a healthy approved plan. That is different
// from a fresh REMOTE manifest that omits or adds entries relative to the
// approved snapshot ("remote-recheck-manifest-*" cases below): the complete
// evidence no longer covers the plan, so ALL deletions abort with zero remove
// calls and a re-plan is required.
func TestN11DeleteBarrier(t *testing.T) {
	t.Run("remote-recheck-manifest-omits-planned-file-refuses", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		n11B8Write(t, root, "same2.txt", "same2")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				if fetchCalls == 2 {
					return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
				}
				return n1RemoteEntries(map[string]string{"keep.txt": "same", "same2.txt": "same2"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		if plan.Skipped != 2 {
			t.Fatalf("plan.Skipped = %d, want 2", plan.Skipped)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("omitted planned file must abort deletions: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		if !strings.Contains(n11B8ErrorText(res), "re-plan") {
			t.Fatalf("error should require re-plan: %q", res.Error)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("plan-missing-expected-file-reseal", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		n11B8Write(t, root, "same2.txt", "same2")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same", "same2.txt": "same2"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		if plan.Skipped != 2 {
			t.Fatalf("plan.Skipped = %d, want 2", plan.Skipped)
		}
		missing := *plan
		missing.Items = nil
		for _, it := range plan.Items {
			if it.Action != syncActionKeep || it.Path != "same2.txt" {
				missing.Items = append(missing.Items, it)
			}
		}
		missing.Skipped = 1
		missing.PlanSHA256 = missing.digest()
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: &missing})
		if code == exitOK || res.OK {
			t.Fatalf("plan missing a retained file must not delete: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustExist(t, extra, true)
		if !strings.Contains(n11B8ErrorText(res), "cover") && !strings.Contains(n11B8ErrorText(res), "re-plan") {
			t.Fatalf("error should explain incomplete plan coverage: %q", res.Error)
		}
	})

	t.Run("skipped-file-changed-after-plan", func(t *testing.T) {
		root := t.TempDir()
		keep := n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		if err := os.WriteFile(keep, []byte("evil"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("changed skipped file must abort deletions: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if fetchCalls != 2 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustContent(t, keep, "evil")
		n1MustExist(t, extra, true)
	})

	t.Run("downloaded-file-modified-after-download", func(t *testing.T) {
		root := t.TempDir()
		keep := n11B8Write(t, root, "keep.txt", "old")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				if fetchCalls == 2 {
					if err := os.WriteFile(keep, []byte("REMOTE-NEW"), 0o644); err != nil {
						return nil, err
					}
				}
				return n1RemoteEntries(map[string]string{"keep.txt": "remote-new"}), nil
			},
			n1FakeDownloader(root, map[string]string{"keep.txt": "remote-new"}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("modified downloaded file must abort deletions: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if res.Files != 1 {
			t.Fatalf("res.Files = %d, want 1", res.Files)
		}
		if fetchCalls != 2 || downloadCalls != 1 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/1/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustContent(t, keep, "REMOTE-NEW")
		n1MustExist(t, extra, true)
	})

	t.Run("remote-recheck-manifest-adds-file-refuses", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				if fetchCalls == 2 {
					return n1RemoteEntries(map[string]string{"keep.txt": "same", "added.txt": "added"}), nil
				}
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("added remote file must abort deletions: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if removeCalls != 0 || downloadCalls != 0 || fetchCalls != 2 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 2/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("approval-after-node-change", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-2", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("plan bound to another agent must be refused: code=%d res=%+v", code, res)
		}
		if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 1/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		if !strings.Contains(n11B8ErrorText(res), "agent") {
			t.Fatalf("error should explain agent binding: %q", res.Error)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("approval-after-target-switch-epoch", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		c.setCurrentAgent("agent-1") // establish the initial target epoch (0 -> 1) before planning
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		// Switch away and back to the same final name: the epoch advances
		// 1 -> 2 -> 3, so the plan bound to epoch 1 is invalid even though the
		// current target is agent-1 again.
		c.setCurrentAgent("agent-2")
		c.setCurrentAgent("agent-1")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("target switch after plan must abort deletions: code=%d res=%+v", code, res)
		}
		if downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls download=%d remove=%d, want 0/0", downloadCalls, removeCalls)
		}
		if fetchCalls != 1 {
			t.Fatalf("fetch calls after rejected binding = %d, want 1 (no recheck before binding check)", fetchCalls)
		}
		if !strings.Contains(n11B8ErrorText(res), "re-plan") || !strings.Contains(n11B8ErrorText(res), "target") && !strings.Contains(n11B8ErrorText(res), "epoch") {
			t.Fatalf("error should explain target epoch invalidation and re-plan: %q / %v", res.Error, res.Errors)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("approval-after-connection-instance-replaced", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c1 := n1SyncCtl()
		plan := n11B8Plan(t, c1, root, "C:\\remote\\tree")
		c2 := n1SyncCtl()
		res, code := c2.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("plan bound to another connection generation must be refused: code=%d res=%+v", code, res)
		}
		if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 1/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "connection") || !strings.Contains(txt, "re-plan") {
			t.Fatalf("error should explain connection generation invalidation and re-plan: %q / %v", res.Error, res.Errors)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("approval-after-connection-generation-replaced-same-ctl", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		c.doneCh = make(chan struct{}) // reconnect generation replaced on the same ctl object
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("replaced connection generation must abort deletions: code=%d res=%+v", code, res)
		}
		if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 1/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "connection") || !strings.Contains(txt, "re-plan") {
			t.Fatalf("error should explain connection generation invalidation: %q / %v", res.Error, res.Errors)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("approval-digest-tampered", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		tampered := *plan
		tampered.PlanSHA256 = "deadbeef"
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: &tampered})
		if code == exitOK || res.OK {
			t.Fatalf("tampered approved digest must be refused: code=%d res=%+v", code, res)
		}
		if fetchCalls != 1 || downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 1/0/0", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustExist(t, extra, true)
	})

	t.Run("binding-target-epoch-changed-during-downloads-barrier-zero-removes", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "old")
		extra := n11B8Write(t, root, "extra.txt", "extra")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		c := n1SyncCtl()
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "remote-new"}), nil
			},
			func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int) {
				downloadCalls++
				if err := os.WriteFile(local, []byte("remote-new"), 0o644); err != nil {
					return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: err.Error()}, exitFailed
				}
				// A target switch happens after the download returned and before
				// the first-delete barrier: the barrier must reject with 0 removes.
				c.setCurrentAgent("agent-1")
				sum := n1SHA("remote-new")
				return &fileOut{Agent: agentID, Remote: remote, Local: local, OK: true, Size: int64(len("remote-new")), SHA256: sum}, exitOK
			},
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("target epoch change after download must abort deletions: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 1, 0, 0, 1)
		if res.Files != 1 {
			t.Fatalf("res.Files = %d, want 1 (download completed before the barrier)", res.Files)
		}
		if fetchCalls != 1 || downloadCalls != 1 || removeCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d remove=%d, want 1/1/0 (barrier rejects before recheck/remove)", fetchCalls, downloadCalls, removeCalls)
		}
		n1MustContent(t, filepath.Join(root, "keep.txt"), "remote-new")
		n1MustExist(t, extra, true)
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "binding") || !strings.Contains(txt, "re-plan") {
			t.Fatalf("barrier error should explain binding invalidation + re-plan: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("binding-connection-generation-changed-in-delete-loop-stops", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra1 := n11B8Write(t, root, "extra1.txt", "e1")
		extra2 := n11B8Write(t, root, "extra2.txt", "e2")
		extra3 := n11B8Write(t, root, "extra3.txt", "e3")
		fetchCalls, downloadCalls := 0, 0
		removed := map[string]int{}
		c := n1SyncCtl()
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error {
				base := filepath.Base(p)
				removed[base]++
				err := os.Remove(p)
				if base == "extra1.txt" {
					// Replace the connection generation after the first delete but
					// leave the new doneCh open: the per-remove binding check (not
					// the cancellation check) must stop the loop with 0 more removes.
					c.doneCh = make(chan struct{})
				}
				return err
			},
			nil,
		)
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("connection generation replacement in delete loop must stop: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 3, 1, 0, 2)
		if res.DeleteStoppedAt != "extra2.txt" {
			t.Fatalf("DeleteStoppedAt = %q, want extra2.txt", res.DeleteStoppedAt)
		}
		if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 0 || removed["extra3.txt"] != 0 {
			t.Fatalf("binding invalidation must stop later removes: %v", removed)
		}
		if fetchCalls != 2 || downloadCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d, want 2/0", fetchCalls, downloadCalls)
		}
		n1MustExist(t, extra1, false)
		n1MustContent(t, extra2, "e2")
		n1MustContent(t, extra3, "e3")
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "binding") || !strings.Contains(txt, "re-plan") {
			t.Fatalf("loop error should explain binding invalidation + re-plan: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("second-delete-fails-stops-loop-and-explicit-rerun", func(t *testing.T) {
		root := t.TempDir()
		keep := n11B8Write(t, root, "keep.txt", "same")
		extra1 := n11B8Write(t, root, "extra1.txt", "e1")
		extra2 := n11B8Write(t, root, "extra2.txt", "e2")
		extra3 := n11B8Write(t, root, "extra3.txt", "e3")
		fetchCalls, downloadCalls := 0, 0
		removed := map[string]int{}
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error {
				base := filepath.Base(p)
				removed[base]++
				if base == "extra2.txt" {
					return errors.New("injected second delete failure")
				}
				return os.Remove(p)
			},
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		if got := countPlanAction(plan.Items, syncActionDelete); got != 3 {
			t.Fatalf("plan delete items = %d, want 3", got)
		}
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("second delete failure must fail the sync: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 3, 1, 1, 1)
		if res.DeleteStoppedAt != "extra2.txt" {
			t.Fatalf("DeleteStoppedAt = %q, want extra2.txt", res.DeleteStoppedAt)
		}
		if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 1 || removed["extra3.txt"] != 0 {
			t.Fatalf("first failure must stop later deletions (each attempted at most once): %v", removed)
		}
		if fetchCalls != 2 || downloadCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d, want 2/0", fetchCalls, downloadCalls)
		}
		n1MustExist(t, extra1, false)
		n1MustContent(t, extra2, "e2")
		n1MustContent(t, extra3, "e3")
		n1MustContent(t, keep, "same")
		if !strings.Contains(strings.Join(res.Errors, ";"), "extra2.txt") {
			t.Fatalf("errors should name the failed item: %v", res.Errors)
		}
		for _, want := range []string{"planned=3", "deleted=1", "failed=1", "notDone=1", "no automatic retry"} {
			if !strings.Contains(res.Error, want) {
				t.Fatalf("summary %q missing %q", res.Error, want)
			}
		}

		// Explicit second invocation of the same approved plan: no automatic retry
		// happened in run 1, and run 2 stops at the same failed item. extra1 is
		// already absent (not attempted), extra3 still must not be touched.
		res2, code2 := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code2 == exitOK || res2.OK {
			t.Fatalf("explicit rerun must still report failure: code=%d res=%+v", code2, res2)
		}
		n11B8DeleteCounts(t, res2, 3, 0, 1, 2)
		if res2.DeleteStoppedAt != "extra2.txt" {
			t.Fatalf("rerun DeleteStoppedAt = %q, want extra2.txt", res2.DeleteStoppedAt)
		}
		if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 2 || removed["extra3.txt"] != 0 {
			t.Fatalf("explicit rerun calls = %v, want extra1=1 extra2=2 extra3=0", removed)
		}
		if fetchCalls != 3 {
			t.Fatalf("fetch calls after explicit rerun = %d, want 3", fetchCalls)
		}
		n1MustContent(t, extra2, "e2")
		n1MustContent(t, extra3, "e3")
		n1MustContent(t, keep, "same")
	})

	t.Run("cancel-after-first-delete-stops-loop", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra1 := n11B8Write(t, root, "extra1.txt", "e1")
		extra2 := n11B8Write(t, root, "extra2.txt", "e2")
		extra3 := n11B8Write(t, root, "extra3.txt", "e3")
		fetchCalls, downloadCalls := 0, 0
		removed := map[string]int{}
		c := n1SyncCtl()
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error {
				base := filepath.Base(p)
				removed[base]++
				err := os.Remove(p)
				if base == "extra1.txt" {
					c.notifyWriteFailure(nil) // connection generation cancelled after first delete
				}
				return err
			},
			nil,
		)
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("cancellation after first delete must be reported: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 3, 1, 0, 2)
		if res.DeleteStoppedAt != "extra2.txt" {
			t.Fatalf("DeleteStoppedAt = %q, want extra2.txt", res.DeleteStoppedAt)
		}
		if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 0 || removed["extra3.txt"] != 0 {
			t.Fatalf("cancel must stop later deletions: %v", removed)
		}
		if fetchCalls != 2 || downloadCalls != 0 {
			t.Fatalf("calls fetch=%d download=%d, want 2/0", fetchCalls, downloadCalls)
		}
		n1MustExist(t, extra1, false)
		n1MustContent(t, extra2, "e2")
		n1MustContent(t, extra3, "e3")
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "cancel") && !strings.Contains(txt, "closed") {
			t.Fatalf("error should explain cancellation: %q / %v", res.Error, res.Errors)
		}
		for _, want := range []string{"planned=3", "deleted=1", "failed=0", "notDone=2", "no automatic retry"} {
			if !strings.Contains(res.Error, want) {
				t.Fatalf("summary %q missing %q", res.Error, want)
			}
		}
	})

	t.Run("cancel-before-first-delete-zero-removes", func(t *testing.T) {
		root := t.TempDir()
		n11B8Write(t, root, "keep.txt", "same")
		extra1 := n11B8Write(t, root, "extra1.txt", "e1")
		extra2 := n11B8Write(t, root, "extra2.txt", "e2")
		extra3 := n11B8Write(t, root, "extra3.txt", "e3")
		fetchCalls, downloadCalls, removeCalls := 0, 0, 0
		c := n1SyncCtl()
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same"}), nil
			},
			n1FakeDownloader(root, map[string]string{}, nil, &downloadCalls),
			func(p string) error { removeCalls++; return os.Remove(p) },
			nil,
		)
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		c.notifyWriteFailure(nil) // connection generation closed before execution/delete loop
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code == exitOK || res.OK {
			t.Fatalf("closed connection generation must not delete: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 3, 0, 0, 3)
		if downloadCalls != 0 || removeCalls != 0 {
			t.Fatalf("calls download=%d remove=%d, want 0/0", downloadCalls, removeCalls)
		}
		n1MustContent(t, extra1, "e1")
		n1MustContent(t, extra2, "e2")
		n1MustContent(t, extra3, "e3")
		txt := n11B8ErrorText(res)
		if !strings.Contains(txt, "cancel") && !strings.Contains(txt, "closed") && !strings.Contains(txt, "connection") {
			t.Fatalf("error should explain closed connection/cancellation: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("positive-path-local-unplanned-new-files-preserved", func(t *testing.T) {
		root := t.TempDir()
		keep := n11B8Write(t, root, "keep.txt", "same")
		old := n11B8Write(t, root, "old.txt", "old")
		extra1 := n11B8Write(t, root, "extra1.txt", "e1")
		extra2 := n11B8Write(t, root, "extra2.txt", "e2")
		fetchCalls, downloadCalls := 0, 0
		removed := map[string]int{}
		n1InstallSyncHooks(t,
			func(agentID, remoteDir string) ([]manifestEntry, error) {
				fetchCalls++
				return n1RemoteEntries(map[string]string{"keep.txt": "same", "old.txt": "remote-old"}), nil
			},
			n1FakeDownloader(root, map[string]string{"old.txt": "remote-old"}, nil, &downloadCalls),
			func(p string) error {
				removed[filepath.Base(p)]++
				return os.Remove(p)
			},
			nil,
		)
		c := n1SyncCtl()
		plan := n11B8Plan(t, c, root, "C:\\remote\\tree")
		if plan.Skipped != 1 || countPlanAction(plan.Items, syncActionKeep) != 1 || countPlanAction(plan.Items, syncActionDownload) != 1 || countPlanAction(plan.Items, syncActionDelete) != 2 {
			t.Fatalf("unexpected plan: skipped=%d items=%+v", plan.Skipped, plan.Items)
		}
		newFile := n11B8Write(t, root, "newfile.txt", "new")
		newNested := n11B8Write(t, root, "newdir/new2.txt", "new2")
		res, code := c.getTree("agent-1", "C:\\remote\\tree", root, 0, 2*time.Second, xferOpts{Sync: true, Delete: true, DeletePlan: plan})
		if code != exitOK || !res.OK {
			t.Fatalf("healthy approved plan must succeed: code=%d res=%+v", code, res)
		}
		n11B8DeleteCounts(t, res, 2, 2, 0, 0)
		if res.Files != 1 || res.Skipped != 1 || fetchCalls != 2 || downloadCalls != 1 {
			t.Fatalf("res/calls wrong: files=%d skipped=%d fetch=%d download=%d", res.Files, res.Skipped, fetchCalls, downloadCalls)
		}
		if removed["extra1.txt"] != 1 || removed["extra2.txt"] != 1 || len(removed) != 2 {
			t.Fatalf("only planned deletes may be attempted: %v", removed)
		}
		n1MustContent(t, keep, "same")
		n1MustContent(t, old, "remote-old")
		n1MustExist(t, extra1, false)
		n1MustExist(t, extra2, false)
		n1MustContent(t, newFile, "new")
		n1MustContent(t, newNested, "new2")
	})
}

type n11InfoFailDirEntry struct{ name string }

func (e n11InfoFailDirEntry) Name() string      { return e.name }
func (e n11InfoFailDirEntry) IsDir() bool       { return false }
func (e n11InfoFailDirEntry) Type() fs.FileMode { return 0 }
func (e n11InfoFailDirEntry) Info() (fs.FileInfo, error) {
	return nil, errors.New("injected info failure")
}

type n11NonRegularFileInfo struct{}

func (n11NonRegularFileInfo) Name() string       { return "fifo" }
func (n11NonRegularFileInfo) Size() int64        { return 0 }
func (n11NonRegularFileInfo) Mode() fs.FileMode  { return fs.ModeNamedPipe }
func (n11NonRegularFileInfo) ModTime() time.Time { return time.Unix(1700000000, 0) }
func (n11NonRegularFileInfo) IsDir() bool        { return false }
func (n11NonRegularFileInfo) Sys() any           { return nil }

type n11NonRegularDirEntry struct{ name string }

func (e n11NonRegularDirEntry) Name() string      { return e.name }
func (e n11NonRegularDirEntry) IsDir() bool       { return false }
func (e n11NonRegularDirEntry) Type() fs.FileMode { return fs.ModeNamedPipe }
func (e n11NonRegularDirEntry) Info() (fs.FileInfo, error) {
	return n11NonRegularFileInfo{}, nil
}

// TestN11PutTreeWalkErrorPropagation proves recursive put never treats a
// partial walk / metadata failure as a full success: the tree must fail before
// dispatching any remote write.
func TestN11PutTreeWalkErrorPropagation(t *testing.T) {
	newTree := func(t *testing.T) (*n11TestHub, *ctl, string, *atomic.Int32) {
		t.Helper()
		saveRecursivePutHooks(t)
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		var wssCalls atomic.Int32
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			return n1AbsentSnapshot()
		}
		putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected P2P with --relay")
		}
		putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
			return p2pRes{}, errors.New("unexpected P2P with --relay")
		}
		putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
			wssCalls.Add(1)
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
			return res, exitOK
		}
		return h, h.Ctl, dir, &wssCalls
	}

	t.Run("walk-returned-error", func(t *testing.T) {
		h, c, dir, wssCalls := newTree(t)
		old := putTreeWalkDir
		putTreeWalkDir = func(root string, fn fs.WalkDirFunc) error { return errors.New("injected walk failure") }
		t.Cleanup(func() { putTreeWalkDir = old })
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("walk error must fail the tree, got code=%d res=%+v", code, res)
		}
		if !strings.Contains(n11B8ErrorText(res), "injected walk failure") {
			t.Fatalf("walk error not propagated: error=%q errors=%v", res.Error, res.Errors)
		}
		if wssCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("walk error must abort before any remote dispatch: wss=%d frames=%d", wssCalls.Load(), h.Total())
		}
	})

	t.Run("info-error", func(t *testing.T) {
		h, c, dir, wssCalls := newTree(t)
		old := putTreeWalkDir
		putTreeWalkDir = func(root string, fn fs.WalkDirFunc) error {
			return fn(filepath.Join(root, "bad.txt"), n11InfoFailDirEntry{name: "bad.txt"}, nil)
		}
		t.Cleanup(func() { putTreeWalkDir = old })
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("DirEntry.Info error must fail the tree, got code=%d res=%+v", code, res)
		}
		if !strings.Contains(n11B8ErrorText(res), "injected info failure") {
			t.Fatalf("info error not propagated: error=%q errors=%v", res.Error, res.Errors)
		}
		if wssCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("info error must abort before any remote dispatch: wss=%d frames=%d", wssCalls.Load(), h.Total())
		}
	})

	t.Run("mid-walk-error-aborts-collected-files", func(t *testing.T) {
		h, c, dir, wssCalls := newTree(t)
		old := putTreeWalkDir
		putTreeWalkDir = func(root string, fn fs.WalkDirFunc) error {
			entries, err := os.ReadDir(root)
			if err != nil {
				return err
			}
			for _, de := range entries {
				if de.Name() == "a.txt" {
					if err := fn(filepath.Join(root, de.Name()), de, nil); err != nil {
						return err
					}
				}
			}
			return errors.New("injected mid-walk failure")
		}
		t.Cleanup(func() { putTreeWalkDir = old })
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("mid-walk error must fail the tree instead of uploading a subset: code=%d res=%+v", code, res)
		}
		if !strings.Contains(n11B8ErrorText(res), "injected mid-walk failure") {
			t.Fatalf("mid-walk error not propagated: error=%q errors=%v", res.Error, res.Errors)
		}
		if wssCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("mid-walk error must abort before dispatching collected files: wss=%d frames=%d", wssCalls.Load(), h.Total())
		}
	})

	t.Run("non-directory-local-root", func(t *testing.T) {
		h, c, dir, wssCalls := newTree(t)
		file := n11B8Write(t, dir, "notdir.txt", "x")
		res, code := c.putTree("node1", file, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("non-directory local root must fail: code=%d res=%+v", code, res)
		}
		if !strings.Contains(strings.ToLower(n11B8ErrorText(res)), "not a local directory") && !strings.Contains(strings.ToLower(n11B8ErrorText(res)), "directory") {
			t.Fatalf("error should explain non-directory local root: %q", res.Error)
		}
		if wssCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("non-directory root must not dispatch: wss=%d frames=%d", wssCalls.Load(), h.Total())
		}
	})

	t.Run("non-regular-entry-refused", func(t *testing.T) {
		h, c, dir, wssCalls := newTree(t)
		old := putTreeWalkDir
		putTreeWalkDir = func(root string, fn fs.WalkDirFunc) error {
			return fn(filepath.Join(root, "fifo"), n11NonRegularDirEntry{name: "fifo"}, nil)
		}
		t.Cleanup(func() { putTreeWalkDir = old })
		res, code := c.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("non-regular entry must fail the tree: code=%d res=%+v", code, res)
		}
		if !strings.Contains(n11B8ErrorText(res), "not a regular file") {
			t.Fatalf("non-regular entry error not propagated: %q / %v", res.Error, res.Errors)
		}
		if wssCalls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("non-regular entry must abort before any remote dispatch: wss=%d frames=%d", wssCalls.Load(), h.Total())
		}
	})
}

// TestN11TarGetPartialCommitReporting injects a failure on the second file
// rename of a tar commit (after the whole archive was validated and staged).
// The tree result must not claim OK, must not be nil, and must accurately report
// the first committed file/bytes plus the failed and not-attempted counts.
func TestN11TarGetPartialCommitReporting(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	a := n11B8Write(t, dest, "a.txt", "old-a")
	b := n11B8Write(t, dest, "b.txt", "old-b")
	c := n11B8Write(t, dest, "c.txt", "old-c")
	wireDir := n1IsolateTarWireTemp(t)
	wire := n1TarBytes(t, map[string]string{
		"a.txt": "new-a",
		"b.txt": "new-b",
		"c.txt": "new-c",
	})
	oldRename := tarRenameFile
	renameCalls := 0
	tarRenameFile = func(from, to string) error {
		renameCalls++
		if renameCalls == 2 {
			return errors.New("injected second tar rename failure")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { tarRenameFile = oldRename })

	out, err, code := n1RunTar(t, dest, false, 2*time.Second, nil, n1TarMsgs(n1TarID, wire)...)
	if err == nil || code == exitOK {
		t.Fatalf("second-file commit failure must fail: err=%v code=%d", err, code)
	}
	if out == nil {
		t.Fatalf("partial tar commit must return a non-nil partial result (err=%v)", err)
	}
	if out.OK {
		t.Fatalf("partial tar commit must not report OK: %+v", out)
	}
	if out.Files != 1 || out.Bytes != int64(len("new-a")) {
		t.Fatalf("partial tar counts files=%d bytes=%d, want 1/%d", out.Files, out.Bytes, len("new-a"))
	}
	if out.TreePlanned != 3 || out.TreeFailed != 1 || out.TreeNotDone != 1 {
		t.Fatalf("partial tar tree counts = planned %d failed %d notDone %d, want 3/1/1", out.TreePlanned, out.TreeFailed, out.TreeNotDone)
	}
	if renameCalls != 2 {
		t.Fatalf("commits after first failure must stop: rename calls=%d, want 2", renameCalls)
	}
	n1MustContent(t, a, "new-a")
	n1MustContent(t, b, "old-b")
	n1MustContent(t, c, "old-c")
	if got := strings.ToLower(out.Error + "; " + strings.Join(out.Errors, "; ")); !strings.Contains(got, "injected second tar rename failure") {
		t.Fatalf("partial tar result must carry the commit error: %q / %v", out.Error, out.Errors)
	}
	parentEntries, rerr := os.ReadDir(parent)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(parentEntries) != 1 || parentEntries[0].Name() != "dest" {
		t.Fatalf("tar staging not cleaned from target parent: %v", parentEntries)
	}
	if left, _ := os.ReadDir(wireDir); len(left) != 0 {
		t.Fatalf("tar wire temp not cleaned: %v", left)
	}
}

// n11B8PutHooks installs WSS-only put hooks (snapshot absent, no P2P) and counts
// putWSSHook calls. hook == nil means every file succeeds.
func n11B8PutHooks(t *testing.T, hook func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, res *fileOut) (*fileOut, int)) *atomic.Int32 {
	t.Helper()
	saveRecursivePutHooks(t)
	var calls atomic.Int32
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		return n1AbsentSnapshot()
	}
	putP2PFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		return p2pRes{}, errors.New("unexpected P2P with --relay")
	}
	putP2PPolicyFileHook = func(c *ctl, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
		return p2pRes{}, errors.New("unexpected P2P with --relay")
	}
	putWSSHook = func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
		calls.Add(1)
		if hook != nil {
			return hook(c, agentID, localPath, remote, fileSize, sum, res)
		}
		res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
		return res, exitOK
	}
	return &calls
}

func TestN11PutTreeCounts(t *testing.T) {
	t.Run("partial-failure-counts", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		n11B8Write(t, dir, "c.txt", "ccc")
		calls := n11B8PutHooks(t, func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, res *fileOut) (*fileOut, int) {
			if filepath.Base(localPath) == "b.txt" {
				res.Error = "injected put failure"
				return res, exitFailed
			}
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
			return res, exitOK
		})
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code != exitFailed || res.OK {
			t.Fatalf("partial putTree must fail: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 3 || res.TreeFailed != 1 || res.TreeNotDone != 0 || res.Files != 2 || res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 3/2/1/0/false",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if calls.Load() != 3 {
			t.Fatalf("putWSSHook calls = %d, want 3 (two successes + one failure attempt)", calls.Load())
		}
		if got := n11B8ErrorText(res); !strings.Contains(got, "b.txt") || !strings.Contains(got, "injected put failure") {
			t.Fatalf("errors should aggregate the failed file: %q / %v", res.Error, res.Errors)
		}
		for _, want := range []string{"tree put incomplete", "planned=3", "completed=2", "failed=1", "notDone=0", "no automatic retry"} {
			if !strings.Contains(res.Error, want) {
				t.Fatalf("summary %q missing %q", res.Error, want)
			}
		}
	})

	t.Run("cancel-before-dispatch-counts", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		n11B8Write(t, dir, "c.txt", "ccc")
		calls := n11B8PutHooks(t, nil)
		h.Disconnect()
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code == exitOK || res.OK {
			t.Fatalf("cancelled putTree must fail: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 3 || res.TreeFailed != 0 || res.TreeNotDone != 3 || res.Files != 0 || !res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 3/0/0/3/true",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if calls.Load() != 0 || h.Total() != 0 {
			t.Fatalf("cancelled tree must dispatch nothing: wss=%d frames=%d", calls.Load(), h.Total())
		}
		if !strings.Contains(res.Error, "planned=3 completed=0 failed=0 notDone=3") {
			t.Fatalf("summary should report notDone=3: %q", res.Error)
		}
		if !strings.Contains(n11B8ErrorText(res), "cancel") {
			t.Fatalf("errors should explain cancellation: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("cancel-after-first-upload-counts-rest-notdone", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		n11B8Write(t, dir, "c.txt", "ccc")
		calls := n11B8PutHooks(t, func(c *ctl, agentID, localPath, remote string, fileSize int64, sum string, res *fileOut) (*fileOut, int) {
			res.OK, res.Mode, res.Result, res.Size, res.SHA256 = true, "wss-relay", putResultCommitted, fileSize, sum
			h.Disconnect() // cancel after the first upload returns success
			return res, exitOK
		})
		res, code := h.Ctl.putTree("node1", dir, "remote/tree", 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code == exitOK || res.OK {
			t.Fatalf("cancelled putTree must fail: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 3 || res.TreeFailed != 0 || res.TreeNotDone != 2 || res.Files != 1 || !res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 3/1/0/2/true",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if calls.Load() != 1 {
			t.Fatalf("putWSSHook calls after cancel = %d, want 1", calls.Load())
		}
		if !strings.Contains(res.Error, "planned=3 completed=1 failed=0 notDone=2") {
			t.Fatalf("summary should report completed=1 notDone=2: %q", res.Error)
		}
	})
}

func n11B8OverrideListing(t *testing.T, entries ...jEntry) {
	t.Helper()
	old := getTreeListDir
	getTreeListDir = func(c *ctl, agentID, remoteDir string, timeout time.Duration) (*lsOut, int) {
		return &lsOut{OK: true, Complete: true, manifestState: "complete", Entries: entries}, exitOK
	}
	t.Cleanup(func() { getTreeListDir = old })
}

func TestN11GetTreeCountsAndErrors(t *testing.T) {
	t.Run("local-root-is-file", func(t *testing.T) {
		dir := t.TempDir()
		file := n11B8Write(t, dir, "notdir.txt", "x")
		c := n1SyncCtl()
		res, code := c.getTree("agent-1", "remote/tree", file, 0, time.Second, xferOpts{})
		if code == exitOK || res.OK {
			t.Fatalf("non-directory local root must fail: code=%d res=%+v", code, res)
		}
		if got := n11B8ErrorText(res); !strings.Contains(got, "not a directory") {
			t.Fatalf("error should explain non-directory local root: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("invalid-remote-listing", func(t *testing.T) {
		root := t.TempDir()
		n11B8OverrideListing(t, jEntry{Name: "../evil.txt", Size: 3})
		c := n1SyncCtl()
		res, code := c.getTree("agent-1", "remote/tree", root, 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code == exitOK || res.OK {
			t.Fatalf("invalid listing must fail: code=%d res=%+v", code, res)
		}
		if got := n11B8ErrorText(res); !strings.Contains(got, "invalid remote listing") {
			t.Fatalf("listing error not aggregated: %q / %v", res.Error, res.Errors)
		}
	})

	t.Run("preflight-failure-counts", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "bad.txt"), 0o755); err != nil {
			t.Fatal(err)
		}
		faults := n11InstallDiskFaults(t, n11DiskFaultCfg{})
		n11B8OverrideListing(t, jEntry{Name: "bad.txt", Size: 3, MTime: 1})
		c := n1SyncCtl()
		res, code := c.getTree("agent-1", "remote/tree", root, 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
		if code != exitFailed || res.OK {
			t.Fatalf("preflight conflict must fail the tree: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 1 || res.TreeFailed != 1 || res.TreeNotDone != 0 || res.Files != 0 || res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 1/0/1/0/false",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if faults.Calls().Create != 0 || faults.Calls().Write != 0 {
			t.Fatalf("preflight conflict must not start a download: %+v", faults.Calls())
		}
		if got := n11B8ErrorText(res); !strings.Contains(got, "bad.txt") || !strings.Contains(got, "directory") {
			t.Fatalf("errors should name the preflight failure: %q / %v", res.Error, res.Errors)
		}
		for _, want := range []string{"tree get incomplete", "planned=1", "completed=0", "failed=1", "notDone=0"} {
			if !strings.Contains(res.Error, want) {
				t.Fatalf("summary %q missing %q", res.Error, want)
			}
		}
	})

	t.Run("send-failures-counted-as-failed", func(t *testing.T) {
		root := t.TempDir()
		faults := n11InstallDiskFaults(t, n11DiskFaultCfg{})
		n11B8OverrideListing(t,
			jEntry{Name: "a.txt", Size: 1, MTime: 1},
			jEntry{Name: "b.txt", Size: 1, MTime: 1},
		)
		c := n1SyncCtl()
		res, code := c.getTree("agent-1", "remote/tree", root, 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code != exitFailed || res.OK {
			t.Fatalf("unsendable downloads must fail the tree: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 2 || res.TreeFailed != 2 || res.TreeNotDone != 0 || res.Files != 0 || res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 2/0/2/0/false",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if calls := faults.Calls(); calls.Write != 0 || calls.Rename != 0 {
			t.Fatalf("send failure must not write or commit: %+v", calls)
		}
		if !strings.Contains(res.Error, "planned=2 completed=0 failed=2 notDone=0") {
			t.Fatalf("summary should report failed=2: %q", res.Error)
		}
	})

	t.Run("cancel-before-dispatch-counts", func(t *testing.T) {
		root := t.TempDir()
		faults := n11InstallDiskFaults(t, n11DiskFaultCfg{})
		n11B8OverrideListing(t,
			jEntry{Name: "a.txt", Size: 1, MTime: 1},
			jEntry{Name: "b.txt", Size: 1, MTime: 1},
			jEntry{Name: "c.txt", Size: 1, MTime: 1},
		)
		c := n1SyncCtl()
		c.notifyWriteFailure(nil) // connection closed before dispatch
		res, code := c.getTree("agent-1", "remote/tree", root, 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}, Parallel: 1})
		if code == exitOK || res.OK {
			t.Fatalf("cancelled getTree must fail: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 3 || res.TreeFailed != 0 || res.TreeNotDone != 3 || res.Files != 0 || !res.Cancelled {
			t.Fatalf("tree counts planned=%d completed=%d failed=%d notDone=%d cancelled=%v, want 3/0/0/3/true",
				res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone, res.Cancelled)
		}
		if faults.Calls().Create != 0 || faults.Calls().Write != 0 {
			t.Fatalf("cancelled tree must not start a download: %+v", faults.Calls())
		}
		if !strings.Contains(res.Error, "planned=3 completed=0 failed=0 notDone=3") {
			t.Fatalf("summary should report notDone=3: %q", res.Error)
		}
		if !strings.Contains(n11B8ErrorText(res), "cancel") {
			t.Fatalf("errors should explain cancellation: %q / %v", res.Error, res.Errors)
		}
	})
}

type n11B8TarResult struct {
	res  *treeOut
	code int
}

func n11B8WaitTarResult(t *testing.T, ch <-chan n11B8TarResult) n11B8TarResult {
	t.Helper()
	select {
	case r := <-ch:
		if r.res == nil {
			t.Fatal("tar result is nil")
		}
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("tar operation did not return")
		return n11B8TarResult{}
	}
}

// n11B8ReadTarUpload consumes the chunk frames and the final fend request of a
// tarPut driven over the scripted hub, returning the assembled wire bytes.
func n11B8ReadTarUpload(t *testing.T, h *n11TestHub) []byte {
	t.Helper()
	var wire []byte
	for {
		m := h.Next(t, "tar fchunk or fend request")
		switch m.T {
		case "fchunk":
			b, derr := base64.StdEncoding.DecodeString(m.D)
			if derr != nil {
				t.Fatalf("bad tar chunk: %v", derr)
			}
			wire = append(wire, b...)
		case "fend":
			return wire
		default:
			t.Fatalf("unexpected tar upload frame: %+v", m)
		}
	}
}

func TestN11TarPutCountsAndErrorAggregation(t *testing.T) {
	t.Run("success-counts", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		ch := make(chan n11B8TarResult, 1)
		go func() {
			res, code := h.Ctl.tarPut("agent-1", dir, "remote/dir", xferOpts{}, 5*time.Second)
			ch <- n11B8TarResult{res: res, code: code}
		}()
		req := h.Next(t, "tarput request")
		if req.T != "tarput" || req.ID == "" {
			t.Fatalf("unexpected tarput request: %+v", req)
		}
		h.Route(wa.Msg{T: "fack", ID: req.ID, OK: true})
		wire := n11B8ReadTarUpload(t, h)
		h.Route(wa.Msg{T: "fend", ID: req.ID, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)})
		r := n11B8WaitTarResult(t, ch)
		if r.code != exitOK || !r.res.OK {
			t.Fatalf("tarPut success failed: code=%d res=%+v", r.code, r.res)
		}
		if r.res.TreePlanned != 2 || r.res.TreeFailed != 0 || r.res.TreeNotDone != 0 || r.res.Files != 2 || r.res.Bytes != 6 {
			t.Fatalf("tarPut counts planned=%d completed=%d bytes=%d failed=%d notDone=%d", r.res.TreePlanned, r.res.Files, r.res.Bytes, r.res.TreeFailed, r.res.TreeNotDone)
		}
		if len(r.res.Errors) != 0 {
			t.Fatalf("successful tarPut has errors: %v", r.res.Errors)
		}
	})

	t.Run("remote-fack-error-counts-all-notdone", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		ch := make(chan n11B8TarResult, 1)
		go func() {
			res, code := h.Ctl.tarPut("agent-1", dir, "remote/dir", xferOpts{}, 5*time.Second)
			ch <- n11B8TarResult{res: res, code: code}
		}()
		req := h.Next(t, "tarput request")
		h.Route(wa.Msg{T: "err", ID: req.ID, Msg: "injected tarput rejected"})
		r := n11B8WaitTarResult(t, ch)
		if r.code == exitOK || r.res.OK {
			t.Fatalf("rejected tarput must fail: code=%d res=%+v", r.code, r.res)
		}
		if r.res.TreePlanned != 2 || r.res.TreeFailed != 0 || r.res.TreeNotDone != 2 || r.res.Files != 0 {
			t.Fatalf("tarPut counts planned=%d completed=%d failed=%d notDone=%d, want 2/0/0/2", r.res.TreePlanned, r.res.Files, r.res.TreeFailed, r.res.TreeNotDone)
		}
		if got := n11B8ErrorText(r.res); !strings.Contains(got, "injected tarput rejected") {
			t.Fatalf("remote error not aggregated: %q / %v", r.res.Error, r.res.Errors)
		}
		if h.Count("fchunk") != 0 || h.Count("fend") != 0 {
			t.Fatalf("rejected tarput must not send payload: fchunk=%d fend=%d", h.Count("fchunk"), h.Count("fend"))
		}
	})

	t.Run("post-fend-remote-error-reports-partial-unknown", func(t *testing.T) {
		h := newN11TestHub(t)
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		ch := make(chan n11B8TarResult, 1)
		go func() {
			res, code := h.Ctl.tarPut("agent-1", dir, "remote/dir", xferOpts{}, 5*time.Second)
			ch <- n11B8TarResult{res: res, code: code}
		}()
		req := h.Next(t, "tarput request")
		h.Route(wa.Msg{T: "fack", ID: req.ID, OK: true})
		wire := n11B8ReadTarUpload(t, h)
		if len(wire) == 0 {
			t.Fatal("no tar payload sent")
		}
		h.Route(wa.Msg{T: "err", ID: req.ID, Msg: "injected remote partial commit failure"})
		r := n11B8WaitTarResult(t, ch)
		if r.code == exitOK || r.res.OK {
			t.Fatalf("remote post-fend error must not report success: code=%d res=%+v", r.code, r.res)
		}
		if r.res.Files != 0 || r.res.TreeNotDone != 0 || r.res.TreeFailed != 0 || r.res.TreePlanned != 2 {
			t.Fatalf("unknown remote partial state must not invent counts: %+v", r.res)
		}
		txt := strings.ToLower(r.res.Error + "; " + strings.Join(r.res.Errors, "; "))
		for _, want := range []string{"injected remote partial commit failure", "partial commit", "no automatic retry"} {
			if !strings.Contains(txt, want) {
				t.Fatalf("error should mention %q: %q / %v", want, r.res.Error, r.res.Errors)
			}
		}
	})

	t.Run("send-failure-counts-all-notdone", func(t *testing.T) {
		dir := t.TempDir()
		n11B8Write(t, dir, "a.txt", "aaa")
		n11B8Write(t, dir, "b.txt", "bbb")
		c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res, code := c.tarPut("agent-1", dir, "remote/dir", xferOpts{}, time.Second)
		if code == exitOK || res.OK {
			t.Fatalf("unsendable tarput must fail: code=%d res=%+v", code, res)
		}
		if res.TreePlanned != 2 || res.TreeFailed != 0 || res.TreeNotDone != 2 || res.Files != 0 {
			t.Fatalf("tarPut counts planned=%d completed=%d failed=%d notDone=%d, want 2/0/0/2", res.TreePlanned, res.Files, res.TreeFailed, res.TreeNotDone)
		}
		if got := n11B8ErrorText(res); !strings.Contains(got, "send tarput") {
			t.Fatalf("send error not aggregated: %q / %v", res.Error, res.Errors)
		}
	})
}

// TestN11TarGetWrapperPartialResult drives the production tarGet entry over a
// scripted hub so the partial commit result reaches the exported treeOut
// (not just runTarGet), including exact planned/failed/notDone counts.
func TestN11TarGetWrapperPartialResult(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	a := n11B8Write(t, dest, "a.txt", "old-a")
	b := n11B8Write(t, dest, "b.txt", "old-b")
	c := n11B8Write(t, dest, "c.txt", "old-c")
	wire := n1TarBytes(t, map[string]string{
		"a.txt": "new-a",
		"b.txt": "new-b",
		"c.txt": "new-c",
	})
	oldRename := tarRenameFile
	renameCalls := 0
	tarRenameFile = func(from, to string) error {
		renameCalls++
		if renameCalls == 2 {
			return errors.New("injected second wrapper tar rename failure")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { tarRenameFile = oldRename })

	h := newN11TestHub(t)
	ch := make(chan n11B8TarResult, 1)
	go func() {
		res, code := h.Ctl.tarGet("agent-1", "remote/dir", dest, xferOpts{}, 5*time.Second)
		ch <- n11B8TarResult{res: res, code: code}
	}()
	req := h.Next(t, "tar request")
	if req.T != "tar" || req.ID == "" {
		t.Fatalf("unexpected tar request: %+v", req)
	}
	h.Route(wa.Msg{T: "fbegin", ID: req.ID, OK: true, Path: "remote/dir"})
	for _, m := range n1TarChunks(req.ID, wire, 37) {
		h.Route(m)
	}
	h.Route(wa.Msg{T: "fend", ID: req.ID, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)})
	r := n11B8WaitTarResult(t, ch)
	if r.code == exitOK || r.res.OK {
		t.Fatalf("partial tarGet must not report success: code=%d res=%+v", r.code, r.res)
	}
	if r.res.Files != 1 || r.res.Bytes != int64(len("new-a")) ||
		r.res.TreePlanned != 3 || r.res.TreeFailed != 1 || r.res.TreeNotDone != 1 {
		t.Fatalf("tarGet partial counts files=%d bytes=%d treePlanned=%d treeFailed=%d treeNotDone=%d, want 1/%d/3/1/1",
			r.res.Files, r.res.Bytes, r.res.TreePlanned, r.res.TreeFailed, r.res.TreeNotDone, len("new-a"))
	}
	if renameCalls != 2 {
		t.Fatalf("tar commit must stop after first failure: rename calls=%d, want 2", renameCalls)
	}
	if got := strings.ToLower(r.res.Error + "; " + strings.Join(r.res.Errors, "; ")); !strings.Contains(got, "injected second wrapper tar rename failure") {
		t.Fatalf("tarGet error not propagated: %q / %v", r.res.Error, r.res.Errors)
	}
	n1MustContent(t, a, "new-a")
	n1MustContent(t, b, "old-b")
	n1MustContent(t, c, "old-c")
	parentEntries, rerr := os.ReadDir(parent)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(parentEntries) != 1 || parentEntries[0].Name() != "dest" {
		t.Fatalf("tar staging not cleaned from target parent: %v", parentEntries)
	}
}
