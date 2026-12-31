package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const b7Sentinel = "neighbor-bytes-must-stay-unchanged"

func b7SHA(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func b7Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func b7Read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func b7MustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists (err=%v), want absent", path, err)
	}
}

func b7Names(t *testing.T, dir string) map[string]bool {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	out := map[string]bool{}
	for _, e := range es {
		out[e.Name()] = true
	}
	return out
}

func b7Neighbor(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "neighbor.sentinel")
	b7Write(t, p, b7Sentinel)
	return p
}

func b7RunWSSWithOps(t *testing.T, local string, msgs []wa.Msg, ops wa.FileCommitOps) (*wssDownloadResult, error, int) {
	t.Helper()
	ch := make(chan wa.Msg, len(msgs)+4)
	for _, m := range msgs {
		ch <- m
	}
	return runWSSDownloadImplAt(n1DlID, ch, nil, nil, local, "remote/file.bin", 0, 2*time.Second, false, nil, nil, waitBudget{}, wa.FileSnapshot{}, ops)
}

// TestN11CommitContractLykoOps runs the exact shared contract table from
// common/file_commit_contract.go with the client's instance ops and a fixed
// clock. lykod's task-36 tests reuse the same table with node ops.
func TestN11CommitContractLykoOps(t *testing.T) {
	now := time.Date(2026, 12, 31, 2, 0, 0, 123456789, time.UTC)
	for _, tc := range wa.FileCommitContractCases() {
		t.Run(tc.Name, func(t *testing.T) {
			obs, err := wa.RunFileCommitContractCase(t.TempDir(), wssFileCommitOps(), now, tc)
			if err != nil {
				t.Fatalf("run shared contract case: %v", err)
			}
			if err := tc.Check(obs); err != nil {
				t.Fatalf("shared contract case failed: %v", err)
			}
		})
	}
}

// TestN11WSSDownloadFileCommitFaults injects faults per FileCommitOps instance
// into the real WSS receive state machine and verifies old target/neighbor bytes
// survive every failure while temporary ownership is cleaned (or diagnosed).
func TestN11WSSDownloadFileCommitFaults(t *testing.T) {
	mutateSameSize := func(initial string) string {
		if len(initial) == 0 {
			return "X"
		}
		return "X" + initial[1:]
	}

	cases := []struct {
		name             string
		initialExists    bool
		initial          string
		content          string
		badRemoteSHA     bool
		ops              func(t *testing.T, ops *wa.FileCommitOps, dir, target string)
		wantOK           bool
		wantErrSub       string
		wantConflict     bool
		wantCleanupErr   bool
		wantTargetExists bool
		wantTarget       string
		wantTempLeft     bool
	}{
		{
			name: "create-new-file-success", content: "hello-file-commit",
			wantOK: true, wantTargetExists: true, wantTarget: "hello-file-commit",
		},
		{
			name: "replace-existing-success", initialExists: true, initial: "old-good", content: "new-content!",
			wantOK: true, wantTargetExists: true, wantTarget: "new-content!",
		},
		{
			name: "empty-file-success", initialExists: true, initial: "old-nonempty", content: "",
			wantOK: true, wantTargetExists: true, wantTarget: "",
		},
		{
			name: "short-write-fails-and-keeps-old", initialExists: true, initial: "old-good", content: "hello world",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					if len(p) > 1 {
						return orig(h, p[:len(p)-1])
					}
					return orig(h, p)
				}
			},
			wantErrSub: "short write", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "write-error-fails-and-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					return 0, errors.New("injected disk full")
				}
			},
			wantErrSub: "injected disk full", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "sync-error-fails-and-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Sync = func(wa.CommitHandle) error { return errors.New("injected sync failure") }
			},
			wantErrSub: "sync local temp", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "close-error-fails-and-cleans-temp", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Close
				ops.Close = func(h wa.CommitHandle) error {
					_ = orig(h)
					return errors.New("injected close failure")
				}
			},
			wantErrSub: "close local temp", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "verify-error-fails-and-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			wantErrSub: "verify local temp", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "verify-wrong-size-is-cross-checked", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Verify
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					sz, sha, err := orig(path, -1, "")
					return sz + 1, sha, err
				}
			},
			wantErrSub: "size mismatch on disk", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "verify-wrong-sha-is-cross-checked", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Verify
				ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
					sz, _, err := orig(path, -1, "")
					return sz, strings.Repeat("00", 32), err
				}
			},
			wantErrSub: "sha256 mismatch on disk", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "rename-error-keeps-old-and-never-removes-target", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				origRemove := ops.Remove
				ops.Rename = func(string, string) error { return errors.New("injected rename failure") }
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return origRemove(path)
				}
			},
			wantErrSub: "rename local file", wantTargetExists: true, wantTarget: "old-good", wantConflict: false,
		},
		{
			name: "remove-failure-cleanup-diagnostic-on-protocol-failure", initialExists: true, initial: "old-good", content: "hello",
			badRemoteSHA: true,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return errors.New("injected remove failure")
				}
			},
			wantErrSub: "sha256 mismatch", wantCleanupErr: true, wantTempLeft: true, wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "target-changed-same-size-mtime-during-download-conflicts", initialExists: true, initial: "old-baseline", content: "new-content!",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				var once sync.Once
				var mutErr error
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					once.Do(func() {
						oldInfo, err := os.Stat(target)
						if err != nil {
							mutErr = err
							return
						}
						if err := os.WriteFile(target, []byte(mutateSameSize("old-baseline")), 0o644); err != nil {
							mutErr = err
							return
						}
						mutErr = os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime())
					})
					if mutErr != nil {
						return 0, mutErr
					}
					return orig(h, p)
				}
			},
			wantErrSub: "changed before replace", wantConflict: true, wantTargetExists: true, wantTarget: "Xld-baseline",
		},
		{
			name: "target-created-during-download-conflicts", content: "new-data",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				var once sync.Once
				var mutErr error
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					once.Do(func() { mutErr = os.WriteFile(target, []byte("created-during-download"), 0o644) })
					if mutErr != nil {
						return 0, mutErr
					}
					return orig(h, p)
				}
			},
			wantErrSub: "created during download", wantConflict: true, wantTargetExists: true, wantTarget: "created-during-download",
		},
		{
			name: "target-removed-during-download-conflicts", initialExists: true, initial: "old-good", content: "new-data",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				var once sync.Once
				var mutErr error
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					once.Do(func() { mutErr = os.Remove(target) })
					if mutErr != nil {
						return 0, mutErr
					}
					return orig(h, p)
				}
			},
			wantErrSub: "removed during download", wantConflict: true, wantTargetExists: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			b7Neighbor(t, dir)
			if tc.initialExists {
				b7Write(t, target, tc.initial)
			}
			ops := wa.DefaultFileCommitOps()
			if tc.ops != nil {
				tc.ops(t, &ops, dir, target)
			}
			var msgs []wa.Msg
			if tc.content == "" {
				msgs = []wa.Msg{n1Begin(0, 0), n1End(0, b7SHA(""))}
			} else {
				sha := b7SHA(tc.content)
				if tc.badRemoteSHA {
					sha = b7SHA("wrong-remote-digest")
				}
				msgs = []wa.Msg{
					n1Begin(int64(len(tc.content)), 0),
					n1Chunk(tc.content, 0, int64(len(tc.content))),
					n1End(int64(len(tc.content)), sha),
				}
			}
			res, err, code := b7RunWSSWithOps(t, target, msgs, ops)
			if tc.wantOK {
				if err != nil || code != exitOK || res == nil || res.Size != int64(len(tc.content)) || res.SHA256 != b7SHA(tc.content) {
					t.Fatalf("expected success: res=%+v err=%v code=%d", res, err, code)
				}
			} else {
				if err == nil || code == exitOK {
					t.Fatalf("expected failure, got res=%+v code=%d", res, code)
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSub)
				}
				if errors.Is(err, wa.ErrCommitConflict) != tc.wantConflict {
					t.Fatalf("errors.Is(ErrCommitConflict) = %v, want %v (err=%v)", errors.Is(err, wa.ErrCommitConflict), tc.wantConflict, err)
				}
				if tc.wantCleanupErr && !strings.Contains(err.Error(), "cleanup failed") {
					t.Fatalf("cleanup diagnostic missing from error: %v", err)
				}
			}
			info, statErr := os.Lstat(target)
			if tc.wantTargetExists {
				if statErr != nil {
					t.Fatalf("target missing: %v", statErr)
				}
				if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					t.Fatalf("target is not a regular file: %v", info.Mode())
				}
				if got := b7Read(t, target); got != tc.wantTarget {
					t.Fatalf("target content = %q, want %q", got, tc.wantTarget)
				}
			} else if !os.IsNotExist(statErr) {
				t.Fatalf("target exists (err=%v), want absent", statErr)
			}
			if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
				t.Fatalf("neighbor changed: %q", got)
			}
			names := b7Names(t, dir)
			leftover := false
			for name := range names {
				if name != "target.bin" && name != "neighbor.sentinel" {
					leftover = true
				}
			}
			if leftover != tc.wantTempLeft {
				t.Fatalf("leftover temp files = %v, want tempLeft=%v", names, tc.wantTempLeft)
			}
		})
	}
}

// TestN11WSSDownloadResumePrefixMismatchNoReplace keeps the resume evidence rule:
// a remote prefix digest mismatch fails before replacement and cleans the stage.
func TestN11WSSDownloadResumePrefixMismatchNoReplace(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	b7Neighbor(t, dir)
	b7Write(t, local, "ABC")
	msgs := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 6, Offset: 3, SHA256: b7SHA("ABCDEF"), E: b7SHA("WRONG"), OK: true},
		n1Chunk("DEF", 3, 3),
		n1End(6, b7SHA("ABCDEF")),
	}
	ch := make(chan wa.Msg, len(msgs))
	for _, m := range msgs {
		ch <- m
	}
	_, err, code := runWSSDownloadImplAt(n1DlID, ch, nil, nil, local, "remote/file.bin", 3, 2*time.Second, false, nil, nil, waitBudget{}, wa.FileSnapshot{}, wa.DefaultFileCommitOps())
	if err == nil || code == exitOK || !strings.Contains(err.Error(), "resume prefix sha256 mismatch") {
		t.Fatalf("prefix mismatch: err=%v code=%d", err, code)
	}
	if got := b7Read(t, local); got != "ABC" {
		t.Fatalf("old partial changed: %q", got)
	}
	if names := b7Names(t, dir); len(names) != 2 || !names["target.bin"] || !names["neighbor.sentinel"] {
		t.Fatalf("leftover temp after prefix mismatch: %v", names)
	}
}

// TestN11P2PGetFileCommitFaults drives p2pGetFilePolicyWithOps with scripted
// range data (existing p2pGetRangeHook seam) and per-instance commit ops.
func TestN11P2PGetFileCommitFaults(t *testing.T) {
	mutateSameSize := func(initial string) string { return "X" + initial[1:] }
	cases := []struct {
		name             string
		initialExists    bool
		initial          string
		content          string
		mutate           string // "", "same-size", "create", "remove"
		ops              func(t *testing.T, ops *wa.FileCommitOps, dir, target string)
		wantOK           bool
		wantErrSub       string
		wantConflict     bool
		wantCleanupErr   bool
		wantTargetExists bool
		wantTarget       string
		wantTempLeft     bool
	}{
		{
			name: "success-replaces-target", initialExists: true, initial: "old-good", content: "new-content!",
			wantOK: true, wantTargetExists: true, wantTarget: "new-content!",
		},
		{
			name: "rename-error-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				origRemove := ops.Remove
				ops.Rename = func(string, string) error { return errors.New("injected rename failure") }
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return origRemove(path)
				}
			},
			wantErrSub: "rename local file", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "verify-error-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			wantErrSub: "verify local temp", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "close-error-before-range-keeps-old", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Close
				ops.Close = func(h wa.CommitHandle) error {
					_ = orig(h)
					return errors.New("injected close failure")
				}
			},
			wantErrSub: "close temp", wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "cleanup-failure-diagnostic", initialExists: true, initial: "old-good", content: "hello",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return errors.New("injected remove failure")
				}
			},
			wantErrSub: "cleanup failed", wantCleanupErr: true, wantTempLeft: true, wantTargetExists: true, wantTarget: "old-good",
		},
		{
			name: "target-changed-same-size-mtime-during-range", initialExists: true, initial: "old-baseline", content: "new-content!",
			mutate: "same-size", wantErrSub: "changed before replace", wantConflict: true,
			wantTargetExists: true, wantTarget: "Xld-baseline",
		},
		{
			name: "target-created-during-range", content: "new-data",
			mutate: "create", wantErrSub: "created during download", wantConflict: true,
			wantTargetExists: true, wantTarget: "created-during-range",
		},
		{
			name: "target-removed-during-range", initialExists: true, initial: "old-good", content: "new-data",
			mutate: "remove", wantErrSub: "removed during download", wantConflict: true,
			wantTargetExists: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			b7Neighbor(t, dir)
			if tc.initialExists {
				b7Write(t, target, tc.initial)
			}
			oldHook := p2pGetRangeHook
			t.Cleanup(func() { p2pGetRangeHook = oldHook })
			var once sync.Once
			var mutErr error
			p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
				if offset != 0 || length != 0 || gzip {
					return p2pRes{}, errors.New("unexpected range parameters")
				}
				if err := os.WriteFile(partPath, []byte(tc.content), 0o644); err != nil {
					return p2pRes{}, err
				}
				if tc.mutate != "" {
					once.Do(func() {
						switch tc.mutate {
						case "same-size":
							oldInfo, err := os.Stat(target)
							if err != nil {
								mutErr = err
								return
							}
							if err := os.WriteFile(target, []byte(mutateSameSize(tc.initial)), 0o644); err != nil {
								mutErr = err
								return
							}
							mutErr = os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime())
						case "create":
							mutErr = os.WriteFile(target, []byte("created-during-range"), 0o644)
						case "remove":
							mutErr = os.Remove(target)
						}
					})
					if mutErr != nil {
						return p2pRes{}, mutErr
					}
				}
				return p2pRes{SHA256: b7SHA(tc.content), Size: int64(len(tc.content)), Mode: "direct"}, nil
			}
			ops := wa.DefaultFileCommitOps()
			if tc.ops != nil {
				tc.ops(t, &ops, dir, target)
			}
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, err := c.p2pGetFilePolicyWithOps("agent-1", "remote/x", target, 0, false, 2*time.Second, nil, nil, pathPolicy{}, wa.FileSnapshot{}, ops)
			if tc.wantOK {
				if err != nil || res.Size != int64(len(tc.content)) || res.SHA256 != b7SHA(tc.content) {
					t.Fatalf("expected success: res=%+v err=%v", res, err)
				}
			} else {
				if err == nil {
					t.Fatalf("expected failure, got res=%+v", res)
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSub)
				}
				if errors.Is(err, wa.ErrCommitConflict) != tc.wantConflict {
					t.Fatalf("errors.Is(ErrCommitConflict) = %v, want %v (err=%v)", errors.Is(err, wa.ErrCommitConflict), tc.wantConflict, err)
				}
				if tc.wantCleanupErr && !strings.Contains(err.Error(), "cleanup failed") {
					t.Fatalf("cleanup diagnostic missing: %v", err)
				}
			}
			info, statErr := os.Lstat(target)
			if tc.wantTargetExists {
				if statErr != nil {
					t.Fatalf("target missing: %v", statErr)
				}
				if info.IsDir() {
					t.Fatalf("target became a directory")
				}
				if got := b7Read(t, target); got != tc.wantTarget {
					t.Fatalf("target = %q, want %q", got, tc.wantTarget)
				}
			} else if !os.IsNotExist(statErr) {
				t.Fatalf("target exists (err=%v), want absent", statErr)
			}
			if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
				t.Fatalf("neighbor changed: %q", got)
			}
			names := b7Names(t, dir)
			leftover := false
			for name := range names {
				if name != "target.bin" && name != "neighbor.sentinel" {
					leftover = true
				}
			}
			if leftover != tc.wantTempLeft {
				t.Fatalf("temp leftovers = %v, want tempLeft=%v", names, tc.wantTempLeft)
			}
		})
	}
}

// TestN11P2PGetSegmentsCommitFaults drives the segmented receive with scripted
// segment writes and instance commit ops.
func TestN11P2PGetSegmentsCommitFaults(t *testing.T) {
	data := []byte("0123456789")
	fullSHA := b7SHA(string(data))
	cases := []struct {
		name           string
		mutateMid      bool
		ops            func(t *testing.T, ops *wa.FileCommitOps, dir, target string)
		wantErrSub     string
		wantConflict   bool
		wantCleanupErr bool
		wantTarget     string
		wantTempLeft   bool
	}{
		{
			name: "success", wantTarget: string(data),
		},
		{
			name: "rename-error-keeps-old",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				origRemove := ops.Remove
				ops.Rename = func(string, string) error { return errors.New("injected rename failure") }
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return origRemove(path)
				}
			},
			wantErrSub: "rename local file", wantTarget: "old-good",
		},
		{
			name: "verify-error-keeps-old",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			wantErrSub: "verify local temp", wantTarget: "old-good",
		},
		{
			name: "cleanup-failure-diagnostic",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return errors.New("injected remove failure")
				}
			},
			wantErrSub: "cleanup failed", wantCleanupErr: true, wantTempLeft: true, wantTarget: "old-good",
		},
		{
			name:      "target-changed-same-size-mtime-during-segments",
			mutateMid: true, wantErrSub: "changed before replace", wantConflict: true, wantTarget: "Xld-good",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			b7Neighbor(t, dir)
			b7Write(t, target, "old-good")
			oldHook := p2pGetRangeHook
			t.Cleanup(func() { p2pGetRangeHook = oldHook })
			var once sync.Once
			var mutErr error
			p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
				if offset < 0 || length <= 0 || offset+length > int64(len(data)) {
					return p2pRes{}, errors.New("bad segment range")
				}
				if tc.mutateMid {
					once.Do(func() {
						oldInfo, err := os.Stat(target)
						if err != nil {
							mutErr = err
							return
						}
						if err := os.WriteFile(target, []byte("Xld-good"), 0o644); err != nil {
							mutErr = err
							return
						}
						mutErr = os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime())
					})
					if mutErr != nil {
						return p2pRes{}, mutErr
					}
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
				return p2pRes{SHA256: "", Size: length, Mode: "direct"}, nil
			}
			ops := wa.DefaultFileCommitOps()
			if tc.ops != nil {
				tc.ops(t, &ops, dir, target)
			}
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, err := c.p2pGetSegmentsPolicyWithOps("agent-1", "remote/x", target, int64(len(data)), fullSHA, 3, 2*time.Second, nil, nil, pathPolicy{}, wa.FileSnapshot{}, ops)
			if tc.wantErrSub == "" {
				if err != nil || res.Size != int64(len(data)) || res.SHA256 != fullSHA || res.Mode != "direct-seg3" {
					t.Fatalf("expected segmented success: res=%+v err=%v", res, err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error = %v, want substring %q", err, tc.wantErrSub)
				}
				if errors.Is(err, wa.ErrCommitConflict) != tc.wantConflict {
					t.Fatalf("errors.Is(ErrCommitConflict) = %v, want %v", errors.Is(err, wa.ErrCommitConflict), tc.wantConflict)
				}
				if tc.wantCleanupErr && !strings.Contains(err.Error(), "cleanup failed") {
					t.Fatalf("cleanup diagnostic missing: %v", err)
				}
			}
			if got := b7Read(t, target); got != tc.wantTarget {
				t.Fatalf("target = %q, want %q", got, tc.wantTarget)
			}
			if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
				t.Fatalf("neighbor changed: %q", got)
			}
			names := b7Names(t, dir)
			leftover := false
			for name := range names {
				if name != "target.bin" && name != "neighbor.sentinel" {
					leftover = true
				}
			}
			if leftover != tc.wantTempLeft {
				t.Fatalf("temp leftovers = %v, want tempLeft=%v", names, tc.wantTempLeft)
			}
		})
	}
}

// TestN11GetJSONBaselineSharedAcrossFallback verifies the overall get operation
// uses one baseline: a P2P commit conflict never falls back to WSS, and a target
// edit during a failed P2P attempt is still detected by the WSS commit.
func TestN11GetJSONBaselineSharedAcrossFallback(t *testing.T) {
	t.Run("p2p-commit-conflict-does-not-fall-back-to-wss", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		dir := t.TempDir()
		local := filepath.Join(dir, "target.bin")
		b7Neighbor(t, dir)
		b7Write(t, local, "old-baseline")
		oldHook := p2pGetRangeHook
		t.Cleanup(func() { p2pGetRangeHook = oldHook })
		p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			if err := os.WriteFile(partPath, []byte("new-content!"), 0o644); err != nil {
				return p2pRes{}, err
			}
			oldInfo, err := os.Stat(local)
			if err != nil {
				return p2pRes{}, err
			}
			if err := os.WriteFile(local, []byte("Xld-baseline"), 0o644); err != nil {
				return p2pRes{}, err
			}
			if err := os.Chtimes(local, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
				return p2pRes{}, err
			}
			return p2pRes{SHA256: b7SHA("new-content!"), Size: 12, Mode: "direct"}, nil
		}
		res, code := c.getJSON("agent-1", "remote/x", local, 0, 0, 2*time.Second, xferOpts{})
		if res.OK || code == exitOK {
			t.Fatalf("commit conflict must fail, got res=%+v code=%d", res, code)
		}
		if !strings.Contains(res.Error, "changed before replace") {
			t.Fatalf("error should explain baseline conflict: %q", res.Error)
		}
		if got := h.Count("get"); got != 0 {
			t.Fatalf("commit conflict still fell back to WSS: %d get frame(s)", got)
		}
		if h.Total() != 0 {
			t.Fatalf("commit conflict wrote frames: total=%d", h.Total())
		}
		if got := b7Read(t, local); got != "Xld-baseline" {
			t.Fatalf("target = %q, want concurrent edit preserved", got)
		}
		if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		names := b7Names(t, dir)
		if len(names) != 2 || !names["target.bin"] || !names["neighbor.sentinel"] {
			t.Fatalf("leftover files after conflict: %v", names)
		}
	})

	t.Run("p2p-network-failure-then-wss-uses-shared-baseline", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		dir := t.TempDir()
		local := filepath.Join(dir, "target.bin")
		b7Neighbor(t, dir)
		b7Write(t, local, "old-baseline")
		oldHook := p2pGetRangeHook
		t.Cleanup(func() { p2pGetRangeHook = oldHook })
		p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
			oldInfo, err := os.Stat(local)
			if err != nil {
				return p2pRes{}, err
			}
			if err := os.WriteFile(local, []byte("Xld-baseline"), 0o644); err != nil {
				return p2pRes{}, err
			}
			if err := os.Chtimes(local, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
				return p2pRes{}, err
			}
			return p2pRes{}, newP2PErrorKind("get", p2pStateFailed, "", "", failureNetwork, errors.New("injected p2p transport failure"))
		}
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			r, code := c.getJSON("agent-1", "remote/x", local, 0, 0, 2*time.Second, xferOpts{})
			done <- result{r, code}
		}()
		get := h.Next(t, "WSS get after P2P failure")
		if get.T != "get" || get.ID == "" || get.Path != "remote/x" {
			t.Fatalf("expected WSS get fallback, got %+v", get)
		}
		content := "new-content!"
		fullSHA := b7SHA(content)
		h.Route(wa.Msg{T: "fbegin", ID: get.ID, OK: true, Size: int64(len(content)), Offset: 0, SHA256: fullSHA})
		h.Route(wa.Msg{T: "fchunk", ID: get.ID, D: base64.StdEncoding.EncodeToString([]byte(content)), Offset: 0, Size: int64(len(content))})
		h.Route(wa.Msg{T: "fend", ID: get.ID, OK: true, Size: int64(len(content)), SHA256: fullSHA})
		var r result
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("getJSON did not finish after WSS response")
		}
		if r.res == nil || r.res.OK || r.code == exitOK {
			t.Fatalf("shared-baseline WSS commit must conflict, got res=%+v code=%d", r.res, r.code)
		}
		if !strings.Contains(r.res.Error, "changed before replace") {
			t.Fatalf("error should explain baseline conflict: %q", r.res.Error)
		}
		if got := b7Read(t, local); got != "Xld-baseline" {
			t.Fatalf("target = %q, want concurrent edit preserved", got)
		}
		if got := h.Count("get"); got != 1 {
			t.Fatalf("get frames = %d, want 1 WSS fallback frame", got)
		}
		if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		names := b7Names(t, dir)
		if len(names) != 2 || !names["target.bin"] || !names["neighbor.sentinel"] {
			t.Fatalf("leftover files after fallback conflict: %v", names)
		}
	})
}

// TestN11P2PReceiveGzipExclusiveStaging verifies gzip receive never uses the
// old predictable "<part>.gz" path, owns an exclusive random staging file, and
// decompresses into the already-owned part only before its owner commits.
func TestN11P2PReceiveGzipExclusiveStaging(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	b7Neighbor(t, dir)
	b7Write(t, target, "old-good")
	fc := wa.NewFileCommitter(wa.DefaultFileCommitOps())
	stage, err := fc.NewStage(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	partPath := stage.Path()
	fixedGz := partPath + ".gz"
	b7Write(t, fixedGz, "pre-existing-fixed-suffix-must-not-be-touched")

	gzStage, err := newGzipReceiveStage(fc, partPath)
	if err != nil {
		t.Fatal(err)
	}
	if gzStage.Path() == fixedGz {
		t.Fatalf("gzip staging reused predictable fixed path %s", fixedGz)
	}
	if filepath.Dir(gzStage.Path()) != dir {
		t.Fatalf("gzip staging dir = %s, want target dir %s", filepath.Dir(gzStage.Path()), dir)
	}
	payload := "decompressed payload for the owned receive part"
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzStage.WriteAll(gzBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gzStage.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := gzStage.Close(); err != nil {
		t.Fatal(err)
	}
	written, err := gunzipStageTo(fc, gzStage.Path(), partPath)
	if err != nil || written != int64(len(payload)) {
		t.Fatalf("gunzip into owned part: written=%d err=%v", written, err)
	}
	if got := b7Read(t, partPath); got != payload {
		t.Fatalf("owned part content = %q, want %q", got, payload)
	}
	if err := gzStage.Abort(); err != nil {
		t.Fatalf("cleanup gzip staging: %v", err)
	}
	b7MustNotExist(t, gzStage.Path())
	if got := b7Read(t, fixedGz); got != "pre-existing-fixed-suffix-must-not-be-touched" {
		t.Fatalf("legacy fixed .gz path was modified: %q", got)
	}
	cres := stage.Commit(wa.CommitExpectation{WantSize: int64(len(payload)), WantSHA: b7SHA(payload)})
	if !cres.OK() {
		t.Fatalf("commit after gzip decompress = %+v", cres)
	}
	if got := b7Read(t, target); got != payload {
		t.Fatalf("target = %q, want decompressed payload", got)
	}
	if got := b7Read(t, fixedGz); got != "pre-existing-fixed-suffix-must-not-be-touched" {
		t.Fatalf("legacy fixed .gz path was modified after commit: %q", got)
	}
	if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
		t.Fatalf("neighbor changed: %q", got)
	}

	// Corrupt gzip staging fails before the target is touched; both owned temps
	// can be aborted and the pre-existing fixed sibling stays intact.
	target2 := filepath.Join(dir, "target2.bin")
	b7Write(t, target2, "old-two")
	stage2, err := fc.NewStage(target2)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage2.Close(); err != nil {
		t.Fatal(err)
	}
	gzStage2, err := newGzipReceiveStage(fc, stage2.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := gzStage2.WriteAll([]byte("not-a-gzip-stream")); err != nil {
		t.Fatal(err)
	}
	if err := gzStage2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := gunzipStageTo(fc, gzStage2.Path(), stage2.Path()); err == nil {
		t.Fatal("corrupt gzip stream must fail decompression")
	}
	if err := gzStage2.Abort(); err != nil {
		t.Fatalf("abort corrupt gzip staging: %v", err)
	}
	if err := stage2.Abort(); err != nil {
		t.Fatalf("abort outer stage: %v", err)
	}
	if got := b7Read(t, target2); got != "old-two" {
		t.Fatalf("old target changed after corrupt gzip: %q", got)
	}
	if got := b7Read(t, fixedGz); got != "pre-existing-fixed-suffix-must-not-be-touched" {
		t.Fatalf("legacy fixed .gz path was modified by corrupt case: %q", got)
	}
}

// TestN11P2PGetRangeProductionPreflight covers fail-closed checks in the
// production p2pGetRangePolicyWithOps/p2pGetFilePolicyWithOps entry points
// without replacing p2pGetRangeHook. The transport transition closure itself
// (real P2P data receive, O_RDWR/Sync/Close, gzip scratch + gunzip and pending
// teardown) still has no non-hook end-to-end test; see task-38 residual report.
func TestN11P2PGetRangeProductionPreflight(t *testing.T) {
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	ops := wa.DefaultFileCommitOps()
	dir := t.TempDir()
	part := filepath.Join(dir, "part.bin")
	for _, tc := range []struct {
		name   string
		offset int64
		length int64
	}{
		{"gzip-with-offset", 1, 0},
		{"gzip-with-length", 0, 1},
		{"gzip-with-offset-and-length", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.p2pGetRangePolicyWithOps("agent-1", "remote/x", part, tc.offset, tc.length, true, time.Second, nil, pathPolicy{}, ops)
			if err == nil {
				t.Fatalf("expected bad-gzip-range rejection")
			}
			state, _, code := p2pErrorDetails(err)
			if state != p2pStateNotStarted || code != "bad-gzip-range" {
				t.Fatalf("gzip range preflight = state:%s code:%q err:%v", state, code, err)
			}
			if names := b7Names(t, dir); len(names) != 0 {
				t.Fatalf("preflight rejection created files: %v", names)
			}
		})
	}
	t.Run("relay-policy-forbids-p2p-range", func(t *testing.T) {
		_, err := c.p2pGetRangePolicyWithOps("agent-1", "remote/x", part, 0, 0, false, time.Second, nil, pathPolicy{RelayOnly: true}, ops)
		state, _, code := p2pErrorDetails(err)
		if err == nil || state != p2pStateNotStarted || code != "relay-forbids-p2p" {
			t.Fatalf("relay range preflight = state:%s code:%q err:%v", state, code, err)
		}
	})
	t.Run("conflicting-path-policy-rejected", func(t *testing.T) {
		_, err := c.p2pGetRangePolicyWithOps("agent-1", "remote/x", part, 0, 0, false, time.Second, nil, pathPolicy{RelayOnly: true, URelayOnly: true}, ops)
		if err == nil {
			t.Fatal("conflicting --relay/--urelay policy must be rejected")
		}
	})
	t.Run("get-file-gzip-with-offset-rejected", func(t *testing.T) {
		local := filepath.Join(dir, "target.bin")
		b7Write(t, local, "old")
		_, err := c.p2pGetFilePolicyWithOps("agent-1", "remote/x", local, 1, true, time.Second, nil, nil, pathPolicy{}, wa.FileSnapshot{}, ops)
		if err == nil {
			t.Fatal("gzip P2P get with resume offset must be rejected")
		}
		state, _, code := p2pErrorDetails(err)
		if state != p2pStateNotStarted || code != "bad-gzip-range" {
			t.Fatalf("gzip get-file preflight = state:%s code:%q err:%v", state, code, err)
		}
		if names := b7Names(t, dir); len(names) != 1 || !names["target.bin"] {
			t.Fatalf("preflight rejection left files: %v", names)
		}
	})
}

// TestN11TarCommitPerFileFileCommit verifies tar keeps whole-package preflight
// and partial-failure semantics while each file goes through FileCommit.
func TestN11TarCommitPerFileFileCommit(t *testing.T) {
	writeStage := func(t *testing.T, stage string, files map[string]string) {
		t.Helper()
		for name, content := range files {
			p := filepath.Join(stage, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			b7Write(t, p, content)
		}
	}

	t.Run("partial-failure-keeps-earlier-commits-and-later-old-files", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		stage := filepath.Join(parent, "stage")
		if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		b7Write(t, filepath.Join(root, "a.txt"), "old-a")
		b7Write(t, filepath.Join(root, "sub", "b.txt"), "old-b")
		b7Neighbor(t, root)
		writeStage(t, stage, map[string]string{"a.txt": "new-a", "sub/b.txt": "new-b"})
		ops := tarFileCommitOps()
		origRename := ops.Rename
		var calls int
		ops.Rename = func(from, to string) error {
			calls++
			if calls == 2 {
				return errors.New("injected second-file rename failure")
			}
			return origRename(from, to)
		}
		err := tarCommitStageWithOps(stage, root, ops)
		if err == nil || !strings.Contains(err.Error(), "rename local file") {
			t.Fatalf("second file rename failure: %v", err)
		}
		if got := b7Read(t, filepath.Join(root, "a.txt")); got != "new-a" {
			t.Fatalf("first committed file = %q, want new-a", got)
		}
		if got := b7Read(t, filepath.Join(root, "sub", "b.txt")); got != "old-b" {
			t.Fatalf("failed file = %q, want old-b preserved", got)
		}
		if got := b7Read(t, filepath.Join(root, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		if names := b7Names(t, root); len(names) != 3 || !names["a.txt"] || !names["sub"] || !names["neighbor.sentinel"] {
			t.Fatalf("leftover temp in root: %v", names)
		}
		if names := b7Names(t, filepath.Join(root, "sub")); len(names) != 1 || !names["b.txt"] {
			t.Fatalf("leftover temp in root/sub: %v", names)
		}
	})

	t.Run("preflight-failure-changes-nothing", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		stage := filepath.Join(parent, "stage")
		if err := os.MkdirAll(filepath.Join(root, "sub", "b.txt"), 0o755); err != nil {
			t.Fatal(err)
		}
		b7Write(t, filepath.Join(root, "a.txt"), "old-a")
		b7Neighbor(t, root)
		writeStage(t, stage, map[string]string{"a.txt": "new-a", "sub/b.txt": "new-b"})
		var renameCalls atomic.Int32
		ops := tarFileCommitOps()
		origRename := ops.Rename
		ops.Rename = func(from, to string) error {
			renameCalls.Add(1)
			return origRename(from, to)
		}
		err := tarCommitStageWithOps(stage, root, ops)
		if err == nil {
			t.Fatal("target file path that is a directory must fail preflight")
		}
		if renameCalls.Load() != 0 {
			t.Fatalf("preflight failure still attempted %d rename(s)", renameCalls.Load())
		}
		if got := b7Read(t, filepath.Join(root, "a.txt")); got != "old-a" {
			t.Fatalf("preflight failure changed a.txt: %q", got)
		}
		if got := b7Read(t, filepath.Join(root, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
	})

	t.Run("success-preserves-mtime-and-neighbor", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		stage := filepath.Join(parent, "stage")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		b7Write(t, filepath.Join(root, "a.txt"), "old-a")
		b7Neighbor(t, root)
		writeStage(t, stage, map[string]string{"a.txt": "new-a"})
		mt := time.Unix(1700000000, 0)
		if err := os.Chtimes(filepath.Join(stage, "a.txt"), mt, mt); err != nil {
			t.Fatal(err)
		}
		if err := tarCommitStageWithOps(stage, root, tarFileCommitOps()); err != nil {
			t.Fatalf("tar commit: %v", err)
		}
		dst := filepath.Join(root, "a.txt")
		if got := b7Read(t, dst); got != "new-a" {
			t.Fatalf("a.txt = %q", got)
		}
		info, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.ModTime().Unix() != mt.Unix() {
			t.Fatalf("mtime = %v, want archive mtime %v", info.ModTime(), mt)
		}
		if got := b7Read(t, filepath.Join(root, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		if names := b7Names(t, root); len(names) != 2 || !names["a.txt"] || !names["neighbor.sentinel"] {
			t.Fatalf("unexpected root entries: %v", names)
		}
	})

	t.Run("target-changed-during-commit-conflicts-per-file", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "root")
		stage := filepath.Join(parent, "stage")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		b7Write(t, filepath.Join(root, "a.txt"), "old-a")
		b7Write(t, filepath.Join(root, "b.txt"), "old-b")
		b7Neighbor(t, root)
		writeStage(t, stage, map[string]string{"a.txt": "new-a", "b.txt": "new-b"})
		ops := tarFileCommitOps()
		var once sync.Once
		var mutErr error
		ops.CheckTarget = func(target string) error {
			if filepath.Base(target) == "b.txt" {
				once.Do(func() {
					oldInfo, err := os.Stat(target)
					if err != nil {
						mutErr = err
						return
					}
					if err := os.WriteFile(target, []byte("Xld-b"), 0o644); err != nil {
						mutErr = err
						return
					}
					mutErr = os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime())
				})
				if mutErr != nil {
					return mutErr
				}
			}
			return nil
		}
		err := tarCommitStageWithOps(stage, root, ops)
		if err == nil || !strings.Contains(err.Error(), "changed before replace") {
			t.Fatalf("per-file baseline conflict: %v", err)
		}
		if got := b7Read(t, filepath.Join(root, "a.txt")); got != "new-a" {
			t.Fatalf("a.txt = %q, want committed new-a", got)
		}
		if got := b7Read(t, filepath.Join(root, "b.txt")); got != "Xld-b" {
			t.Fatalf("b.txt = %q, want concurrent edit preserved", got)
		}
		if got := b7Read(t, filepath.Join(root, "neighbor.sentinel")); got != b7Sentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		if names := b7Names(t, root); len(names) != 3 || !names["a.txt"] || !names["b.txt"] || !names["neighbor.sentinel"] {
			t.Fatalf("leftover temp in root: %v", names)
		}
	})
}

// TestN11ScreenshotCommitValidation exercises the screenshot receive state
// machine: staged writes, protocol OK/length/chunk validation, target baseline
// and owner-only cleanup with instance ops.
func TestN11ScreenshotCommitValidation(t *testing.T) {
	content := "PNGDATA-first-part|PNGDATA-second-part"
	cases := []struct {
		name             string
		initialExists    bool
		initial          string
		content          string
		ops              func(t *testing.T, ops *wa.FileCommitOps, dir, target string)
		script           func(id string) []wa.Msg
		wantOK           bool
		wantErrSub       string
		wantConflict     bool
		wantCleanupErr   bool
		wantTargetExists bool
		wantTarget       string
		wantTempLeft     bool
	}{
		{
			name: "success-multi-chunk-without-protocol-sha", initialExists: true, initial: "old-png", content: content,
			wantOK: true, wantTargetExists: true, wantTarget: content,
		},
		{
			name: "fbegin-ok-false-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: false, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))},
					{T: "fend", ID: id, OK: true, Size: int64(len(content))}}
			},
			wantErrSub: "fbegin OK=false", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "fend-ok-false-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))},
					{T: "fend", ID: id, OK: false, Size: int64(len(content))}}
			},
			wantErrSub: "fend OK=false", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "truncated-content-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content[:12]))},
					{T: "fend", ID: id, OK: true, Size: int64(len(content))}}
			},
			wantErrSub: "truncated screenshot", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "fend-length-mismatch-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))},
					{T: "fend", ID: id, OK: true, Size: int64(len(content)) + 1}}
			},
			wantErrSub: "screenshot length mismatch", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "chunk-before-fbegin-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))}}
			},
			wantErrSub: "chunk before fbegin", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "duplicate-fbegin-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fbegin", ID: id, OK: true, Size: int64(len(content))}}
			},
			wantErrSub: "duplicate screenshot fbegin", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "invalid-base64-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: "%%%not-base64%%%"}}
			},
			wantErrSub: "invalid screenshot chunk encoding", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "chunk-exceeds-declared-size-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: 3},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte("abcdef"))}}
			},
			wantErrSub: "exceeds declared size", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "future-fend-sha-mismatch-keeps-old", initialExists: true, initial: "old-png", content: content,
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))},
					{T: "fend", ID: id, OK: true, Size: int64(len(content)), SHA256: b7SHA("wrong")}}
			},
			wantErrSub: "screenshot sha256 mismatch", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "short-write-keeps-old", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					if len(p) > 1 {
						return orig(h, p[:len(p)-1])
					}
					return orig(h, p)
				}
			},
			wantErrSub: "short write", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "write-error-keeps-old", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Write = func(wa.CommitHandle, []byte) (int, error) { return 0, errors.New("injected disk full") }
			},
			wantErrSub: "write local temp", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "close-error-keeps-old", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Close
				ops.Close = func(h wa.CommitHandle) error {
					_ = orig(h)
					return errors.New("injected close failure")
				}
			},
			wantErrSub: "close local temp", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "verify-error-keeps-old", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Verify = func(string, int64, string) (int64, string, error) {
					return 0, "", errors.New("injected verify failure")
				}
			},
			wantErrSub: "verify local temp", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "rename-error-keeps-old", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				origRemove := ops.Remove
				ops.Rename = func(string, string) error { return errors.New("injected rename failure") }
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return origRemove(path)
				}
			},
			wantErrSub: "rename local file", wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "cleanup-failure-diagnostic", initialExists: true, initial: "old-png", content: content,
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				ops.Remove = func(path string) error {
					if path == target {
						t.Errorf("Remove called on target %s", path)
					}
					return errors.New("injected remove failure")
				}
			},
			script: func(id string) []wa.Msg {
				return []wa.Msg{{T: "fbegin", ID: id, OK: true, Size: int64(len(content))},
					{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString([]byte(content))},
					{T: "fend", ID: id, OK: false, Size: int64(len(content))}}
			},
			wantErrSub: "cleanup failed", wantCleanupErr: true, wantTempLeft: true,
			wantTargetExists: true, wantTarget: "old-png",
		},
		{
			name: "target-changed-same-size-mtime-conflicts", initialExists: true, initial: "old-baseline", content: "new-content!",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				var once sync.Once
				var mutErr error
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					once.Do(func() {
						oldInfo, err := os.Stat(target)
						if err != nil {
							mutErr = err
							return
						}
						if err := os.WriteFile(target, []byte("Xld-baseline"), 0o644); err != nil {
							mutErr = err
							return
						}
						mutErr = os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime())
					})
					if mutErr != nil {
						return 0, mutErr
					}
					return orig(h, p)
				}
			},
			wantErrSub: "changed before replace", wantConflict: true,
			wantTargetExists: true, wantTarget: "Xld-baseline",
		},
		{
			name: "target-created-during-receive-conflicts", content: "new-shot-data",
			ops: func(t *testing.T, ops *wa.FileCommitOps, dir, target string) {
				orig := ops.Write
				var once sync.Once
				var mutErr error
				ops.Write = func(h wa.CommitHandle, p []byte) (int, error) {
					once.Do(func() { mutErr = os.WriteFile(target, []byte("created-during-screenshot"), 0o644) })
					if mutErr != nil {
						return 0, mutErr
					}
					return orig(h, p)
				}
			},
			wantErrSub: "created during download", wantConflict: true,
			wantTargetExists: true, wantTarget: "created-during-screenshot",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newN11TestHub(t)
			dir := t.TempDir()
			target := filepath.Join(dir, "shot.png")
			b7Neighbor(t, dir)
			if tc.initialExists {
				b7Write(t, target, tc.initial)
			}
			ops := wa.DefaultFileCommitOps()
			if tc.ops != nil {
				tc.ops(t, &ops, dir, target)
			}
			type result struct {
				res  *shotOut
				code int
			}
			done := make(chan result, 1)
			go func() {
				r, code := h.Ctl.screenshotWithOps("agent-1", target, 2*time.Second, ops)
				done <- result{r, code}
			}()
			req := h.Next(t, "screenshot request")
			if req.T != "screenshot" || req.ID == "" {
				t.Fatalf("expected screenshot request, got %+v", req)
			}
			var msgs []wa.Msg
			if tc.script != nil {
				msgs = tc.script(req.ID)
			} else {
				c := tc.content
				msgs = append(msgs, wa.Msg{T: "fbegin", ID: req.ID, OK: true, Size: int64(len(c))})
				if len(c) > 1 {
					a, b := c[:len(c)/2], c[len(c)/2:]
					msgs = append(msgs,
						wa.Msg{T: "fchunk", ID: req.ID, D: base64.StdEncoding.EncodeToString([]byte(a))},
						wa.Msg{T: "fchunk", ID: req.ID, D: base64.StdEncoding.EncodeToString([]byte(b))},
					)
				} else if len(c) == 1 {
					msgs = append(msgs, wa.Msg{T: "fchunk", ID: req.ID, D: base64.StdEncoding.EncodeToString([]byte(c))})
				}
				msgs = append(msgs, wa.Msg{T: "fend", ID: req.ID, OK: true, Size: int64(len(c))})
			}
			for _, m := range msgs {
				h.Route(m)
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("screenshot did not return")
			}
			if tc.wantOK {
				if r.res == nil || !r.res.OK || r.code != exitOK || r.res.Size != int64(len(tc.content)) {
					t.Fatalf("expected screenshot success: res=%+v code=%d", r.res, r.code)
				}
			} else {
				if r.res == nil || r.res.OK || r.code == exitOK {
					t.Fatalf("expected screenshot failure: res=%+v code=%d", r.res, r.code)
				}
				if !strings.Contains(r.res.Error, tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", r.res.Error, tc.wantErrSub)
				}
				if tc.wantCleanupErr && !strings.Contains(r.res.Error, "cleanup failed") {
					t.Fatalf("cleanup diagnostic missing: %q", r.res.Error)
				}
			}
			info, statErr := os.Lstat(target)
			if tc.wantTargetExists {
				if statErr != nil {
					t.Fatalf("target missing: %v", statErr)
				}
				if info.IsDir() {
					t.Fatal("target is a directory")
				}
				if got := b7Read(t, target); got != tc.wantTarget {
					t.Fatalf("target content = %q, want %q", got, tc.wantTarget)
				}
			} else if !os.IsNotExist(statErr) {
				t.Fatalf("target exists (err=%v), want absent", statErr)
			}
			if got := b7Read(t, filepath.Join(dir, "neighbor.sentinel")); got != b7Sentinel {
				t.Fatalf("neighbor changed: %q", got)
			}
			names := b7Names(t, dir)
			leftover := false
			for name := range names {
				if name != "shot.png" && name != "neighbor.sentinel" {
					leftover = true
				}
			}
			if leftover != tc.wantTempLeft {
				t.Fatalf("temp leftovers = %v, want tempLeft=%v", names, tc.wantTempLeft)
			}
		})
	}
}
