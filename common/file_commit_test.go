package common

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fcTestSHA(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func fcTestMustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func fcTestMustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func fcTestDirNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		out[e.Name()] = true
	}
	return out
}

// TestN11CommitContract runs the shared FileCommit contract table
// (common/file_commit_contract.go) against the default real-OS ops and an
// injected fixed clock. lyko/n11_b7_test.go and (task-36) lykod tests iterate
// the exact same table with their own instance ops.
func TestN11CommitContract(t *testing.T) {
	now := time.Date(2026, 12, 31, 2, 0, 0, 123456789, time.UTC)
	for _, tc := range FileCommitContractCases() {
		t.Run(tc.Name, func(t *testing.T) {
			obs, err := RunFileCommitContractCase(t.TempDir(), DefaultFileCommitOps(), now, tc)
			if err != nil {
				t.Fatalf("run shared contract case: %v", err)
			}
			if err := tc.Check(obs); err != nil {
				t.Fatalf("shared contract case failed: %v", err)
			}
		})
	}
}

func TestN11FileCommitSnapshotFacts(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	absent := filepath.Join(dir, "absent.bin")
	sub := filepath.Join(dir, "subdir")
	fcTestMustWrite(t, target, "hello")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	fc := NewFileCommitter(DefaultFileCommitOps())

	absentSnap := fc.Snapshot(absent, true)
	if !absentSnap.Known || absentSnap.Exists || absentSnap.HasSHA || absentSnap.Err != "" {
		t.Fatalf("absent snapshot = %+v", absentSnap)
	}
	fileSnap := fc.Snapshot(target, true)
	if !fileSnap.Known || !fileSnap.Exists || !fileSnap.IsRegular || fileSnap.IsDir || fileSnap.IsSymlink ||
		fileSnap.Size != 5 || !fileSnap.HasSHA || fileSnap.SHA256 != fcTestSHA("hello") || fileSnap.ModTimeNS == 0 {
		t.Fatalf("regular snapshot = %+v", fileSnap)
	}
	dirSnap := fc.Snapshot(sub, true)
	if !dirSnap.Known || !dirSnap.Exists || !dirSnap.IsDir || dirSnap.IsRegular || dirSnap.HasSHA {
		t.Fatalf("directory snapshot = %+v", dirSnap)
	}

	// Read failure must be Known=false, distinct from absent.
	failOps := DefaultFileCommitOps()
	failOps.Lstat = func(string) (os.FileInfo, error) { return nil, errors.New("injected stat failure") }
	failSnap := NewFileCommitter(failOps).Snapshot(target, true)
	if failSnap.Known || failSnap.Exists || !strings.Contains(failSnap.Err, "injected stat failure") {
		t.Fatalf("read-failure snapshot = %+v", failSnap)
	}
	// Digest read failure keeps metadata Known but HasSHA=false with a diagnostic.
	hashOps := DefaultFileCommitOps()
	hashOps.Open = func(string) (*os.File, error) { return nil, errors.New("injected open failure") }
	hashSnap := NewFileCommitter(hashOps).Snapshot(target, true)
	if !hashSnap.Known || !hashSnap.Exists || !hashSnap.IsRegular || hashSnap.HasSHA || !strings.Contains(hashSnap.Err, "injected open failure") {
		t.Fatalf("digest-failure snapshot = %+v", hashSnap)
	}

	// SameAs: absence/creation/removal and content-level comparison.
	if ok, why := absentSnap.SameAs(fc.Snapshot(absent, true)); !ok {
		t.Fatalf("absent vs absent not equal: %s", why)
	}
	createdSnap := fc.Snapshot(target, true)
	if ok, why := absentSnap.SameAs(createdSnap); ok || !strings.Contains(why, "created during download") {
		t.Fatalf("absent vs created = %v/%q", ok, why)
	}
	if ok, why := fileSnap.SameAs(absentSnap); ok || !strings.Contains(why, "removed during download") {
		t.Fatalf("existing vs removed = %v/%q", ok, why)
	}
	if ok, why := fileSnap.SameAs(fc.Snapshot(target, true)); !ok {
		t.Fatalf("same target snapshot not equal: %s", why)
	}
	// Change content with identical size and restored mtime: only the digest
	// can detect this, proving snapshot comparison uses SHA.
	oldInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	fcTestMustWrite(t, target, "HELLO")
	if err := os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	changed := fc.Snapshot(target, true)
	if changed.Size != fileSnap.Size || changed.ModTimeNS != fileSnap.ModTimeNS {
		t.Fatalf("test setup did not preserve size/mtime: %+v vs %+v", changed, fileSnap)
	}
	if ok, why := fileSnap.SameAs(changed); ok || !strings.Contains(why, "content differs") {
		t.Fatalf("same-size/mtime content change = %v/%q", ok, why)
	}
	if ok, _ := fileSnap.SameAs(FileSnapshot{Known: true, Exists: true, IsRegular: true, Size: fileSnap.Size, ModTimeNS: fileSnap.ModTimeNS}); ok {
		t.Fatal("missing current digest must not match a baseline that has a digest")
	}
	if ok, _ := (FileSnapshot{}).SameAs(fileSnap); ok {
		t.Fatal("unknown baseline must not match")
	}
	if ok, why := fileSnap.SameAs(dirSnap); ok || !strings.Contains(why, "target type changed") {
		t.Fatalf("regular vs directory = %v/%q", ok, why)
	}
	// Symlink target (skipped where the platform cannot create one).
	link := filepath.Join(dir, "link.bin")
	if lerr := os.Symlink(target, link); lerr == nil {
		linkSnap := fc.Snapshot(link, true)
		if !linkSnap.Known || !linkSnap.Exists || !linkSnap.IsSymlink || linkSnap.IsRegular {
			t.Fatalf("symlink snapshot = %+v", linkSnap)
		}
		if ok, _ := fileSnap.SameAs(linkSnap); ok {
			t.Fatal("symlink target must not match regular baseline")
		}
		if _, err := fc.NewStage(link); err == nil {
			t.Fatal("NewStage must refuse a symlink/reparse target")
		}
	} else if runtime.GOOS != "windows" {
		t.Logf("symlink creation unavailable: %v", lerr)
	}
}

// TestN11FileCommitSameTargetDoubleWrite verifies per-target serialization:
// both stages capture the old baseline; the first commit wins; the second must
// re-snapshot inside the serialized region and report Conflict without rename.
func TestN11FileCommitSameTargetDoubleWrite(t *testing.T) {
	t.Run("sequential-second-conflicts", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "double.bin")
		fcTestMustWrite(t, target, "old-good")
		fc := NewFileCommitter(DefaultFileCommitOps())
		a, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		b, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.WriteAll([]byte("AAAA")); err != nil {
			t.Fatal(err)
		}
		if err := b.WriteAll([]byte("BBBB")); err != nil {
			t.Fatal(err)
		}
		ra := a.Commit(CommitExpectation{WantSize: 4, WantSHA: fcTestSHA("AAAA")})
		if !ra.OK() {
			t.Fatalf("first commit = %+v", ra)
		}
		rb := b.Commit(CommitExpectation{WantSize: 4, WantSHA: fcTestSHA("BBBB")})
		if rb.Outcome != CommitConflict || !errors.Is(rb.Err, ErrCommitConflict) {
			t.Fatalf("second commit = %+v, want conflict", rb)
		}
		if got := fcTestMustRead(t, target); got != "AAAA" {
			t.Fatalf("target = %q, want first writer's content preserved", got)
		}
		if names := fcTestDirNames(t, dir); len(names) != 1 || !names["double.bin"] {
			t.Fatalf("leftover temp files: %v", names)
		}
		if n := commitTargetLockCount(); n != 0 {
			t.Fatalf("target lock entries not reclaimed: %d", n)
		}
	})

	t.Run("concurrent-second-waits-then-conflicts", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "double.bin")
		fcTestMustWrite(t, target, "old-good")
		renamingA := make(chan struct{})
		releaseA := make(chan struct{})
		opsA := DefaultFileCommitOps()
		origRenameA := opsA.Rename
		var renameACount atomic.Int32
		opsA.Rename = func(from, to string) error {
			renameACount.Add(1)
			close(renamingA)
			<-releaseA
			return origRenameA(from, to)
		}
		fcA := NewFileCommitter(opsA)

		bReady := make(chan struct{})
		bGo := make(chan struct{})
		bInsideLock := make(chan struct{})
		opsB := DefaultFileCommitOps()
		origVerifyB := opsB.Verify
		opsB.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
			sz, sha, verr := origVerifyB(path, wantSize, wantSHA)
			select {
			case <-bReady:
			default:
				close(bReady)
			}
			<-bGo
			return sz, sha, verr
		}
		opsB.CheckTarget = func(string) error {
			// CheckTarget runs inside the per-target commit region.
			select {
			case <-bInsideLock:
			default:
				close(bInsideLock)
			}
			return nil
		}
		fcB := NewFileCommitter(opsB)
		a, err := fcA.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		b, err := fcB.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.WriteAll([]byte("AAAA")); err != nil {
			t.Fatal(err)
		}
		if err := b.WriteAll([]byte("BBBB")); err != nil {
			t.Fatal(err)
		}
		aDone := make(chan CommitResult, 1)
		go func() { aDone <- a.Commit(CommitExpectation{WantSize: 4, WantSHA: fcTestSHA("AAAA")}) }()
		<-renamingA // A holds the target lock and is blocked at rename

		bDone := make(chan CommitResult, 1)
		go func() { bDone <- b.Commit(CommitExpectation{WantSize: 4, WantSHA: fcTestSHA("BBBB")}) }()
		<-bReady
		close(bGo)
		// With per-target serialization B must not enter CheckTarget (inside the
		// commit region) while A still holds the lock.
		select {
		case <-bInsideLock:
			t.Fatal("second writer entered the target commit region while the first held the lock")
		case <-time.After(150 * time.Millisecond):
		}
		close(releaseA)
		ra := <-aDone
		rb := <-bDone
		if !ra.OK() {
			t.Fatalf("first commit = %+v", ra)
		}
		if rb.Outcome != CommitConflict || !errors.Is(rb.Err, ErrCommitConflict) {
			t.Fatalf("second commit = %+v, want conflict after waiting", rb)
		}
		if renameACount.Load() != 1 {
			t.Fatalf("rename count = %d, want only the first writer renamed", renameACount.Load())
		}
		if got := fcTestMustRead(t, target); got != "AAAA" {
			t.Fatalf("target = %q, want first writer's content", got)
		}
		if names := fcTestDirNames(t, dir); len(names) != 1 || !names["double.bin"] {
			t.Fatalf("leftover temp files: %v", names)
		}
		if n := commitTargetLockCount(); n != 0 {
			t.Fatalf("target lock entries not reclaimed: %d", n)
		}
	})
}

// TestN11FileCommitDifferentTargetsNotSerialized proves the commit region is
// per target: a commit blocked inside Rename for target A must not prevent a
// commit for target B from completing.
func TestN11FileCommitDifferentTargetsNotSerialized(t *testing.T) {
	dir := t.TempDir()
	targetA := filepath.Join(dir, "a.bin")
	targetB := filepath.Join(dir, "b.bin")
	fcTestMustWrite(t, targetA, "old-a")
	fcTestMustWrite(t, targetB, "old-b")
	renamingA := make(chan struct{})
	releaseA := make(chan struct{})
	opsA := DefaultFileCommitOps()
	origRename := opsA.Rename
	opsA.Rename = func(from, to string) error {
		close(renamingA)
		<-releaseA
		return origRename(from, to)
	}
	stageA, err := NewFileCommitter(opsA).NewStage(targetA)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageA.WriteAll([]byte("new-a")); err != nil {
		t.Fatal(err)
	}
	aDone := make(chan CommitResult, 1)
	go func() { aDone <- stageA.Commit(CommitExpectation{WantSize: 5, WantSHA: fcTestSHA("new-a")}) }()
	<-renamingA

	stageB, err := NewFileCommitter(DefaultFileCommitOps()).NewStage(targetB)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageB.WriteAll([]byte("new-b")); err != nil {
		t.Fatal(err)
	}
	bDone := make(chan CommitResult, 1)
	go func() { bDone <- stageB.Commit(CommitExpectation{WantSize: 5, WantSHA: fcTestSHA("new-b")}) }()
	select {
	case rb := <-bDone:
		if !rb.OK() {
			t.Fatalf("commit B = %+v", rb)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("commit for a different target was serialized behind the blocked target")
	}
	if got := fcTestMustRead(t, targetB); got != "new-b" {
		t.Fatalf("target B = %q", got)
	}
	close(releaseA)
	ra := <-aDone
	if !ra.OK() {
		t.Fatalf("commit A = %+v", ra)
	}
	if got := fcTestMustRead(t, targetA); got != "new-a" {
		t.Fatalf("target A = %q", got)
	}
	if n := commitTargetLockCount(); n != 0 {
		t.Fatalf("target lock entries not reclaimed: %d", n)
	}
}

func TestN11FileCommitTargetKeyNormalization(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "MixedCase.bin")
	alias := filepath.Join(base, "sub", "..", "MixedCase.bin")
	if k1, k2 := commitTargetKey(target), commitTargetKey(alias); k1 != k2 {
		t.Fatalf("cleaned/alias paths map to different lock keys: %q vs %q", k1, k2)
	}
	if runtime.GOOS == "windows" {
		upper := filepath.Join(base, "MIXEDCASE.BIN")
		if k1, k2 := commitTargetKey(target), commitTargetKey(upper); k1 != k2 {
			t.Fatalf("Windows case variants map to different lock keys: %q vs %q", k1, k2)
		}
	}
}

// TestN11FileCommitAbortOwnership covers idempotent Abort and the rule that
// Abort removes only the exact staging file created/adopted by this stage.
func TestN11FileCommitAbortOwnership(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	neighbor := filepath.Join(dir, "neighbor.txt")
	fcTestMustWrite(t, target, "old-good")
	fcTestMustWrite(t, neighbor, FileCommitContractSentinel)
	var removeCalls atomic.Int32
	var lastRemoved atomic.Value
	ops := DefaultFileCommitOps()
	origRemove := ops.Remove
	ops.Remove = func(path string) error {
		removeCalls.Add(1)
		lastRemoved.Store(path)
		return origRemove(path)
	}
	fc := NewFileCommitter(ops)

	t.Run("abort-idempotent-and-never-target", func(t *testing.T) {
		stage, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := stage.WriteAll([]byte("staged-data")); err != nil {
			t.Fatal(err)
		}
		temp := stage.Path()
		if got := fcTestMustRead(t, target); got != "old-good" {
			t.Fatalf("target changed before commit: %q", got)
		}
		if err := stage.Abort(); err != nil {
			t.Fatalf("first Abort: %v", err)
		}
		if err := stage.Abort(); err != nil {
			t.Fatalf("second Abort: %v", err)
		}
		if removeCalls.Load() != 1 {
			t.Fatalf("remove calls = %d, want exactly 1 (idempotent Abort)", removeCalls.Load())
		}
		if got, _ := lastRemoved.Load().(string); got == target {
			t.Fatalf("Abort removed the target path %q", got)
		}
		if _, serr := os.Stat(temp); !os.IsNotExist(serr) {
			t.Fatalf("staging temp %q still exists after Abort: %v", temp, serr)
		}
		if got := fcTestMustRead(t, target); got != "old-good" {
			t.Fatalf("target after Abort = %q", got)
		}
		if got := fcTestMustRead(t, neighbor); got != FileCommitContractSentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
	})

	for _, late := range []bool{false, true} {
		name := "replace-before-commit"
		if late {
			name = "replace-before-rename"
		}
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "target.bin")
			fcTestMustWrite(t, target, "old-good")
			stage, err := fc.NewStage(target)
			if err != nil {
				t.Fatal(err)
			}
			defer stage.Abort()
			if err := stage.WriteAll([]byte("same")); err != nil {
				t.Fatal(err)
			}
			if err := stage.Close(); err != nil {
				t.Fatal(err)
			}
			// Keep the original inode alive even on filesystems that recycle
			// it immediately. Matching content alone cannot prove ownership.
			swap := func() error {
				if err := os.Rename(stage.Path(), stage.Path()+".old"); err != nil {
					t.Fatal(err)
				}
				fcTestMustWrite(t, stage.Path(), "same")
				return nil
			}
			exp := CommitExpectation{WantSize: 4}
			if late {
				exp.BeforeReplace = swap
			} else {
				swap()
			}
			res := stage.Commit(exp)
			if res.Outcome != CommitNotCommitted || res.Err == nil || !strings.Contains(res.Err.Error(), "no longer belongs") {
				t.Fatalf("commit with replaced stage = %+v", res)
			}
			if fcTestMustRead(t, target) != "old-good" || fcTestMustRead(t, stage.Path()) != "same" {
				t.Fatal("commit changed target or replacement")
			}
		})
	}

	t.Run("abort-never-removes-stranger-at-old-temp-path", func(t *testing.T) {
		stage, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := stage.WriteAll([]byte("staged-data")); err != nil {
			t.Fatal(err)
		}
		temp := stage.Path()
		if err := stage.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(temp); err != nil {
			t.Fatal(err)
		}
		fcTestMustWrite(t, temp, "stranger-recreated-this")
		before := removeCalls.Load()
		err = stage.Abort()
		if err == nil || !strings.Contains(err.Error(), "no longer belongs") {
			t.Fatalf("Abort with replaced staging path = %v, want ownership diagnostic", err)
		}
		if removeCalls.Load() != before {
			t.Fatalf("Abort called Remove on a file it no longer owns: %d -> %d", before, removeCalls.Load())
		}
		if got := fcTestMustRead(t, temp); got != "stranger-recreated-this" {
			t.Fatalf("stranger file changed by Abort: %q", got)
		}
		err2 := stage.Abort()
		if (err2 == nil) != (err == nil) || (err2 != nil && err2.Error() != err.Error()) {
			t.Fatalf("second Abort diagnostic = %v, want stable %v", err2, err)
		}
		if removeCalls.Load() != before {
			t.Fatalf("second Abort retried Remove: %d -> %d", before, removeCalls.Load())
		}
		if got := fcTestMustRead(t, target); got != "old-good" {
			t.Fatalf("target after refused cleanup = %q", got)
		}
		_ = os.Remove(temp) // test cleanup of the stranger file
	})

	t.Run("abort-after-commit-is-noop", func(t *testing.T) {
		stage, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := stage.WriteAll([]byte("committed-data")); err != nil {
			t.Fatal(err)
		}
		res := stage.Commit(CommitExpectation{WantSize: 14, WantSHA: fcTestSHA("committed-data")})
		if !res.OK() {
			t.Fatalf("commit = %+v", res)
		}
		before := removeCalls.Load()
		if err := stage.Abort(); err != nil {
			t.Fatalf("Abort after commit: %v", err)
		}
		if removeCalls.Load() != before {
			t.Fatalf("Abort after commit called Remove: %d -> %d", before, removeCalls.Load())
		}
		if got := fcTestMustRead(t, target); got != "committed-data" {
			t.Fatalf("target after post-commit Abort = %q", got)
		}
		if names := fcTestDirNames(t, dir); len(names) != 2 || !names["target.bin"] || !names["neighbor.txt"] {
			t.Fatalf("unexpected files after commit: %v", names)
		}
	})
}

func TestN11FileCommitCleanupFailureStableDiagnostic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	fcTestMustWrite(t, target, "old-good")
	ops := DefaultFileCommitOps()
	var removeCalls atomic.Int32
	origRemove := ops.Remove
	ops.Remove = func(path string) error {
		removeCalls.Add(1)
		if path != target {
			return errors.New("injected remove failure")
		}
		return origRemove(path)
	}
	fc := NewFileCommitter(ops)
	stage, err := fc.NewStage(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.WriteAll([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	res := stage.Commit(CommitExpectation{WantSize: 4, WantSHA: fcTestSHA("other")})
	if res.Outcome != CommitNotCommitted || res.Err == nil || res.CleanupErr == nil {
		t.Fatalf("result = %+v, want not-committed with cleanup diagnostic", res)
	}
	if !strings.Contains(res.Err.Error(), "sha256 mismatch") || !strings.Contains(res.CleanupErr.Error(), "remove staging file") {
		t.Fatalf("diagnostics = err:%v cleanup:%v", res.Err, res.CleanupErr)
	}
	if got := fcTestMustRead(t, target); got != "old-good" {
		t.Fatalf("target changed on failed commit: %q", got)
	}
	if _, serr := os.Stat(stage.Path()); serr != nil {
		t.Fatalf("expected owned temp to remain after cleanup failure: %v", serr)
	}
	calls := removeCalls.Load()
	err2 := stage.Abort()
	if err2 == nil || !strings.Contains(err2.Error(), "remove staging file") {
		t.Fatalf("Abort after failed commit = %v, want stored cleanup diagnostic", err2)
	}
	if removeCalls.Load() != calls {
		t.Fatalf("Abort retried cleanup after terminal commit: %d -> %d", calls, removeCalls.Load())
	}
}

// TestN11FileCommitOpsAreInstanceScoped proves injected ops/clock belong to one
// FileCommitter instance and do not change another instance's behavior.
func TestN11FileCommitOpsAreInstanceScoped(t *testing.T) {
	dir := t.TempDir()
	targetFail := filepath.Join(dir, "fail.bin")
	targetOK := filepath.Join(dir, "ok.bin")
	fcTestMustWrite(t, targetFail, "old-fail")
	fcTestMustWrite(t, targetOK, "old-ok")
	fixed := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	opsFail := DefaultFileCommitOps()
	opsFail.Rename = func(string, string) error { return errors.New("injected rename failure") }
	opsFail.Now = func() time.Time { return fixed }
	fcFail := NewFileCommitter(opsFail)
	fcOK := NewFileCommitter(DefaultFileCommitOps())

	sf, err := fcFail.NewStage(targetFail)
	if err != nil {
		t.Fatal(err)
	}
	so, err := fcOK.NewStage(targetOK)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.WriteAll([]byte("new-fail")); err != nil {
		t.Fatal(err)
	}
	if err := so.WriteAll([]byte("new-ok")); err != nil {
		t.Fatal(err)
	}
	rf := sf.Commit(CommitExpectation{WantSize: 8, WantSHA: fcTestSHA("new-fail")})
	ro := so.Commit(CommitExpectation{WantSize: 6, WantSHA: fcTestSHA("new-ok")})
	if rf.Outcome != CommitNotCommitted || rf.At != fixed {
		t.Fatalf("failing instance result = %+v", rf)
	}
	if !ro.OK() {
		t.Fatalf("other instance was affected by injected ops: %+v", ro)
	}
	if ro.At.Equal(fixed) {
		t.Logf("second instance used its own clock (not the injected fixed clock of the failing instance)")
	}
	if got := fcTestMustRead(t, targetFail); got != "old-fail" {
		t.Fatalf("failed target = %q", got)
	}
	if got := fcTestMustRead(t, targetOK); got != "new-ok" {
		t.Fatalf("ok target = %q", got)
	}
}

func TestN11FileCommitScratchAndAdopt(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	fcTestMustWrite(t, target, "old-good")
	fc := NewFileCommitter(DefaultFileCommitOps())

	t.Run("scratch-is-owned-and-not-committable", func(t *testing.T) {
		scratch, err := fc.NewScratch(dir, ".rx-*.gz")
		if err != nil {
			t.Fatal(err)
		}
		if scratch.Target() != "" {
			t.Fatalf("scratch target = %q", scratch.Target())
		}
		if err := scratch.WriteAll([]byte("gzbytes")); err != nil {
			t.Fatal(err)
		}
		res := scratch.Commit(CommitExpectation{WantSize: 7, WantSHA: fcTestSHA("gzbytes")})
		if res.Outcome != CommitNotCommitted || res.Err == nil {
			t.Fatalf("scratch commit = %+v, want not-committed", res)
		}
		if err := scratch.Abort(); err != nil {
			t.Fatalf("scratch Abort: %v", err)
		}
		if names := fcTestDirNames(t, dir); len(names) != 1 || !names["target.bin"] {
			t.Fatalf("scratch leftovers: %v", names)
		}
	})

	t.Run("adopt-existing-exclusive-stage", func(t *testing.T) {
		f, err := os.CreateTemp(dir, ".adopted-*")
		if err != nil {
			t.Fatal(err)
		}
		stagePath := f.Name()
		if _, err := f.WriteString("adopted-data"); err != nil {
			t.Fatal(err)
		}
		stage, err := fc.AdoptStage(target, stagePath, f, FileSnapshot{})
		if err != nil {
			t.Fatal(err)
		}
		res := stage.Commit(CommitExpectation{WantSize: 12, WantSHA: fcTestSHA("adopted-data")})
		if !res.OK() {
			t.Fatalf("adopted commit = %+v", res)
		}
		if got := fcTestMustRead(t, target); got != "adopted-data" {
			t.Fatalf("target = %q", got)
		}
		if _, werr := f.Write([]byte("x")); werr == nil {
			t.Fatal("adopted handle was not closed by Commit")
		}
	})

	t.Run("adopt-rejects-other-directory", func(t *testing.T) {
		other := t.TempDir()
		f, err := os.CreateTemp(other, ".adopted-*")
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if _, err := fc.AdoptStage(target, f.Name(), nil, FileSnapshot{}); err == nil {
			t.Fatal("AdoptStage accepted a staging file outside the target directory")
		}
	})
}

func fcTestMetadataOnlySnapshot(t *testing.T, path string) FileSnapshot {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	return FileSnapshot{
		Known: true, Exists: true, IsRegular: fi.Mode().IsRegular(),
		Size: fi.Size(), ModTimeNS: fi.ModTime().UnixNano(), Mode: fi.Mode(),
	}
}

// TestN11FileCommitMetadataOnlyBaselineHardening covers the B7a audit finding:
// a caller-supplied baseline for an existing regular target must never be
// accepted without a SHA (or the constructor must immediately bind one).
// Metadata-only baselines allow a concurrent same-size/same-mtime content edit
// to be silently overwritten. The test accepts either fail-closed rejection or
// SHA binding; if binding is used, the same-size/same-mtime edit must conflict
// and preserve the edited target and neighbor bytes.
func TestN11FileCommitMetadataOnlyBaselineHardening(t *testing.T) {
	mutateSameSize := func(initial string) string {
		if len(initial) == 0 {
			return "X"
		}
		return "X" + initial[1:]
	}
	const initial = "old-baseline"
	const staged = "new-content!"

	t.Run("new-stage-with-metadata-only-baseline", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.bin")
		neighbor := filepath.Join(dir, "neighbor.txt")
		fcTestMustWrite(t, target, initial)
		fcTestMustWrite(t, neighbor, FileCommitContractSentinel)
		fc := NewFileCommitter(DefaultFileCommitOps())
		meta := fcTestMetadataOnlySnapshot(t, target)
		if !meta.Known || !meta.Exists || !meta.IsRegular || meta.HasSHA || meta.SHA256 != "" {
			t.Fatalf("test setup: baseline must be known existing regular without sha: %+v", meta)
		}
		stage, err := fc.NewStageWithBaseline(target, meta)
		if err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "sha256") {
				t.Fatalf("metadata-only baseline rejection should mention sha256: %v", err)
			}
			if got := fcTestMustRead(t, target); got != initial {
				t.Fatalf("rejected baseline changed target: %q", got)
			}
			if names := fcTestDirNames(t, dir); len(names) != 2 || !names["target.bin"] || !names["neighbor.txt"] {
				t.Fatalf("rejected baseline left staging files: %v", names)
			}
		} else {
			// Binding is acceptable only if the baseline now carries a SHA.
			if !stage.Baseline().HasSHA || stage.Baseline().SHA256 == "" {
				t.Fatalf("metadata-only baseline accepted without binding sha256: %+v", stage.Baseline())
			}
			if stage.Baseline().SHA256 != fcTestSHA(initial) {
				t.Fatalf("bound baseline sha = %q, want %q", stage.Baseline().SHA256, fcTestSHA(initial))
			}
			if err := stage.WriteAll([]byte(staged)); err != nil {
				t.Fatal(err)
			}
			oldInfo, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			fcTestMustWrite(t, target, mutateSameSize(initial))
			if err := os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
				t.Fatal(err)
			}
			res := stage.Commit(CommitExpectation{WantSize: int64(len(staged)), WantSHA: fcTestSHA(staged)})
			if res.Outcome != CommitConflict {
				t.Fatalf("same-size/same-mtime content edit after metadata-only baseline was not conflicted: %+v", res)
			}
			if got := fcTestMustRead(t, target); got != mutateSameSize(initial) {
				t.Fatalf("concurrent same-size/same-mtime edit overwritten: %q", got)
			}
		}
		if got := fcTestMustRead(t, neighbor); got != FileCommitContractSentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		if n := commitTargetLockCount(); n != 0 {
			t.Fatalf("target lock entries not reclaimed: %d", n)
		}
	})

	t.Run("adopt-stage-with-metadata-only-baseline", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.bin")
		neighbor := filepath.Join(dir, "neighbor.txt")
		fcTestMustWrite(t, target, initial)
		fcTestMustWrite(t, neighbor, FileCommitContractSentinel)
		fc := NewFileCommitter(DefaultFileCommitOps())
		meta := fcTestMetadataOnlySnapshot(t, target)
		f, err := os.CreateTemp(dir, ".adopt-*")
		if err != nil {
			t.Fatal(err)
		}
		stagePath := f.Name()
		if _, err := f.WriteString(staged); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		// Reopen an exclusive handle for adoption; node uploads adopt an open handle.
		h, err := os.OpenFile(stagePath, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		stage, err := fc.AdoptStage(target, stagePath, h, meta)
		if err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "sha256") {
				t.Fatalf("metadata-only adopted baseline rejection should mention sha256: %v", err)
			}
			_ = h.Close()
			_ = os.Remove(stagePath)
			if got := fcTestMustRead(t, target); got != initial {
				t.Fatalf("rejected adopted baseline changed target: %q", got)
			}
		} else {
			if !stage.Baseline().HasSHA || stage.Baseline().SHA256 == "" {
				t.Fatalf("metadata-only adopted baseline accepted without binding sha256: %+v", stage.Baseline())
			}
			oldInfo, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			fcTestMustWrite(t, target, mutateSameSize(initial))
			if err := os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
				t.Fatal(err)
			}
			res := stage.Commit(CommitExpectation{WantSize: int64(len(staged)), WantSHA: fcTestSHA(staged)})
			if res.Outcome != CommitConflict {
				t.Fatalf("same-size/same-mtime content edit with metadata-only adopted baseline was not conflicted: %+v", res)
			}
			if got := fcTestMustRead(t, target); got != mutateSameSize(initial) {
				t.Fatalf("concurrent same-size/same-mtime edit overwritten through adopted stage: %q", got)
			}
		}
		if got := fcTestMustRead(t, neighbor); got != FileCommitContractSentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
	})

	t.Run("auto-baseline-same-size-mtime-edit-conflicts", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.bin")
		neighbor := filepath.Join(dir, "neighbor.txt")
		fcTestMustWrite(t, target, initial)
		fcTestMustWrite(t, neighbor, FileCommitContractSentinel)
		fc := NewFileCommitter(DefaultFileCommitOps())
		stage, err := fc.NewStage(target)
		if err != nil {
			t.Fatal(err)
		}
		if !stage.Baseline().HasSHA {
			t.Fatalf("auto baseline must include sha256: %+v", stage.Baseline())
		}
		if err := stage.WriteAll([]byte(staged)); err != nil {
			t.Fatal(err)
		}
		oldInfo, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		fcTestMustWrite(t, target, mutateSameSize(initial))
		if err := os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
			t.Fatal(err)
		}
		res := stage.Commit(CommitExpectation{WantSize: int64(len(staged)), WantSHA: fcTestSHA(staged)})
		if res.Outcome != CommitConflict || !errors.Is(res.Err, ErrCommitConflict) {
			t.Fatalf("same-size/same-mtime content edit must conflict: %+v", res)
		}
		if got := fcTestMustRead(t, target); got != mutateSameSize(initial) {
			t.Fatalf("concurrent same-size/same-mtime edit overwritten: %q", got)
		}
		if got := fcTestMustRead(t, neighbor); got != FileCommitContractSentinel {
			t.Fatalf("neighbor changed: %q", got)
		}
		if names := fcTestDirNames(t, dir); len(names) != 2 || !names["target.bin"] || !names["neighbor.txt"] {
			t.Fatalf("leftover staging file after conflict: %v", names)
		}
	})
}
