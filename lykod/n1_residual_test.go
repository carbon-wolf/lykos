//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// n1MakeDirLink creates a directory symlink, or a junction on Windows when
// symlink creation is unavailable without developer mode.
func n1MakeDirLink(t *testing.T, link, target string) {
	t.Helper()
	// Prefer a directory junction: it works without symlink privileges on Windows
	// and is still reported as a reparse point / ModeSymlink by os.Lstat.
	out, jerr := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if jerr == nil {
		return
	}
	if serr := os.Symlink(target, link); serr == nil {
		return
	} else {
		t.Skipf("cannot create junction or symlink: %v / %s / %v", jerr, strings.TrimSpace(string(out)), serr)
	}
}

func n1FileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func TestN1TarCommitPreflightRejectsJunctionTraversalBeforeMutating(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	n1MakeDirLink(t, filepath.Join(root, "sub"), outside)

	// Old file that would be replaced by an earlier archive entry if the
	// implementation checked entries one-by-one while committing.
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(parent, "stage")
	if err := os.MkdirAll(filepath.Join(stage, "sub", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "a.txt"), []byte("NEW-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "sub", "inner", "x.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := commitTarStaging(stage, root)
	if err == nil {
		t.Fatal("commit through a junction/symlink directory must be rejected")
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "symlink") && !strings.Contains(msg, "reparse") {
		t.Fatalf("error should explain symlink/reparse refusal, got %v", err)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "OLD-A" {
		t.Fatalf("preflight must reject before mutating any target file; a.txt = %q", got)
	}
	if n1FileExists(filepath.Join(outside, "inner")) {
		t.Fatal("commit created a directory outside root through the junction")
	}
	ents, rerr := os.ReadDir(outside)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 0 {
		t.Fatalf("commit wrote outside root through junction: %v", ents)
	}
}

// TestN1TarCommitPreflightRejectsSymlinkTraversal covers real directory symlinks
// (a different reparse tag than junctions) when the environment allows creating them.
func TestN1TarCommitPreflightRejectsSymlinkTraversal(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "sub")); err != nil {
		t.Skipf("directory symlinks unavailable in this environment: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(parent, "stage")
	if err := os.MkdirAll(filepath.Join(stage, "sub", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "a.txt"), []byte("NEW-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "sub", "inner", "x.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := commitTarStaging(stage, root)
	if err == nil {
		t.Fatal("commit through a symlink directory must be rejected")
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "symlink") && !strings.Contains(low, "reparse") {
		t.Fatalf("error should explain symlink/reparse refusal, got %v", err)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "OLD-A" {
		t.Fatalf("preflight must reject before mutating any target file; a.txt = %q", got)
	}
	if n1FileExists(filepath.Join(outside, "inner")) {
		t.Fatal("commit created a directory outside root through the symlink")
	}

	// A staging tree containing a real symlink must also be refused.
	stageSym := filepath.Join(parent, "stage-sym")
	if err := os.MkdirAll(stageSym, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageSym, "keep.txt"), []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(stageSym, "junk")); err != nil {
		t.Fatalf("create symlink inside staging: %v", err)
	}
	root2 := filepath.Join(parent, "root2")
	if err := os.MkdirAll(root2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stageSym, root2); err == nil {
		t.Fatal("staging tree containing a symlink must be rejected")
	}
	if n1FileExists(filepath.Join(root2, "keep.txt")) || n1FileExists(filepath.Join(root2, "junk")) {
		t.Fatal("rejected staging tree still mutated the target")
	}

	// A symlink root itself must also be refused.
	rootLink := filepath.Join(parent, "rootlink")
	if err := os.Symlink(outside, rootLink); err != nil {
		t.Fatalf("create root symlink: %v", err)
	}
	stage3 := filepath.Join(parent, "stage3")
	if err := os.MkdirAll(stage3, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage3, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage3, rootLink); err == nil {
		t.Fatal("commit into a root symlink must be rejected")
	}
	if n1FileExists(filepath.Join(outside, "new.txt")) {
		t.Fatal("commit followed a symlinked root and wrote outside")
	}
}

func TestN1TarCommitPreflightRejectsRootLinksAndFiles(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	rootLink := filepath.Join(parent, "rootlink")
	n1MakeDirLink(t, rootLink, outside)
	stage := filepath.Join(parent, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage, rootLink); err == nil {
		t.Fatal("commit into a root that is itself a junction/symlink must be rejected")
	}
	if n1FileExists(filepath.Join(outside, "new.txt")) {
		t.Fatal("commit followed a linked root and wrote outside")
	}

	rootFile := filepath.Join(parent, "rootfile")
	if err := os.WriteFile(rootFile, []byte("OLD-FILE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage, rootFile); err == nil {
		t.Fatal("commit into a non-directory root must be rejected")
	}
	if got := n1Read(t, rootFile); got != "OLD-FILE" {
		t.Fatalf("non-directory root was modified: %q", got)
	}
}

func TestN1TarCommitPreflightRejectsContainsSymlinkInStaging(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	stage := filepath.Join(parent, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	// A staging tree must never contain links (e.g. tampered temp dir); commit
	// must refuse it and leave the target tree untouched.
	n1MakeDirLink(t, filepath.Join(stage, "junk"), outside)
	if err := commitTarStaging(stage, root); err == nil {
		t.Fatal("staging tree containing a junction/symlink must be rejected")
	}
	if got := n1Read(t, filepath.Join(root, "keep.txt")); got != "KEEP" {
		t.Fatalf("rejected staging tree changed target: %q", got)
	}
	if n1FileExists(filepath.Join(root, "junk")) {
		t.Fatal("rejected staging junction was moved into target")
	}
	ents, rerr := os.ReadDir(outside)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 0 {
		t.Fatalf("rejected staging tree wrote outside: %v", ents)
	}
}

func TestN1TarCommitPreflightRejectsConflictsAndAllowsRealDirs(t *testing.T) {
	// Conflict 1: a file entry whose destination already exists as a directory.
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(filepath.Join(root, "t.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(parent, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "t.txt"), []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage, root); err == nil {
		t.Fatal("file entry replacing an existing directory must be rejected")
	}
	if fi, serr := os.Lstat(filepath.Join(root, "t.txt")); serr != nil || !fi.IsDir() {
		t.Fatalf("existing directory conflict was altered: fi=%v err=%v", fi, serr)
	}

	// Conflict 2: a directory entry whose destination already exists as a file.
	root2 := filepath.Join(parent, "root2")
	if err := os.MkdirAll(root2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root2, "sub"), []byte("OLD-SUB"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage2 := filepath.Join(parent, "stage2")
	if err := os.MkdirAll(filepath.Join(stage2, "sub", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage2, root2); err == nil {
		t.Fatal("directory entry replacing an existing file must be rejected")
	}
	if got := n1Read(t, filepath.Join(root2, "sub")); got != "OLD-SUB" {
		t.Fatalf("existing file at directory destination was modified: %q", got)
	}

	// Regression: real nested dirs (including empty ones) and files still commit.
	root3 := filepath.Join(parent, "root3")
	if err := os.MkdirAll(root3, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root3, "a.txt"), []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root3, "keep.txt"), []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage3 := filepath.Join(parent, "stage3")
	if err := os.MkdirAll(filepath.Join(stage3, "empty", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stage3, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage3, "a.txt"), []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage3, "sub", "b.txt"), []byte("B"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage3, root3); err != nil {
		t.Fatalf("real directory tree commit must succeed: %v", err)
	}
	if got := n1Read(t, filepath.Join(root3, "a.txt")); got != "NEW" {
		t.Fatalf("a.txt = %q, want NEW", got)
	}
	if got := n1Read(t, filepath.Join(root3, "keep.txt")); got != "KEEP" {
		t.Fatalf("unrelated keep.txt changed: %q", got)
	}
	if got := n1Read(t, filepath.Join(root3, "sub", "b.txt")); got != "B" {
		t.Fatalf("sub/b.txt = %q, want B", got)
	}
	for _, d := range []string{"empty", filepath.Join("empty", "deep")} {
		if fi, serr := os.Lstat(filepath.Join(root3, d)); serr != nil || !fi.IsDir() {
			t.Fatalf("empty directory %s missing: fi=%v err=%v", d, fi, serr)
		}
	}

	// A not-yet-existing root is created and committed normally.
	rootNew := filepath.Join(parent, "newroot")
	stage4 := filepath.Join(parent, "stage4")
	if err := os.MkdirAll(filepath.Join(stage4, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage4, "x", "y.txt"), []byte("Y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage4, rootNew); err != nil {
		t.Fatalf("commit into new root must succeed: %v", err)
	}
	if got := n1Read(t, filepath.Join(rootNew, "x", "y.txt")); got != "Y" {
		t.Fatalf("new root file = %q, want Y", got)
	}
	// Errors from a failing preflight must not leave partially created target dirs.
	rootFail := filepath.Join(parent, "rootfail")
	outside := t.TempDir()
	if err := os.MkdirAll(rootFail, 0o755); err != nil {
		t.Fatal(err)
	}
	n1MakeDirLink(t, filepath.Join(rootFail, "sub"), outside)
	stage5 := filepath.Join(parent, "stage5")
	if err := os.MkdirAll(filepath.Join(stage5, "sub", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := commitTarStaging(stage5, rootFail); err == nil {
		t.Fatal("junction traversal must be rejected")
	}
	if n1FileExists(filepath.Join(outside, "inner")) {
		t.Fatal("rejected commit created a directory outside root")
	}
}

// ---------- tar commit preflight helpers ----------

func TestN1TarPathPreflightHelpers(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "tmp", "lykod-root")
	badPaths := []string{
		"", "../evil", "a/../../evil", "/abs/evil", `C:\evil`, `\\server\share\evil`,
		"a/./b", "a//b", "a\nb", "a\x00b", "a:b",
	}
	for _, bad := range badPaths {
		if _, err := tarCanonicalRelPath(bad); err == nil {
			t.Fatalf("unsafe relative path %q accepted", bad)
		}
	}
	for in, want := range map[string]string{
		"a.txt": "a.txt", "sub/f.txt": "sub/f.txt", `sub\f.txt`: "sub/f.txt", "sub/": "sub",
	} {
		got, err := tarCanonicalRelPath(in)
		if err != nil || got != want {
			t.Fatalf("tarCanonicalRelPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if !tarPathInsideRoot(root, filepath.Join(root, "a", "b")) {
		t.Fatal("strict child path reported outside root")
	}
	for _, outside := range []string{
		root,
		filepath.Join(root, "..", "evil"),
		filepath.Join(filepath.Dir(root), "other", "x"),
	} {
		if tarPathInsideRoot(root, outside) {
			t.Fatalf("path %q reported inside root", outside)
		}
	}

	// Direct preflight helpers must reject link components and non-regular files.
	parent := t.TempDir()
	realRoot := filepath.Join(parent, "root")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	n1MakeDirLink(t, filepath.Join(realRoot, "sub"), outside)
	if err := tarEnsureDirTarget(realRoot, filepath.Join(realRoot, "sub", "inner")); err == nil {
		t.Fatal("tarEnsureDirTarget accepted a junction component")
	}
	if err := tarEnsureFileTarget(realRoot, filepath.Join(realRoot, "sub", "x.txt")); err == nil {
		t.Fatal("tarEnsureFileTarget accepted a junction parent")
	}
	if err := tarEnsureDirTarget(realRoot, filepath.Join(realRoot, "sub")); err == nil {
		t.Fatal("tarEnsureDirTarget accepted a junction as the target directory")
	}
	if err := os.WriteFile(filepath.Join(realRoot, "plain"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := tarEnsureFileTarget(realRoot, filepath.Join(realRoot, "plain", "nested")); err == nil {
		t.Fatal("tarEnsureFileTarget accepted a regular file as parent component")
	}
	if err := tarEnsureDirTarget(realRoot, filepath.Join(realRoot, "new", "inner")); err != nil {
		t.Fatalf("missing directory tail must be allowed: %v", err)
	}
}

func TestN1TarPutJunctionTraversalRejectedEndToEnd(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	n1MakeDirLink(t, filepath.Join(root, "sub"), outside)

	stream := n1MakeTarStream(t, map[string]string{
		"a.txt":           "NEW-A",
		"sub/inner/x.txt": "X",
		"ok/other.txt":    "OK",
	})
	a := n1Agent()
	a.handle(&wa.Msg{T: "tarput", ID: "tp-junc", Path: root, Size: int64(len(stream)), SHA256: n1SHA(stream)})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected tarput fack: %+v", fack)
	}
	n1SendChunks(a, "tp-junc", stream, 29)
	a.handle(&wa.Msg{T: "fend", ID: "tp-junc", Size: int64(len(stream)), SHA256: n1SHA(stream)})
	rep := n1NextReply(t, a)
	if rep.T != "err" || rep.ID != "tp-junc" {
		t.Fatalf("tarput through junction must fail at commit, got %+v", rep)
	}
	low := strings.ToLower(rep.Msg)
	if !strings.Contains(low, "symlink") && !strings.Contains(low, "reparse") {
		t.Fatalf("commit error should mention symlink/reparse: %q", rep.Msg)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "OLD-A" {
		t.Fatalf("rejected commit changed a.txt: %q", got)
	}
	if n1FileExists(filepath.Join(root, "ok")) {
		t.Fatal("preflight failure still created a new target directory")
	}
	ents, rerr := os.ReadDir(outside)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 0 {
		t.Fatalf("tarput wrote outside root through junction: %v", ents)
	}
	// The pre-existing junction entry itself remains (WalkDir does not descend
	// into it) and no staging directory is left behind.
	n1WantFiles(t, parent, "dest/a.txt", "dest/sub")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("rejected commit left %d uploads", n)
	}
}

// ---------- update_stage registration ----------

func n1UpdateStageAgent(t *testing.T, dir string) *agent {
	t.Helper()
	exe := filepath.Join(dir, "lykod.exe")
	old := updateExecutable
	t.Cleanup(func() { updateExecutable = old })
	updateExecutable = func() (string, error) { return exe, nil }
	return n1Agent()
}

func TestN1UpdateStageDuplicateIDRejectedAndExistingKept(t *testing.T) {
	dir := t.TempDir()
	a := n1UpdateStageAgent(t, dir)
	keepPath := filepath.Join(dir, "keep.part")
	kf, err := os.Create(keepPath)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.uploads["u-dup"] = &upload{f: kf, p: keepPath, lastActive: time.Now()}
	a.mu.Unlock()

	a.handle(&wa.Msg{T: "update_stage", ID: "u-dup", Size: 5, SHA256: n1SHAStr("hello")})
	m := n1NextReply(t, a)
	if m.T != "err" || m.ID != "u-dup" {
		t.Fatalf("duplicate update_stage id must be rejected explicitly, got %+v", m)
	}
	// The candidate staging temp must be cleaned up instead of leaking.
	ents, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 1 || ents[0].Name() != "keep.part" {
		t.Fatalf("duplicate update_stage left temp files: %v", ents)
	}
	// The original upload must remain intact and usable.
	a.handle(&wa.Msg{T: "fchunk", ID: "u-dup", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-dup"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || fend.ID != "u-dup" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("existing upload was disturbed by duplicate update_stage: %+v", fend)
	}
	if got := n1Read(t, keepPath); got != "hello" {
		t.Fatalf("existing upload data = %q, want hello", got)
	}
}

func TestN1UpdateStageExpectedDigestAndSizeEnforced(t *testing.T) {
	dir := t.TempDir()
	a := n1UpdateStageAgent(t, dir)

	// Wrong digest: the control states Size=5/SHA(hello) but sends "world".
	a.handle(&wa.Msg{T: "update_stage", ID: "u-sha", Size: 5, SHA256: n1SHAStr("hello")})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || fack.ID != "u-sha" || !fack.OK || filepath.Dir(fack.Path) != dir {
		t.Fatalf("unexpected update_stage fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-sha", D: n1B64("world")})
	a.handle(&wa.Msg{T: "fend", ID: "u-sha"})
	m := n1NextReply(t, a)
	if m.T != "err" || !strings.Contains(strings.ToLower(m.Msg), "sha256") {
		t.Fatalf("update_stage expected digest must be enforced, got %+v", m)
	}
	if _, serr := os.Stat(fack.Path); !os.IsNotExist(serr) {
		t.Fatalf("digest-failed update stage left temp file: %v", serr)
	}
	n1WantFiles(t, dir)
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("digest-failed update stage left %d uploads", n)
	}

	// Wrong size: the control states Size=10 but only 5 bytes arrive.
	a.handle(&wa.Msg{T: "update_stage", ID: "u-size", Size: 10, SHA256: n1SHAStr("hello")})
	fack = n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK || fack.ID != "u-size" {
		t.Fatalf("unexpected update_stage fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-size", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-size"})
	m = n1NextReply(t, a)
	low := strings.ToLower(m.Msg)
	if m.T != "err" || (!strings.Contains(low, "length") && !strings.Contains(low, "size")) {
		t.Fatalf("update_stage expected size must be enforced, got %+v", m)
	}
	if _, serr := os.Stat(fack.Path); !os.IsNotExist(serr) {
		t.Fatalf("size-failed update stage left temp file: %v", serr)
	}
	n1WantFiles(t, dir)
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("size-failed update stage left %d uploads", n)
	}

	// Matching size/digest succeeds and keeps the staged file for update_apply.
	a.handle(&wa.Msg{T: "update_stage", ID: "u-ok", Size: 5, SHA256: n1SHAStr("hello")})
	fack = n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK || fack.ID != "u-ok" {
		t.Fatalf("unexpected update_stage fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-ok", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-ok"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || fend.ID != "u-ok" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("valid update stage failed: %+v", fend)
	}
	if got := n1Read(t, fack.Path); got != "hello" {
		t.Fatalf("staged update file = %q, want hello", got)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("successful update stage left %d uploads", n)
	}
}

func TestN1UpdateStageDisconnectIdleAndSendFailureCleanup(t *testing.T) {
	dir := t.TempDir()
	a := n1UpdateStageAgent(t, dir)

	// Disconnect cleanup closes the handle and deletes the staged temp file.
	a.handle(&wa.Msg{T: "update_stage", ID: "u-disc", Size: 5, SHA256: n1SHAStr("hello")})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-disc", D: n1B64("hel")})
	a.cleanupUploadsOnDisconnect()
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("disconnect left %d update uploads", n)
	}
	if _, serr := os.Stat(fack.Path); !os.IsNotExist(serr) {
		t.Fatalf("disconnect left update temp file: %v", serr)
	}
	n1WantFiles(t, dir)

	// Idle sweep must use the registration time, not an uninitialised timestamp:
	// sweep right after fack, before any chunk can refresh lastActive.
	a.handle(&wa.Msg{T: "update_stage", ID: "u-idle", Size: 5, SHA256: n1SHAStr("hello")})
	fack = n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	a.sweepIdleUploads(time.Now().Add(2*uploadIdleTimeout+time.Second), uploadIdleTimeout)
	m := n1NextReply(t, a)
	if m.T != "err" || m.ID != "u-idle" || !strings.Contains(m.Msg, "idle") {
		t.Fatalf("idle update stage must be swept, got %+v", m)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("idle sweep left %d update uploads", n)
	}
	if _, serr := os.Stat(fack.Path); !os.IsNotExist(serr) {
		t.Fatalf("idle sweep left update temp file: %v", serr)
	}
	n1WantFiles(t, dir)

	// A failed fack send must roll back the registration and temp file.
	a.conn = nil
	a.handle(&wa.Msg{T: "update_stage", ID: "u-nosend", Size: 5, SHA256: n1SHAStr("hello")})
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("failed fack send left %d update uploads", n)
	}
	n1WantFiles(t, dir)
}

func TestN1UpdateStageDirectCallRegistersExpectedFields(t *testing.T) {
	dir := t.TempDir()
	a := n1UpdateStageAgent(t, dir)
	m := &wa.Msg{T: "update_stage", ID: "u-direct", Size: 7, SHA256: n1SHAStr("payload")}
	a.doUpdateStage(m)
	fack := n1NextReply(t, a)
	if fack.T != "fack" || fack.ID != "u-direct" || !fack.OK || filepath.Dir(fack.Path) != dir {
		t.Fatalf("unexpected direct update_stage fack: %+v", fack)
	}
	u := n1CurrentUpload(t, a, "u-direct")
	u.mu.Lock()
	stage, expected, expectSet, expectSize := u.stage, u.expected, u.expectSet, u.expectSize
	lastActive, p, closed, failed := u.lastActive, u.p, u.closed, u.failed
	u.mu.Unlock()
	if stage != "" || p != fack.Path || closed || failed {
		t.Fatalf("unexpected direct upload state: stage=%q p=%q closed=%v failed=%v", stage, p, closed, failed)
	}
	if expected != n1SHAStr("payload") || !expectSet || expectSize != 7 {
		t.Fatalf("expected fields not initialised: expected=%q expectSet=%v expectSize=%d", expected, expectSet, expectSize)
	}
	if lastActive.IsZero() {
		t.Fatal("direct update upload must set lastActive at registration")
	}

	// Calling doUpdateStage again with the same id must not replace the first upload
	// and must clean up its own candidate temp file.
	a.doUpdateStage(&wa.Msg{T: "update_stage", ID: "u-direct", Size: 7, SHA256: n1SHAStr("payload")})
	er := n1NextReply(t, a)
	if er.T != "err" || er.ID != "u-direct" {
		t.Fatalf("duplicate direct doUpdateStage must be rejected: %+v", er)
	}
	ents, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 1 || ents[0].Name() != filepath.Base(fack.Path) {
		t.Fatalf("duplicate direct call leaked a temp file: %v", ents)
	}

	a.handle(&wa.Msg{T: "fchunk", ID: "u-direct", D: n1B64("payload")})
	a.handle(&wa.Msg{T: "fend", ID: "u-direct"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || fend.ID != "u-direct" || !fend.OK || fend.Size != 7 || fend.SHA256 != n1SHAStr("payload") {
		t.Fatalf("direct update stage did not complete: %+v", fend)
	}
	if got := n1Read(t, fack.Path); got != "payload" {
		t.Fatalf("staged update file = %q, want payload", got)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("direct update stage left %d uploads", n)
	}
}

func TestN1UpdateStageLegacyWithoutExpectedStillWorks(t *testing.T) {
	dir := t.TempDir()
	a := n1UpdateStageAgent(t, dir)
	// Old control omits Size/SHA256: no expected digest is enforced, but the node
	// still verifies the written byte count and reports the real size/sha256.
	a.doUpdateStage(&wa.Msg{T: "update_stage", ID: "u-legacy"})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || fack.ID != "u-legacy" || !fack.OK {
		t.Fatalf("unexpected legacy update_stage fack: %+v", fack)
	}
	u := n1CurrentUpload(t, a, "u-legacy")
	u.mu.Lock()
	expected, expectSet, expectSize := u.expected, u.expectSet, u.expectSize
	u.mu.Unlock()
	if expected != "" || expectSet || expectSize != 0 {
		t.Fatalf("legacy update must not invent expected fields: expected=%q set=%v size=%d", expected, expectSet, expectSize)
	}
	const data = "legacy-payload"
	a.handle(&wa.Msg{T: "fchunk", ID: "u-legacy", D: n1B64(data)})
	a.handle(&wa.Msg{T: "fend", ID: "u-legacy"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != int64(len(data)) || fend.SHA256 != n1SHAStr(data) {
		t.Fatalf("legacy update stage failed: %+v", fend)
	}
	if got := n1Read(t, fack.Path); got != data {
		t.Fatalf("legacy staged file = %q, want %q", got, data)
	}
}
