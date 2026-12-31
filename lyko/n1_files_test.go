package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const n1DlID = "g-test"

func n1SHA(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func n1B64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func n1RunDl(t *testing.T, local string, offset int64, exp *fileExpectation, timeout time.Duration, doneCh <-chan struct{}, msgs ...wa.Msg) (*wssDownloadResult, error, int) {
	t.Helper()
	ch := make(chan wa.Msg, len(msgs)+4)
	for _, m := range msgs {
		ch <- m
	}
	return runWSSDownload(n1DlID, ch, doneCh, local, "remote/file.bin", offset, timeout, false, exp, nil)
}

func n1DirNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	out := map[string]bool{}
	for _, d := range des {
		out[d.Name()] = true
	}
	return out
}

func n1MustContent(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(b) != want {
		t.Fatalf("%s content = %q, want %q", path, string(b), want)
	}
}

func n1Begin(size, offset int64) wa.Msg {
	return wa.Msg{T: "fbegin", ID: n1DlID, Size: size, Offset: offset, OK: true}
}

func n1Chunk(data string, offset int64, size int64) wa.Msg {
	return wa.Msg{T: "fchunk", ID: n1DlID, D: n1B64(data), Offset: offset, Size: size}
}

func n1End(size int64, sha string) wa.Msg {
	return wa.Msg{T: "fend", ID: n1DlID, Size: size, SHA256: sha, OK: true}
}

func TestN1WSSDownloadSuccessUsesIsolatedTempAndVerifiesReadback(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	createdDir := ""
	createdPath := ""
	oldCreate := wssCreateTemp
	wssCreateTemp = func(d, pattern string) (*os.File, error) {
		f, err := os.CreateTemp(d, pattern)
		if err == nil {
			createdDir, createdPath = d, f.Name()
		}
		return f, err
	}
	t.Cleanup(func() { wssCreateTemp = oldCreate })
	content := "hello world"
	sum := n1SHA(content)
	msgs := []wa.Msg{
		n1Begin(int64(len(content)), 0),
		n1Chunk(content[:5], 0, 5),
		n1Chunk(content[5:], 5, int64(len(content)-5)),
		n1End(int64(len(content)), sum),
	}
	res, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err != nil || code != exitOK {
		t.Fatalf("download failed: err=%v code=%d", err, code)
	}
	if res.Size != int64(len(content)) || res.SHA256 != sum {
		t.Fatalf("result size/sha = %d/%s, want %d/%s", res.Size, res.SHA256, len(content), sum)
	}
	n1MustContent(t, local, content)
	if createdDir != dir {
		t.Fatalf("temp dir = %q, want same dir %q", createdDir, dir)
	}
	if filepath.Clean(filepath.Dir(createdPath)) != filepath.Clean(dir) || createdPath == local {
		t.Fatalf("temp path %q is not an isolated file in %q", createdPath, dir)
	}
	if names := n1DirNames(t, dir); len(names) != 1 || !names["target.bin"] {
		t.Fatalf("leftover files after success: %v", names)
	}
}

func TestN1WSSDownloadIncompleteEndFailsAndKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	// Declared 4 bytes but only one byte delivered; no digest. Old code returned success.
	msgs := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 4, Offset: 0, OK: true},
		{T: "fchunk", ID: n1DlID, D: n1B64("x")},
		{T: "fend", ID: n1DlID, Size: 4, OK: true},
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatalf("incomplete download returned success (code=%d)", code)
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 || !names["target.bin"] {
		t.Fatalf("leftover files after failure: %v", names)
	}
}

func TestN1WSSDownloadMissingDigestFailsAndKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(4, 0),
		n1Chunk("abcd", 0, 4),
		n1End(4, ""),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("download without any digest must not succeed")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("error = %v, want sha256 complaint", err)
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after failure: %v", names)
	}
}

func TestN1WSSDownloadDigestMismatchFailsAndKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(5, 0),
		n1Chunk("hello", 0, 5),
		n1End(5, n1SHA("world")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("digest mismatch must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after failure: %v", names)
	}
}

func TestN1WSSDownloadBadChunkEncodingFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(3, 0),
		{T: "fchunk", ID: n1DlID, D: "!!!not-base64!!!"},
		n1End(3, n1SHA("abc")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("invalid base64 chunk must fail")
	}
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadWrongChunkOffsetFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(6, 0),
		n1Chunk("abc", 0, 3),
		n1Chunk("def", 1, 3), // expected absolute offset is 3
		n1End(6, n1SHA("abcdef")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("wrong chunk offset must fail")
	}
	if !strings.Contains(err.Error(), "offset") {
		t.Fatalf("error = %v, want offset complaint", err)
	}
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadChunkSizeFieldMismatchFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	msgs := []wa.Msg{
		n1Begin(6, 0),
		n1Chunk("abcdef", 0, 5), // field says 5, decoded is 6
		n1End(6, n1SHA("abcdef")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("chunk size field mismatch must fail")
	}
	if names := n1DirNames(t, dir); len(names) != 0 {
		t.Fatalf("temp leftover on failure: %v", names)
	}
}

func TestN1WSSDownloadChunkBeforeBeginFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	msgs := []wa.Msg{
		n1Chunk("abc", 0, 3),
		n1Begin(3, 0),
		n1End(3, n1SHA("abc")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("chunk before fbegin must fail")
	}
	if names := n1DirNames(t, dir); len(names) != 0 {
		t.Fatalf("temp leftover on failure: %v", names)
	}
}

func TestN1WSSDownloadDuplicateBeginFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(3, 0),
		n1Begin(3, 0),
		n1Chunk("abc", 0, 3),
		n1End(3, n1SHA("abc")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("duplicate fbegin must fail")
	}
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadOffsetMismatchFails(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs2 := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 5, Offset: 2, OK: true},
		n1Chunk("cde", 2, 3),
		n1End(5, n1SHA("abcde")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs2...)
	if err == nil || code == exitOK {
		t.Fatal("fbegin offset mismatch on non-resume request must fail")
	}
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadTruncatedAndOversizedFail(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	// Declared 4, received 2, even though digest matches the 2 bytes.
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil,
		n1Begin(4, 0), n1Chunk("ab", 0, 2), n1End(4, n1SHA("ab")))
	if err == nil || code == exitOK {
		t.Fatal("truncated transfer must fail")
	}
	// Fend declared size disagrees with fbegin.
	_, err, code = n1RunDl(t, local, 0, nil, 2*time.Second, nil,
		n1Begin(4, 0), n1Chunk("abcd", 0, 4), n1End(3, n1SHA("abcd")))
	if err == nil || code == exitOK {
		t.Fatal("fend size mismatch must fail")
	}
	// Chunk writes past declared size.
	_, err, code = n1RunDl(t, local, 0, nil, 2*time.Second, nil,
		n1Begin(4, 0), n1Chunk("abc", 0, 3), n1Chunk("de", 3, 2))
	if err == nil || code == exitOK {
		t.Fatal("chunk exceeding declared size must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after failures: %v", names)
	}
}

func TestN1WSSDownloadDuplicateEndStopsAtFirst(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	// First fend is invalid; a second (valid) fend queued behind it must not be used.
	msgs := []wa.Msg{
		n1Begin(4, 0),
		n1Chunk("abcd", 0, 4),
		n1End(4, n1SHA("wrong")),
		n1End(4, n1SHA("abcd")),
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("first invalid fend must fail without processing a duplicate")
	}
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadTimeoutAndConnectionClosedFail(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err, code := n1RunDl(t, local, 0, nil, 80*time.Millisecond, nil, n1Begin(4, 0), n1Chunk("ab", 0, 2))
	if err == nil || code != exitTimeout {
		t.Fatalf("timeout: err=%v code=%d, want timeout", err, code)
	}
	doneCh := make(chan struct{})
	close(doneCh)
	_, err, code = n1RunDl(t, local, 0, nil, 2*time.Second, doneCh)
	if err == nil || code != exitNoAgent {
		t.Fatalf("connection closed: err=%v code=%d, want noAgent", err, code)
	}
	if !strings.Contains(err.Error(), "connection closed") {
		t.Fatalf("error = %v", err)
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after timeout/close: %v", names)
	}
}

func TestN1WSSDownloadShortWriteAndWriteErrorFail(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	oldWrite := wssWriteFile
	t.Cleanup(func() { wssWriteFile = oldWrite })
	wssWriteFile = func(f *os.File, b []byte) (int, error) {
		if len(b) > 1 {
			return f.Write(b[:len(b)-1]) // short write without an error (contract violation)
		}
		return f.Write(b)
	}
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil,
		n1Begin(4, 0), n1Chunk("abcd", 0, 4), n1End(4, n1SHA("abcd")))
	if err == nil || code == exitOK {
		t.Fatal("short write must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after short write: %v", names)
	}

	wssWriteFile = func(f *os.File, b []byte) (int, error) {
		return 0, errors.New("injected disk full")
	}
	_, err, code = n1RunDl(t, local, 0, nil, 2*time.Second, nil,
		n1Begin(4, 0), n1Chunk("abcd", 0, 4), n1End(4, n1SHA("abcd")))
	if err == nil || code == exitOK {
		t.Fatal("write error must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after write error: %v", names)
	}
}

func TestN1WSSDownloadCloseVerifyRenameFailuresKeepOldFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		n1Begin(4, 0), n1Chunk("abcd", 0, 4), n1End(4, n1SHA("abcd")),
	}
	oldClose := wssCloseFile
	t.Cleanup(func() { wssCloseFile = oldClose })
	failed := false
	wssCloseFile = func(f *os.File) error {
		if !failed {
			failed = true
			_ = f.Close()
			return errors.New("injected close failure")
		}
		return f.Close()
	}
	if _, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...); err == nil || code == exitOK {
		t.Fatal("close failure must fail")
	}
	wssCloseFile = oldClose
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after close failure: %v", names)
	}

	oldVerify := wssVerifyTempFile
	t.Cleanup(func() { wssVerifyTempFile = oldVerify })
	wssVerifyTempFile = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
		return 0, "", errors.New("injected readback mismatch")
	}
	if _, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...); err == nil || code == exitOK {
		t.Fatal("readback verification failure must fail")
	}
	wssVerifyTempFile = oldVerify
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after readback failure: %v", names)
	}

	oldRename := wssRenameFile
	t.Cleanup(func() { wssRenameFile = oldRename })
	wssRenameFile = func(from, to string) error { return errors.New("injected rename failure") }
	if _, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...); err == nil || code == exitOK {
		t.Fatal("rename failure must fail")
	}
	wssRenameFile = oldRename
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after rename failure: %v", names)
	}

	oldCreate := wssCreateTemp
	t.Cleanup(func() { wssCreateTemp = oldCreate })
	wssCreateTemp = func(d, pattern string) (*os.File, error) { return nil, errors.New("injected create failure") }
	if _, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...); err == nil || code == exitOK {
		t.Fatal("create failure must fail")
	}
	wssCreateTemp = oldCreate
	n1MustContent(t, local, "old-good")
}

func TestN1WSSDownloadResumeVerifiesPrefixAndFullDigest(t *testing.T) {
	const prefix = "ABCDEF"
	const suffix = "GHIJ"
	full := prefix + suffix
	fullSHA := n1SHA(full)
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte(prefix), 0644); err != nil {
		t.Fatal(err)
	}
	// New node: fbegin carries prefix SHA (E) and full SHA; chunk offset is explicit.
	msgs := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 10, Offset: 6, SHA256: fullSHA, E: n1SHA(prefix), OK: true},
		n1Chunk(suffix, 6, 4),
		n1End(10, fullSHA),
	}
	res, err, code := n1RunDl(t, local, 6, nil, 2*time.Second, nil, msgs...)
	if err != nil || code != exitOK {
		t.Fatalf("new-node resume failed: err=%v code=%d", err, code)
	}
	if res.ResumedFrom != 6 || res.SHA256 != fullSHA {
		t.Fatalf("resumedFrom/sha = %d/%s", res.ResumedFrom, res.SHA256)
	}
	n1MustContent(t, local, full)
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after resume success: %v", names)
	}

	// Legacy node: no fbegin digest/prefix, but fend has the full-file digest; order is implicit.
	if err := os.WriteFile(local, []byte(prefix), 0644); err != nil {
		t.Fatal(err)
	}
	msgsLegacy := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 10, Offset: 6, OK: true},
		{T: "fchunk", ID: n1DlID, D: n1B64(suffix)},
		n1End(10, fullSHA),
	}
	_, err, code = n1RunDl(t, local, 6, nil, 2*time.Second, nil, msgsLegacy...)
	if err != nil || code != exitOK {
		t.Fatalf("legacy-node resume with fend SHA should succeed: err=%v code=%d", err, code)
	}
	n1MustContent(t, local, full)
}

func TestN1WSSDownloadResumeFailuresKeepExistingFile(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	fullSHA := n1SHA("ABCDEFGHIJ")
	// Legacy node with wrong local prefix: final digest mismatches, old file must survive intact.
	if err := os.WriteFile(local, []byte("XYZXYZ"), 0644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 10, Offset: 6, OK: true},
		{T: "fchunk", ID: n1DlID, D: n1B64("GHIJ")},
		n1End(10, fullSHA),
	}
	if _, err, code := n1RunDl(t, local, 6, nil, 2*time.Second, nil, msgs...); err == nil || code == exitOK {
		t.Fatal("legacy resume with wrong prefix must fail at final digest")
	}
	n1MustContent(t, local, "XYZXYZ")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after failed resume: %v", names)
	}

	// New node prefix digest mismatch must abort at fbegin before any chunk is written.
	if err := os.WriteFile(local, []byte("XYZXYZ"), 0644); err != nil {
		t.Fatal(err)
	}
	msgsPrefix := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 10, Offset: 6, SHA256: fullSHA, E: n1SHA("ABCDEF"), OK: true},
		{T: "fchunk", ID: n1DlID, D: n1B64("GHIJ"), Offset: 6},
		n1End(10, fullSHA),
	}
	_, err, code := n1RunDl(t, local, 6, nil, 2*time.Second, nil, msgsPrefix...)
	if err == nil || code == exitOK {
		t.Fatal("prefix digest mismatch must fail")
	}
	if !strings.Contains(err.Error(), "prefix") {
		t.Fatalf("error = %v, want prefix complaint", err)
	}
	n1MustContent(t, local, "XYZXYZ")

	// Legacy node with no whole-file digest on fend cannot verify anything: fail-closed.
	msgsNoSHA := []wa.Msg{
		{T: "fbegin", ID: n1DlID, Size: 10, Offset: 6, OK: true},
		{T: "fchunk", ID: n1DlID, D: n1B64("GHIJ")},
		n1End(10, ""),
	}
	if _, err, code := n1RunDl(t, local, 6, nil, 2*time.Second, nil, msgsNoSHA...); err == nil || code == exitOK {
		t.Fatal("legacy resume without fend digest must fail")
	}
	n1MustContent(t, local, "XYZXYZ")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after failed resume: %v", names)
	}
}

func TestN1WSSDownloadExpectedDigestFromPlanIsEnforced(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	exp := &fileExpectation{Size: 5, SHA256: n1SHA("hello")}
	msgs := []wa.Msg{
		n1Begin(5, 0),
		n1Chunk("world", 0, 5),
		n1End(5, n1SHA("world")),
	}
	_, err, code := n1RunDl(t, local, 0, exp, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("remote content not matching approved plan digest must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover files after plan mismatch: %v", names)
	}

	// Local state already equals the expectation: full transfer still verified, replaces same content.
	if err := os.WriteFile(local, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	msgsOK := []wa.Msg{
		n1Begin(5, 0),
		n1Chunk("hello", 0, 5),
		n1End(5, n1SHA("hello")),
	}
	res, err, code := n1RunDl(t, local, 0, exp, 2*time.Second, nil, msgsOK...)
	if err != nil || code != exitOK || res.Size != 5 || res.SHA256 != exp.SHA256 {
		t.Fatalf("matching expectation failed: err=%v code=%d res=%+v", err, code, res)
	}
	n1MustContent(t, local, "hello")
}

func TestN1GetJSONCleansRouteAndTempOnSendFailure(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	c := &ctl{
		msgCh:  make(chan wa.Msg, 8),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
	}
	res, code := c.getJSONWithExpectation("agent-1", "remote/target.bin", local, 0, 0, 200*time.Millisecond, xferOpts{Path: pathPolicy{RelayOnly: true}}, nil)
	if code == exitOK || res.OK {
		t.Fatalf("send without connection must fail, got code=%d res=%+v", code, res)
	}
	for id, e := range c.routes {
		if e.refs != 0 {
			t.Fatalf("route %s leaked refs=%d", id, e.refs)
		}
	}
	if names := n1DirNames(t, dir); len(names) != 0 {
		t.Fatalf("temp leftover after failed send: %v", names)
	}
}

func TestN1P2PGetSegmentsRefusesMissingDigest(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	if _, err := c.p2pGetSegments("agent-1", "remote/x", local, 10, "", 2, time.Second, nil, nil); err == nil {
		t.Fatal("segmented download without expected digest must be refused")
	}
	if names := n1DirNames(t, dir); len(names) != 0 {
		t.Fatalf("segmented refusal created files: %v", names)
	}
}

func TestN1VerifyFileOnDiskChecksSizeAndDigest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if size, sha, err := verifyFileOnDisk(p, 5, n1SHA("hello")); err != nil || size != 5 || sha != n1SHA("hello") {
		t.Fatalf("verify ok case failed: size=%d sha=%s err=%v", size, sha, err)
	}
	if _, _, err := verifyFileOnDisk(p, 6, n1SHA("hello")); err == nil {
		t.Fatal("size mismatch must fail")
	}
	if _, _, err := verifyFileOnDisk(p, 5, n1SHA("other")); err == nil {
		t.Fatal("digest mismatch must fail")
	}
	if _, _, err := verifyFileOnDisk(p, -1, ""); err != nil {
		t.Fatalf("unconstrained verify failed: %v", err)
	}
}

func TestN1EnsureLocalSafeNoSymlinksRejectsLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := ensureLocalSafeNoSymlinks(root, filepath.Join(root, "sub", "file.txt")); err != nil {
		t.Fatalf("missing target under real directory rejected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "file.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureLocalSafeNoSymlinks(root, filepath.Join(root, "sub", "file.txt")); err != nil {
		t.Fatalf("regular target rejected: %v", err)
	}
	if err := ensureLocalSafeNoSymlinks(root, filepath.Join(root, "sub")); err == nil {
		t.Fatal("directory target must be rejected")
	}
	if err := ensureLocalSafeNoSymlinks(root, filepath.Join(outside, "x")); err == nil {
		t.Fatal("target outside root must be rejected")
	}
	linkDir := filepath.Join(root, "linkdir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	if err := ensureLocalSafeNoSymlinks(root, filepath.Join(linkDir, "evil.txt")); err == nil {
		t.Fatal("symlinked parent directory must be rejected")
	}
	linkFile := filepath.Join(root, "linkfile")
	if err := os.WriteFile(filepath.Join(outside, "target.txt"), []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.txt"), linkFile); err != nil {
		t.Skipf("file symlinks unavailable in this environment: %v", err)
	}
	if err := ensureLocalSafeNoSymlinks(root, linkFile); err == nil {
		t.Fatal("symlink target file must be rejected")
	}
}

func TestN1GetTreeRejectsSymlinkTargets(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "linkdir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	linkFile := filepath.Join(root, "linkfile")
	if err := os.Symlink(outsideFile, linkFile); err != nil {
		t.Skipf("file symlinks unavailable in this environment: %v", err)
	}
	oldList := getTreeListDir
	getTreeListDir = func(c *ctl, agentID, remoteDir string, timeout time.Duration) (*lsOut, int) {
		return &lsOut{
			OK: true, Complete: true, manifestState: "complete",
			Entries: []jEntry{{Name: "linkdir/evil.txt", Size: 3}, {Name: "linkfile", Size: 7}},
		}, exitOK
	}
	t.Cleanup(func() { getTreeListDir = oldList })
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.getTree("agent-1", "remote/tree", root, 0, time.Second, xferOpts{Path: pathPolicy{RelayOnly: true}})
	if code == exitOK || res.OK {
		t.Fatalf("symlink targets must not be reported as downloaded: code=%d res=%+v", code, res)
	}
	joined := strings.ToLower(strings.Join(res.Errors, ";"))
	if !strings.Contains(joined, "symlink") && !strings.Contains(joined, "reparse") {
		t.Fatalf("errors should explain symlink refusal: %v", res.Errors)
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
		t.Fatal("download escaped local root through symlinked directory")
	}
	n1MustContent(t, outsideFile, "outside")
	if fi, lerr := os.Lstat(linkFile); lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink target file was modified: fi=%v err=%v", fi, lerr)
	}
}

func TestN1WSSDownloadReplaceRechecksLocalBaseline(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(local)
	if err != nil {
		t.Fatal(err)
	}
	exp := &fileExpectation{
		Size: 5, SHA256: n1SHA("hello"),
		CheckBase: true, BaseExists: true, BaseSize: 8, BaseMTime: fi.ModTime().UnixNano(), BaseSHA256: n1SHA("old-good"),
	}
	oldWrite := wssWriteFile
	t.Cleanup(func() { wssWriteFile = oldWrite })
	modified := false
	wssWriteFile = func(f *os.File, b []byte) (int, error) {
		if !modified {
			modified = true
			// The local target is edited while the download is in flight.
			if err := os.WriteFile(local, []byte("edited-during-download"), 0644); err != nil {
				return 0, err
			}
		}
		return f.Write(b)
	}
	msgs := []wa.Msg{n1Begin(5, 0), n1Chunk("hello", 0, 5), n1End(5, n1SHA("hello"))}
	_, rerr, code := n1RunDl(t, local, 0, exp, 2*time.Second, nil, msgs...)
	if rerr == nil || code == exitOK {
		t.Fatal("local target changed during download must not be overwritten")
	}
	if !strings.Contains(rerr.Error(), "changed before replace") {
		t.Fatalf("error should explain replace-time baseline refusal: %v", rerr)
	}
	n1MustContent(t, local, "edited-during-download")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("temp leftover after replace-time refusal: %v", names)
	}

	// Plan recorded the target as absent, but the user creates it during download.
	wssWriteFile = oldWrite
	created := filepath.Join(dir, "created.bin")
	expAbsent := &fileExpectation{Size: 5, SHA256: n1SHA("hello"), CheckBase: true, BaseExists: false}
	modified = false
	wssWriteFile = func(f *os.File, b []byte) (int, error) {
		if !modified {
			modified = true
			if err := os.WriteFile(created, []byte("user-created"), 0644); err != nil {
				return 0, err
			}
		}
		return f.Write(b)
	}
	_, rerr, code = n1RunDl(t, created, 0, expAbsent, 2*time.Second, nil, n1Begin(5, 0), n1Chunk("hello", 0, 5), n1End(5, n1SHA("hello")))
	if rerr == nil || code == exitOK {
		t.Fatal("newly created local file during download must not be overwritten")
	}
	if !strings.Contains(rerr.Error(), "created during download") {
		t.Fatalf("error should explain created-during-download refusal: %v", rerr)
	}
	n1MustContent(t, created, "user-created")
}
