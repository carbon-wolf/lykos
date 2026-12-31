package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const n1TarID = "tg-test"

func n1BytesSHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func n1TarBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := []byte(files[name])
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content)), ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func n1GzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func n1TarChunks(id string, wire []byte, chunk int) []wa.Msg {
	var msgs []wa.Msg
	for off := 0; off < len(wire); off += chunk {
		end := off + chunk
		if end > len(wire) {
			end = len(wire)
		}
		msgs = append(msgs, wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(wire[off:end])})
	}
	return msgs
}

func n1TarMsgs(id string, wire []byte) []wa.Msg {
	msgs := []wa.Msg{{T: "fbegin", ID: id, OK: true, Path: "remote/dir"}}
	msgs = append(msgs, n1TarChunks(id, wire, 37)...)
	msgs = append(msgs, wa.Msg{T: "fend", ID: id, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)})
	return msgs
}

func n1RunTar(t *testing.T, local string, compress bool, timeout time.Duration, doneCh <-chan struct{}, msgs ...wa.Msg) (*treeOut, error, int) {
	t.Helper()
	ch := make(chan wa.Msg, len(msgs)+4)
	for _, m := range msgs {
		ch <- m
	}
	return runTarGet(n1TarID, ch, doneCh, local, "remote/dir", compress, timeout)
}

func n1IsolateTarWireTemp(t *testing.T) string {
	t.Helper()
	old := tarCreateWireTemp
	dir := t.TempDir()
	tarCreateWireTemp = func(_, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }
	t.Cleanup(func() { tarCreateWireTemp = old })
	return dir
}

func n1TarOldDest(t *testing.T) (parent, dest string) {
	t.Helper()
	parent = t.TempDir()
	dest = filepath.Join(parent, "dest")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "a.txt"), []byte("OLD-GOOD-CONTENT"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "old-only.txt"), []byte("KEEP-ME"), 0644); err != nil {
		t.Fatal(err)
	}
	return parent, dest
}

func n1AssertTarOldIntact(t *testing.T, parent, dest, wireTempDir string) {
	t.Helper()
	n1MustContent(t, filepath.Join(dest, "a.txt"), "OLD-GOOD-CONTENT")
	n1MustContent(t, filepath.Join(dest, "old-only.txt"), "KEEP-ME")
	des, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(des) != 2 {
		t.Fatalf("old directory changed: %v", des)
	}
	parentEntries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(parentEntries) != 1 || parentEntries[0].Name() != "dest" {
		t.Fatalf("staging not cleaned from target parent: %v", parentEntries)
	}
	if wireTempDir != "" {
		if left, _ := os.ReadDir(wireTempDir); len(left) != 0 {
			t.Fatalf("tar wire temp not cleaned: %v", left)
		}
	}
}

func TestN1TarGetSuccessPlainAndGzip(t *testing.T) {
	for _, compress := range []bool{false, true} {
		name := "plain"
		if compress {
			name = "gzip"
		}
		t.Run(name, func(t *testing.T) {
			parent, dest := n1TarOldDest(t)
			wireDir := n1IsolateTarWireTemp(t)
			wire := n1TarBytes(t, map[string]string{"a.txt": "NEW-CONTENT", "sub/b.txt": "B"})
			if compress {
				wire = n1GzipBytes(t, wire)
			}
			out, err, code := n1RunTar(t, dest, compress, 2*time.Second, nil, n1TarMsgs(n1TarID, wire)...)
			if err != nil || code != exitOK || out == nil || !out.OK {
				t.Fatalf("tar get failed: err=%v code=%d out=%+v", err, code, out)
			}
			if out.Files != 2 || out.Bytes != int64(len("NEW-CONTENT")+len("B")) {
				t.Fatalf("tar counts wrong: files=%d bytes=%d", out.Files, out.Bytes)
			}
			if compress && out.Mode != "tar-gzip" || !compress && out.Mode != "tar" {
				t.Fatalf("mode = %q", out.Mode)
			}
			n1MustContent(t, filepath.Join(dest, "a.txt"), "NEW-CONTENT")
			n1MustContent(t, filepath.Join(dest, "sub", "b.txt"), "B")
			// Files not present in the archive are not deleted by tar get.
			n1MustContent(t, filepath.Join(dest, "old-only.txt"), "KEEP-ME")
			parentEntries, _ := os.ReadDir(parent)
			if len(parentEntries) != 1 || parentEntries[0].Name() != "dest" {
				t.Fatalf("staging leftover in parent: %v", parentEntries)
			}
			if left, _ := os.ReadDir(wireDir); len(left) != 0 {
				t.Fatalf("wire temp leftover: %v", left)
			}
		})
	}
}

func TestN1TarGetTruncatedArchiveLeavesOldDirectory(t *testing.T) {
	parent, dest := n1TarOldDest(t)
	wireDir := n1IsolateTarWireTemp(t)
	full := n1TarBytes(t, map[string]string{"a.txt": "NEW-CONTENT-MUCH-LONGER-THAN-OLD"})
	// Cut inside the first file entry's data block (512-byte header + partial data),
	// so extraction sees an unexpected EOF instead of a block-aligned end.
	cut := 512 + 10
	if cut >= len(full) {
		t.Fatalf("bad truncation point %d of %d", cut, len(full))
	}
	wire := full[:cut]
	_, err, code := n1RunTar(t, dest, false, 2*time.Second, nil, n1TarMsgs(n1TarID, wire)...)
	if err == nil || code == exitOK {
		t.Fatalf("truncated tar stream must fail: code=%d err=%v", code, err)
	}
	if !strings.Contains(err.Error(), "tar") {
		t.Fatalf("error should mention tar extraction: %v", err)
	}
	n1AssertTarOldIntact(t, parent, dest, wireDir)
}

func TestN1TarGetFramingValidationFailures(t *testing.T) {
	wire := n1TarBytes(t, map[string]string{"a.txt": "ATTACKER!!"})
	cases := map[string]func() []wa.Msg{
		"wrong-digest": func() []wa.Msg {
			msgs := n1TarMsgs(n1TarID, wire)
			msgs[len(msgs)-1].SHA256 = n1SHA("different")
			return msgs
		},
		"missing-digest": func() []wa.Msg {
			msgs := n1TarMsgs(n1TarID, wire)
			msgs[len(msgs)-1].SHA256 = ""
			return msgs
		},
		"bad-length": func() []wa.Msg {
			msgs := n1TarMsgs(n1TarID, wire)
			msgs[len(msgs)-1].Size = int64(len(wire) + 1)
			return msgs
		},
		"fend-not-ok": func() []wa.Msg {
			msgs := n1TarMsgs(n1TarID, wire)
			msgs[len(msgs)-1].OK = false
			return msgs
		},
		"invalid-base64": func() []wa.Msg {
			msgs := []wa.Msg{{T: "fbegin", ID: n1TarID, OK: true}, {T: "fchunk", ID: n1TarID, D: "!!!not-base64!!!"}, {T: "fend", ID: n1TarID, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)}}
			return msgs
		},
		"chunk-before-begin": func() []wa.Msg {
			return []wa.Msg{{T: "fchunk", ID: n1TarID, D: base64.StdEncoding.EncodeToString(wire)}, {T: "fbegin", ID: n1TarID, OK: true}, {T: "fend", ID: n1TarID, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)}}
		},
		"duplicate-begin": func() []wa.Msg {
			msgs := n1TarMsgs(n1TarID, wire)
			return append([]wa.Msg{msgs[0]}, msgs...)
		},
		"fend-before-begin": func() []wa.Msg {
			return []wa.Msg{{T: "fend", ID: n1TarID, OK: true, Size: int64(len(wire)), SHA256: n1BytesSHA(wire)}}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			parent, dest := n1TarOldDest(t)
			wireDir := n1IsolateTarWireTemp(t)
			_, err, code := n1RunTar(t, dest, false, 2*time.Second, nil, mk()...)
			if err == nil || code == exitOK {
				t.Fatalf("%s must fail: code=%d err=%v", name, code, err)
			}
			n1AssertTarOldIntact(t, parent, dest, wireDir)
		})
	}
}

func TestN1TarGetTimeoutDisconnectAndExtractFailure(t *testing.T) {
	wire := n1TarBytes(t, map[string]string{"a.txt": "ATTACKER!!"})

	t.Run("timeout", func(t *testing.T) {
		parent, dest := n1TarOldDest(t)
		wireDir := n1IsolateTarWireTemp(t)
		msgs := []wa.Msg{{T: "fbegin", ID: n1TarID, OK: true}, {T: "fchunk", ID: n1TarID, D: base64.StdEncoding.EncodeToString(wire[:20])}}
		_, err, code := n1RunTar(t, dest, false, 80*time.Millisecond, nil, msgs...)
		if err == nil || code != exitTimeout {
			t.Fatalf("timeout: err=%v code=%d", err, code)
		}
		n1AssertTarOldIntact(t, parent, dest, wireDir)
	})

	t.Run("disconnect", func(t *testing.T) {
		parent, dest := n1TarOldDest(t)
		wireDir := n1IsolateTarWireTemp(t)
		doneCh := make(chan struct{})
		close(doneCh)
		_, err, code := n1RunTar(t, dest, false, 2*time.Second, doneCh)
		if err == nil || code != exitNoAgent || !strings.Contains(err.Error(), "connection closed") {
			t.Fatalf("disconnect: err=%v code=%d", err, code)
		}
		n1AssertTarOldIntact(t, parent, dest, wireDir)
	})

	t.Run("extract-write-failure", func(t *testing.T) {
		parent, dest := n1TarOldDest(t)
		wireDir := n1IsolateTarWireTemp(t)
		oldExtract := tarExtractIntoStage
		tarExtractIntoStage = func(wirePath, stage string, compress bool) (int, int64, error) {
			_ = os.WriteFile(filepath.Join(stage, "partial.txt"), []byte("partial"), 0644)
			return 0, 0, errors.New("injected extract write failure")
		}
		t.Cleanup(func() { tarExtractIntoStage = oldExtract })
		_, err, code := n1RunTar(t, dest, false, 2*time.Second, nil, n1TarMsgs(n1TarID, wire)...)
		if err == nil || code == exitOK || !strings.Contains(err.Error(), "injected extract write failure") {
			t.Fatalf("extract failure: err=%v code=%d", err, code)
		}
		tarExtractIntoStage = oldExtract
		n1AssertTarOldIntact(t, parent, dest, wireDir)
	})
}

func TestN1TarGetGzipTrailerCorruptionFails(t *testing.T) {
	parent, dest := n1TarOldDest(t)
	wireDir := n1IsolateTarWireTemp(t)
	wire := n1GzipBytes(t, n1TarBytes(t, map[string]string{"a.txt": "ATTACKER!!"}))
	corrupt := append([]byte(nil), wire...)
	corrupt[len(corrupt)-1] ^= 0xff // corrupt gzip ISIZE trailer
	_, err, code := n1RunTar(t, dest, true, 2*time.Second, nil, n1TarMsgs(n1TarID, corrupt)...)
	if err == nil || code == exitOK {
		t.Fatalf("corrupt gzip trailer must fail: err=%v code=%d", err, code)
	}
	n1AssertTarOldIntact(t, parent, dest, wireDir)
}

func TestN1TarPutArchiveBuildAndErrorPropagation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "b.txt"), []byte("abc"), 0644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	files, total, err := writeTarLocal(tw, root)
	if err != nil {
		t.Fatalf("writeTarLocal: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if files != 2 || total != 8 {
		t.Fatalf("files/total = %d/%d, want 2/8", files, total)
	}
	tr := tar.NewReader(bytes.NewReader(buf.Bytes()))
	got := map[string]string{}
	for {
		hdr, nerr := tr.Next()
		if nerr != nil {
			break
		}
		if hdr.Typeflag == tar.TypeReg {
			var b bytes.Buffer
			if _, rerr := b.ReadFrom(tr); rerr != nil {
				t.Fatal(rerr)
			}
			got[hdr.Name] = b.String()
		}
	}
	if got["a.txt"] != "hello" || got["sub/b.txt"] != "abc" {
		t.Fatalf("archive content = %v", got)
	}

	// Writer failures must surface from writeTarLocal (never silently produce a partial archive).
	bad := &n1FailWriter{}
	files, _, err = writeTarLocal(tar.NewWriter(bad), root)
	if err == nil {
		t.Fatalf("writeTarLocal with failing writer must return an error (files=%d)", files)
	}

	// Walk errors must surface too.
	oldWalk := tarWalkDirFn
	tarWalkDirFn = func(root string, fn fs.WalkDirFunc) error { return errors.New("injected walk failure") }
	t.Cleanup(func() { tarWalkDirFn = oldWalk })
	if _, _, werr := writeTarLocal(tar.NewWriter(&bytes.Buffer{}), root); werr == nil || !strings.Contains(werr.Error(), "injected walk failure") {
		t.Fatalf("walk error must propagate, got %v", werr)
	}
	tarWalkDirFn = oldWalk
}

type n1FailWriter struct{}

func (w *n1FailWriter) Write(p []byte) (int, error) {
	return 0, errors.New("injected write failure")
}

func TestN1TarPutPropagatesBuildErrorsBeforeSending(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	oldBuild := tarWriteLocalFn
	tarWriteLocalFn = func(tw *tar.Writer, root string) (int, int64, error) {
		return 0, 0, errors.New("injected build failure")
	}
	t.Cleanup(func() { tarWriteLocalFn = oldBuild })
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.tarPut("agent-1", root, "/remote/dir", xferOpts{}, time.Second)
	if code == exitOK || res.OK || !strings.Contains(res.Error, "injected build failure") {
		t.Fatalf("tarPut must propagate build errors: code=%d res=%+v", code, res)
	}
	tarWriteLocalFn = oldBuild

	// A successful archive build must reach the transport and surface a send failure
	// explicitly (never report success when tarput/fchunk/fend cannot be sent).
	for _, compress := range []bool{false, true} {
		c2 := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		res2, code2 := c2.tarPut("agent-1", root, "/remote/dir", xferOpts{Compress: compress}, time.Second)
		if code2 == exitOK || res2.OK || !strings.Contains(res2.Error, "send tarput") {
			t.Fatalf("compress=%v: tarPut must report tarput send failure, got code=%d res=%+v", compress, code2, res2)
		}
	}
}

func TestN1TarPutProtocolFieldsAndFendValidation(t *testing.T) {
	req := buildTarPutRequest("agent-1", "tp-1", "/remote/dir", "gz", 123, n1SHA("wire"))
	if req.T != "tarput" || req.Size != 123 || req.SHA256 != n1SHA("wire") || req.State != "gz" || req.Path != "/remote/dir" {
		t.Fatalf("tarput request = %+v", req)
	}
	fend := buildTarFend("agent-1", "tp-1", 123, n1SHA("wire"))
	if fend.T != "fend" || fend.Size != 123 || fend.SHA256 != n1SHA("wire") {
		t.Fatalf("tar fend request = %+v", fend)
	}
	good := &wa.Msg{T: "fend", OK: true, Size: 123, SHA256: n1SHA("wire")}
	if err := validateTarFend(good, 123, n1SHA("wire")); err != nil {
		t.Fatalf("valid tar fend rejected: %v", err)
	}
	if err := validateTarFend(&wa.Msg{T: "fend", OK: true, Size: 122, SHA256: n1SHA("wire")}, 123, n1SHA("wire")); err == nil {
		t.Fatal("tar fend size mismatch must fail")
	}
	if err := validateTarFend(&wa.Msg{T: "fend", OK: true, Size: 123}, 123, n1SHA("wire")); err == nil {
		t.Fatal("tar fend without sha256 must fail")
	}
	if err := validateTarFend(&wa.Msg{T: "fend", OK: true, Size: 123, SHA256: n1SHA("other")}, 123, n1SHA("wire")); err == nil {
		t.Fatal("tar fend sha256 mismatch must fail")
	}
	if err := validateTarFend(&wa.Msg{T: "fend", OK: false, Size: 123, SHA256: n1SHA("wire")}, 123, n1SHA("wire")); err == nil {
		t.Fatal("tar fend OK=false must fail")
	}
}

func TestN1TarSafeJoinRejectsTraversal(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "tmp", "stage-root")
	for _, bad := range []string{"", "../evil", "a/../../evil", "/abs/evil", "C:\\evil", "\\\\server\\share\\evil", "a/./b", "a//b", "a\nb"} {
		if _, ok := safeJoinLocal(root, bad); ok {
			t.Fatalf("unsafe entry %q accepted", bad)
		}
	}
	if dst, ok := safeJoinLocal(root, "sub\\f.txt"); !ok || dst != filepath.Join(root, "sub", "f.txt") {
		t.Fatalf("valid entry rejected: dst=%q ok=%v", dst, ok)
	}
}

func TestN1TarCommitRejectsLinkDirectoryEntries(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	link := filepath.Join(root, "sub")
	if err := os.Symlink(outside, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Skipf("symlinks unavailable in this environment: %v", err)
		}
		// Directory junctions work without symlink privileges on Windows.
		if cerr := exec.Command("cmd", "/c", "mklink", "/J", link, outside).Run(); cerr != nil {
			t.Skipf("neither symlinks nor junctions available: %v / %v", err, cerr)
		}
	}
	stageParent := t.TempDir()
	stage := filepath.Join(stageParent, "stage")
	if err := os.MkdirAll(filepath.Join(stage, "sub", "inner"), 0755); err != nil {
		t.Fatal(err)
	}
	err := tarCommitStageDefault(stage, root)
	if err == nil {
		t.Fatal("directory entries through a symlink/junction must be rejected")
	}
	if _, serr := os.Stat(filepath.Join(outside, "inner")); serr == nil {
		t.Fatal("directory was created outside local root through link")
	}

	// Real target directories (including empty nested dirs) still commit normally.
	root2 := t.TempDir()
	stage2 := filepath.Join(t.TempDir(), "stage2")
	if err := os.MkdirAll(filepath.Join(stage2, "outer", "inner"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := tarCommitStageDefault(stage2, root2); err != nil {
		t.Fatalf("real directory entries rejected: %v", err)
	}
	if fi, serr := os.Stat(filepath.Join(root2, "outer", "inner")); serr != nil || !fi.IsDir() {
		t.Fatalf("real nested directory not created: fi=%v err=%v", fi, serr)
	}
}
