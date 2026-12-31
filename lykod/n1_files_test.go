//go:build windows

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- shared helpers for N1 node-side file tests ----------

func n1SHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func n1SHAStr(s string) string { return n1SHA([]byte(s)) }

func n1B64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// n1Agent builds a minimal agent whose queues are drained by the test; conn only
// needs to be non-nil for agent.send to accept messages.
func n1Agent() *agent {
	return &agent{
		conn:      &websocket.Conn{},
		hiQ:       make(chan []byte, 512),
		loQ:       make(chan []byte, 512),
		wDone:     make(chan struct{}),
		uploads:   map[string]*upload{},
		shells:    map[string]*exec.Cmd{},
		shellIn:   map[string]io.WriteCloser{},
		execs:     map[string]*exec.Cmd{},
		jobs:      map[string]*job{},
		committer: newNodeFileCommitter(),
	}
}

func n1NextReply(t *testing.T, a *agent) *wa.Msg {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case b := <-a.hiQ:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			return m
		case b := <-a.loQ:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			return m
		case <-deadline:
			t.Fatal("timed out waiting for node reply")
			return nil
		}
	}
}

func n1ExpectErr(t *testing.T, a *agent, id string) *wa.Msg {
	t.Helper()
	m := n1NextReply(t, a)
	if m.T != "err" || m.ID != id || m.Msg == "" {
		t.Fatalf("expected err reply for %q, got %+v", id, m)
	}
	return m
}

func n1ExpectNoReply(t *testing.T, a *agent) {
	t.Helper()
	if len(a.hiQ) != 0 || len(a.loQ) != 0 {
		m := n1NextReply(t, a)
		t.Fatalf("unexpected reply: %+v", m)
	}
}

func n1Uploads(a *agent) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.uploads)
}

// n1ListFiles returns /-separated relative paths of all regular files under root.
func n1ListFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(out)
	return out
}

func n1WantFiles(t *testing.T, root string, want ...string) {
	t.Helper()
	sort.Strings(want)
	got := n1ListFiles(t, root)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("files under %s = %v, want %v", root, got, want)
	}
}

func n1Read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func n1PutStart(t *testing.T, a *agent, msg *wa.Msg) *wa.Msg {
	t.Helper()
	a.handle(msg)
	fack := n1NextReply(t, a)
	if fack.T != "fack" || fack.ID != msg.ID || !fack.OK {
		t.Fatalf("put %s: expected fack, got %+v", msg.ID, fack)
	}
	return fack
}

func n1MakeTarStream(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		body := files[n]
		hdr := &tar.Header{
			Name: n, Mode: 0o644, Size: int64(len(body)),
			ModTime: time.Unix(1700000000, 0), Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %q: %v", n, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar body %q: %v", n, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func n1GzipBytes(t *testing.T, in []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(in); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func n1SendChunks(a *agent, id string, stream []byte, chunk int) {
	for off := 0; off < len(stream); off += chunk {
		end := off + chunk
		if end > len(stream) {
			end = len(stream)
		}
		a.handle(&wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(stream[off:end])})
	}
}

// n1TarPutStream starts a tarput and feeds the full stream, returning every reply.
func n1TarPutStream(t *testing.T, a *agent, id, root string, stream []byte, gzipOn bool) []*wa.Msg {
	t.Helper()
	msg := &wa.Msg{T: "tarput", ID: id, Path: root}
	if gzipOn {
		msg.State = "gz"
	}
	a.handle(msg)
	fack := n1NextReply(t, a)
	if fack.T != "fack" || fack.ID != id || !fack.OK {
		t.Fatalf("tarput %s: expected fack, got %+v", id, fack)
	}
	n1SendChunks(a, id, stream, 17)
	a.handle(&wa.Msg{T: "fend", ID: id})
	// The error may be emitted while a chunk is written, or when fend is
	// processed; collect until a terminal fend/err for this id arrives.
	var got []*wa.Msg
	for i := 0; i < 8; i++ {
		m := n1NextReply(t, a)
		got = append(got, m)
		if m.ID == id && (m.T == "fend" || m.T == "err") {
			return got
		}
	}
	t.Fatalf("no terminal tarput reply, got %+v", got)
	return got
}

func n1Terminal(t *testing.T, replies []*wa.Msg, id string) *wa.Msg {
	t.Helper()
	for i := len(replies) - 1; i >= 0; i-- {
		if replies[i].ID == id && (replies[i].T == "fend" || replies[i].T == "err") {
			return replies[i]
		}
	}
	t.Fatalf("no terminal reply for %s in %+v", id, replies)
	return nil
}

// ---------- WSS put ----------

func TestN1PutKeepsOldTargetUntilVerifiedCommit(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD-CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-ok", Path: target, Size: 5})
	if got := n1Read(t, target); got != "OLD-CONTENT" {
		t.Fatalf("put modified the target before fend: %q", got)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-ok", D: n1B64("hello")})
	if got := n1Read(t, target); got != "OLD-CONTENT" {
		t.Fatalf("chunk modified the target before fend: %q", got)
	}
	if files := n1ListFiles(t, dir); len(files) != 2 {
		t.Fatalf("chunk data must live in a same-directory staging file, files=%v", files)
	}
	a.handle(&wa.Msg{T: "fend", ID: "u-ok"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || fend.ID != "u-ok" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("unexpected fend reply: %+v", fend)
	}
	if got := n1Read(t, target); got != "hello" {
		t.Fatalf("target was not atomically replaced: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutRejectsWrongExpectedDigest(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-sha", Path: target, Size: 5, SHA256: n1SHAStr("other")})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-sha", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-sha"})
	n1ExpectErr(t, a, "u-sha")
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("digest mismatch replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutRejectsTruncatedBody(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-short", Path: target, Size: 10})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-short", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-short"})
	n1ExpectErr(t, a, "u-short")
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("truncated upload replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutRejectsOversizedChunk(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-long", Path: target, Size: 3})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-long", D: n1B64("hello")})
	n1ExpectErr(t, a, "u-long")
	// A late fend must also be an explicit error, never a success.
	a.handle(&wa.Msg{T: "fend", ID: "u-long"})
	n1ExpectErr(t, a, "u-long")
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("oversized upload replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutDuplicateFendIsError(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "f.txt")
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-dup", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-dup", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-dup"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("unexpected first fend: %+v", fend)
	}
	a.handle(&wa.Msg{T: "fend", ID: "u-dup"})
	n1ExpectErr(t, a, "u-dup")
	if got := n1Read(t, target); got != "hello" {
		t.Fatalf("duplicate fend changed target: %q", got)
	}
	n1WantFiles(t, dir, "f.txt")
}

func TestN1PutInvalidChunkAbortsUpload(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-bad", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-bad", D: "!!!not-base64!!!"})
	n1ExpectErr(t, a, "u-bad")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("invalid chunk left %d uploads registered", n)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-bad", D: n1B64("hello")})
	n1ExpectErr(t, a, "u-bad")
	a.handle(&wa.Msg{T: "fend", ID: "u-bad"})
	n1ExpectErr(t, a, "u-bad")
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("invalid chunk replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
}

func TestN1PutRejectsTargetChangedDuringTransfer(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-race", Path: target, Size: 3})
	// Somebody else replaces the target while our upload is in flight.
	if err := os.WriteFile(target, []byte("v2-new"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-race", D: n1B64("new")})
	a.handle(&wa.Msg{T: "fend", ID: "u-race"})
	n1ExpectErr(t, a, "u-race")
	if got := n1Read(t, target); got != "v2-new" {
		t.Fatalf("upload clobbered a concurrently modified target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutResumeReportsPrefixDigestAndRejectsBadPrefix(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "r.txt")
	if err := os.WriteFile(target, []byte("HELLO"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := "HELWORLD"
	a := n1Agent()
	fack := n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-res", Path: target, Size: int64(len(full)), Resume: true, SHA256: n1SHAStr(full)})
	if fack.Offset != 5 {
		t.Fatalf("resume offset = %d, want 5", fack.Offset)
	}
	if fack.SHA256 != n1SHAStr("HELLO") {
		t.Fatalf("fack must report the retained-prefix digest, got %q want %q", fack.SHA256, n1SHAStr("HELLO"))
	}
	// Old/buggy client ignores the prefix digest and sends the suffix anyway.
	a.handle(&wa.Msg{T: "fchunk", ID: "u-res", D: n1B64(full[5:])})
	a.handle(&wa.Msg{T: "fend", ID: "u-res"})
	n1ExpectErr(t, a, "u-res")
	if got := n1Read(t, target); got != "HELLO" {
		t.Fatalf("bad resume replaced the old target: %q", got)
	}
	n1WantFiles(t, dir, "r.txt")
}

func TestN1PutResumeSuffixSuccess(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "r.txt")
	if err := os.WriteFile(target, []byte("HELLO"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := "HELLOWORLD"
	a := n1Agent()
	fack := n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-res2", Path: target, Size: int64(len(full)), Resume: true, SHA256: n1SHAStr(full)})
	if fack.Offset != 5 || fack.SHA256 != n1SHAStr("HELLO") {
		t.Fatalf("unexpected resume fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "u-res2", D: n1B64(full[5:])})
	a.handle(&wa.Msg{T: "fend", ID: "u-res2"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != int64(len(full)) || fend.SHA256 != n1SHAStr(full) {
		t.Fatalf("unexpected resume fend: %+v", fend)
	}
	if got := n1Read(t, target); got != full {
		t.Fatalf("resumed target = %q, want %q", got, full)
	}
	n1WantFiles(t, dir, "r.txt")
}

func TestN1PutLegacyResumeWithoutDigestFailsClosed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "r.txt")
	if err := os.WriteFile(target, []byte("HELLO"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Old control plane: Resume=true without an expected full-file digest.
	// The node cannot prove the retained prefix matches, so it must refuse
	// before touching the existing file rather than risk replacing it.
	a := n1Agent()
	a.handle(&wa.Msg{T: "put", ID: "u-legacy", Path: target, Size: 10, Resume: true})
	m := n1ExpectErr(t, a, "u-legacy")
	if !strings.Contains(m.Msg, "SHA256") {
		t.Fatalf("legacy resume refusal should explain the missing digest: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "HELLO" {
		t.Fatalf("refused resume modified target: %q", got)
	}
	n1WantFiles(t, dir, "r.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("refused resume left %d uploads", n)
	}
	// Resume against a not-yet-existing target is a plain full upload (offset 0).
	fresh := filepath.Join(dir, "fresh.txt")
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-fresh", Path: fresh, Size: 5, Resume: true})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-fresh", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-fresh"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("unexpected fresh resume fend: %+v", fend)
	}
	if got := n1Read(t, fresh); got != "hello" {
		t.Fatalf("fresh upload = %q", got)
	}
}

// ---------- tarput ----------

func TestN1TarPutFailedExtractionKeepsOldTree(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(root, "sub", "a.txt")
	if err := os.WriteFile(oldPath, []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := n1MakeTarStream(t, map[string]string{"sub/a.txt": "NEW-CONTENT", "b.txt": "NEW-B"})
	// Cut inside the first file's payload: header(512) + 1 byte.
	stream := full[:513]
	a := n1Agent()
	replies := n1TarPutStream(t, a, "tp-trunc", root, stream, false)
	term := n1Terminal(t, replies, "tp-trunc")
	if term.T != "err" {
		t.Fatalf("truncated tar must fail, got %+v", term)
	}
	if got := n1Read(t, oldPath); got != "OLD-A" {
		t.Fatalf("failed tarput corrupted old file: %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "b.txt")); !os.IsNotExist(err) {
		t.Fatalf("failed tarput committed an unrelated new file: %v", err)
	}
	n1WantFiles(t, parent, "dest/sub/a.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("tarput failure left %d uploads registered", n)
	}
}

func TestN1TarPutGzipChecksumFailureKeepsOldTree(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(root, "g.txt")
	if err := os.WriteFile(oldPath, []byte("OLD-G"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw := n1MakeTarStream(t, map[string]string{"g.txt": "NEW-G"})
	gz := n1GzipBytes(t, raw)
	// Flip a byte in the gzip CRC32 trailer (last 8 bytes), keeping the stream
	// structurally complete so only the checksum catches the corruption.
	bad := append([]byte(nil), gz...)
	bad[len(bad)-6] ^= 0xff
	a := n1Agent()
	replies := n1TarPutStream(t, a, "tp-crc", root, bad, true)
	term := n1Terminal(t, replies, "tp-crc")
	if term.T != "err" {
		t.Fatalf("corrupt gzip must fail, got %+v", term)
	}
	if got := n1Read(t, oldPath); got != "OLD-G" {
		t.Fatalf("gzip checksum failure replaced old file: %q", got)
	}
	n1WantFiles(t, parent, "dest/g.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("tarput failure left %d uploads registered", n)
	}
}

func TestN1TarPutWrongWireDigestKeepsOldTree(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(root, "x.txt")
	if err := os.WriteFile(oldPath, []byte("OLD-X"), 0o644); err != nil {
		t.Fatal(err)
	}
	stream := n1MakeTarStream(t, map[string]string{"x.txt": "NEW-X", "y.txt": "NEW-Y"})
	a := n1Agent()
	a.handle(&wa.Msg{T: "tarput", ID: "tp-sha", Path: root})
	fack := n1NextReply(t, a)
	if fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected tarput fack: %+v", fack)
	}
	n1SendChunks(a, "tp-sha", stream, 23)
	// New control-side peers may state the expected wire digest on fend.
	a.handle(&wa.Msg{T: "fend", ID: "tp-sha", SHA256: n1SHAStr("not-the-wire-bytes")})
	term := n1NextReply(t, a)
	if term.T != "err" || term.ID != "tp-sha" {
		t.Fatalf("wrong expected wire digest must fail, got %+v", term)
	}
	if got := n1Read(t, oldPath); got != "OLD-X" {
		t.Fatalf("digest mismatch replaced old file: %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "y.txt")); !os.IsNotExist(err) {
		t.Fatalf("digest mismatch committed y.txt: %v", err)
	}
	n1WantFiles(t, parent, "dest/x.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("tarput digest failure left %d uploads", n)
	}
}

func TestN1TarPutInvalidChunkAndDuplicateFend(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	stream := n1MakeTarStream(t, map[string]string{"a.txt": "A"})
	a := n1Agent()
	a.handle(&wa.Msg{T: "tarput", ID: "tp-bad", Path: root})
	if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "tp-bad", D: "@@@not-base64@@@"})
	n1ExpectErr(t, a, "tp-bad")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("invalid chunk left %d tarput uploads", n)
	}
	a.handle(&wa.Msg{T: "fend", ID: "tp-bad"})
	n1ExpectErr(t, a, "tp-bad")
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("aborted tarput created target root: %v", err)
	}
	n1WantFiles(t, parent)

	// Good upload, then a duplicate fend: first fend OK, second must be an error.
	a.handle(&wa.Msg{T: "tarput", ID: "tp-dup", Path: root})
	if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	n1SendChunks(a, "tp-dup", stream, 11)
	a.handle(&wa.Msg{T: "fend", ID: "tp-dup"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || fend.ID != "tp-dup" || !fend.OK || fend.Size != int64(len(stream)) || fend.SHA256 != n1SHA(stream) {
		t.Fatalf("unexpected tarput fend: %+v", fend)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "A" {
		t.Fatalf("extracted content = %q", got)
	}
	a.handle(&wa.Msg{T: "fend", ID: "tp-dup"})
	n1ExpectErr(t, a, "tp-dup")
	n1WantFiles(t, parent, "dest/a.txt")
}

func TestN1TarPutGzipSuccessExtractsAll(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a.txt":     "alpha",
		"sub/b.txt": "bravo",
	}
	stream := n1GzipBytes(t, n1MakeTarStream(t, files))
	a := n1Agent()
	replies := n1TarPutStream(t, a, "tp-gz-ok", root, stream, true)
	term := n1Terminal(t, replies, "tp-gz-ok")
	if term.T != "fend" || !term.OK || term.Size != int64(len(stream)) || term.SHA256 != n1SHA(stream) {
		t.Fatalf("unexpected gzip tarput result: %+v", term)
	}
	if got := n1Read(t, filepath.Join(root, "a.txt")); got != "alpha" {
		t.Fatalf("a.txt = %q", got)
	}
	if got := n1Read(t, filepath.Join(root, "sub", "b.txt")); got != "bravo" {
		t.Fatalf("sub/b.txt = %q", got)
	}
	if got := n1Read(t, filepath.Join(root, "keep.txt")); got != "OLD" {
		t.Fatalf("unrelated existing file changed: %q", got)
	}
	n1WantFiles(t, parent, "dest/a.txt", "dest/keep.txt", "dest/sub/b.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("successful tarput left %d uploads", n)
	}
}

func TestN1TarPutRejectsPathEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	// One traversal entry followed by a valid entry.
	if err := tw.WriteHeader(&tar.Header{Name: "../escaped.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("traversal header: %v", err)
	}
	if _, err := tw.Write([]byte("evil")); err != nil {
		t.Fatalf("traversal body: %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "ok.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("ok header: %v", err)
	}
	if _, err := tw.Write([]byte("ok")); err != nil {
		t.Fatalf("ok body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	a := n1Agent()
	replies := n1TarPutStream(t, a, "tp-escape", root, buf.Bytes(), false)
	term := n1Terminal(t, replies, "tp-escape")
	if term.T != "fend" || !term.OK {
		t.Fatalf("archive with rejected traversal entry should still extract safe entries, got %+v", term)
	}
	if got := n1Read(t, filepath.Join(root, "ok.txt")); got != "ok" {
		t.Fatalf("safe entry not extracted: %q", got)
	}
	if _, err := os.Stat(filepath.Join(parent, "escaped.txt")); !os.IsNotExist(err) {
		t.Fatalf("tar traversal wrote outside root: %v", err)
	}
	n1WantFiles(t, parent, "dest/ok.txt")
}

// ---------- WSS put fault injection ----------

// n1FaultFile wraps a real handle to inject short writes / write / sync / close errors.
type n1FaultFile struct {
	real     *os.File
	short    bool
	shortN   int
	writeErr error
	syncErr  error
	closeErr error
	writes   int
	syncs    int
	closes   int
}

func (f *n1FaultFile) Write(p []byte) (int, error) {
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	if f.short {
		n := f.shortN
		if n > len(p) {
			n = len(p)
		}
		if f.real != nil && n > 0 {
			if _, err := f.real.Write(p[:n]); err != nil {
				return 0, err
			}
		}
		return n, nil
	}
	if f.real != nil {
		return f.real.Write(p)
	}
	return len(p), nil
}

func (f *n1FaultFile) Sync() error {
	f.syncs++
	return f.syncErr
}

func (f *n1FaultFile) Close() error {
	f.closes++
	var realErr error
	if f.real != nil {
		realErr = f.real.Close()
		f.real = nil
	}
	if f.closeErr != nil {
		return f.closeErr
	}
	return realErr
}

// n1NoopFile stands in for a handle that is already closed.
type n1NoopFile struct{}

func (n1NoopFile) Write(p []byte) (int, error) { return len(p), nil }
func (n1NoopFile) Sync() error                 { return nil }
func (n1NoopFile) Close() error                { return nil }

func n1CurrentUpload(t *testing.T, a *agent, id string) *upload {
	t.Helper()
	a.mu.Lock()
	u := a.uploads[id]
	a.mu.Unlock()
	if u == nil {
		t.Fatalf("upload %q is not registered", id)
	}
	return u
}

func n1WrapUpload(t *testing.T, a *agent, id string, wrap func(real *os.File) *n1FaultFile) *n1FaultFile {
	t.Helper()
	u := n1CurrentUpload(t, a, id)
	u.mu.Lock()
	defer u.mu.Unlock()
	real, ok := u.f.(*os.File)
	if !ok {
		t.Fatalf("upload %q handle is %T, want *os.File", id, u.f)
	}
	fake := wrap(real)
	u.f = fake
	return fake
}

func TestN1PutShortWriteAbortsCleansAndKeepsOldTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-shortw", Path: target, Size: 5})
	ff := n1WrapUpload(t, a, "u-shortw", func(real *os.File) *n1FaultFile {
		return &n1FaultFile{real: real, short: true, shortN: 2}
	})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-shortw", D: n1B64("hello")})
	m := n1ExpectErr(t, a, "u-shortw")
	if !strings.Contains(m.Msg, "write") {
		t.Fatalf("short write error not reported: %q", m.Msg)
	}
	if ff.closes == 0 {
		t.Fatal("short write did not close the upload handle")
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("short write replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
	a.handle(&wa.Msg{T: "fend", ID: "u-shortw"})
	n1ExpectErr(t, a, "u-shortw")
}

func TestN1PutWriteErrorAbortsCleans(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-werr", Path: target, Size: 5})
	ff := n1WrapUpload(t, a, "u-werr", func(real *os.File) *n1FaultFile {
		return &n1FaultFile{real: real, writeErr: errors.New("disk full")}
	})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-werr", D: n1B64("hello")})
	m := n1ExpectErr(t, a, "u-werr")
	if !strings.Contains(m.Msg, "disk full") {
		t.Fatalf("write error not propagated: %q", m.Msg)
	}
	if ff.closes == 0 {
		t.Fatal("write failure did not close the upload handle")
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("write failure replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutSyncErrorDoesNotCommit(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-sync", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-sync", D: n1B64("hello")})
	ff := n1WrapUpload(t, a, "u-sync", func(real *os.File) *n1FaultFile {
		return &n1FaultFile{real: real, syncErr: errors.New("sync failed")}
	})
	a.handle(&wa.Msg{T: "fend", ID: "u-sync"})
	m := n1ExpectErr(t, a, "u-sync")
	if !strings.Contains(m.Msg, "sync") {
		t.Fatalf("sync error not propagated: %q", m.Msg)
	}
	if ff.closes == 0 {
		t.Fatal("sync failure did not close the upload handle")
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("sync failure replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutCloseErrorDoesNotCommit(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-closerr", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-closerr", D: n1B64("hello")})
	ff := n1WrapUpload(t, a, "u-closerr", func(real *os.File) *n1FaultFile {
		return &n1FaultFile{real: real, closeErr: errors.New("close failed")}
	})
	a.handle(&wa.Msg{T: "fend", ID: "u-closerr"})
	m := n1ExpectErr(t, a, "u-closerr")
	if !strings.Contains(m.Msg, "close") {
		t.Fatalf("close error not propagated: %q", m.Msg)
	}
	if ff.closes == 0 {
		t.Fatal("close failure was not observed")
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("close failure replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}
}

func TestN1PutStatFailureAfterCloseDoesNotCommit(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-stat", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-stat", D: n1B64("hello")})
	u := n1CurrentUpload(t, a, "u-stat")
	u.mu.Lock()
	orig := u.f.(*os.File)
	stage := u.stage
	u.f = n1NoopFile{}
	u.mu.Unlock()
	if err := orig.Close(); err != nil {
		t.Fatalf("close original handle: %v", err)
	}
	if err := os.Remove(stage); err != nil {
		t.Fatalf("remove staging file: %v", err)
	}
	a.handle(&wa.Msg{T: "fend", ID: "u-stat"})
	m := n1ExpectErr(t, a, "u-stat")
	if !strings.Contains(m.Msg, "stat") {
		t.Fatalf("missing staging file not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("stat failure replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
}

func TestN1PutTamperedStagingRejectedByDigest(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-tamper", Path: target, Size: 5, SHA256: n1SHAStr("hello")})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-tamper", D: n1B64("hello")})
	u := n1CurrentUpload(t, a, "u-tamper")
	u.mu.Lock()
	stage := u.stage
	u.mu.Unlock()
	// Corrupt the staged bytes behind the node's back (same length).
	if err := os.WriteFile(stage, []byte("world"), 0o644); err != nil {
		t.Fatalf("tamper staging: %v", err)
	}
	a.handle(&wa.Msg{T: "fend", ID: "u-tamper"})
	m := n1ExpectErr(t, a, "u-tamper")
	if !strings.Contains(m.Msg, "sha256") {
		t.Fatalf("digest failure not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("tampered upload replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
}

func TestN1PutFendExpectedDigestAndSizeChecked(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	// put carries no digest (legacy control); fend carries a wrong expected digest.
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-fendsha", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-fendsha", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-fendsha", SHA256: n1SHAStr("wrong"), Size: 5})
	m := n1ExpectErr(t, a, "u-fendsha")
	if !strings.Contains(m.Msg, "sha256") {
		t.Fatalf("fend digest failure not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("bad fend digest replaced target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")

	// Conflicting expected size on fend is rejected before any rename.
	a2 := n1Agent()
	n1PutStart(t, a2, &wa.Msg{T: "put", ID: "u-fendsize", Path: target, Size: 5})
	a2.handle(&wa.Msg{T: "fchunk", ID: "u-fendsize", D: n1B64("hello")})
	a2.handle(&wa.Msg{T: "fend", ID: "u-fendsize", Size: 6})
	m = n1ExpectErr(t, a2, "u-fendsize")
	if !strings.Contains(m.Msg, "size") {
		t.Fatalf("fend size conflict not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("bad fend size replaced target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
}

// ---------- upload cleanup on disconnect / idle ----------

func TestN1DisconnectCleanupClosesUploadsAndRemovesStaging(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-disc", Path: target, Size: 10})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-disc", D: n1B64("hello")})
	if len(n1ListFiles(t, dir)) != 2 {
		t.Fatalf("expected target plus staging file, got %v", n1ListFiles(t, dir))
	}
	a.cleanupUploadsOnDisconnect()
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("disconnect left %d active uploads", n)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("disconnect changed target: %q", got)
	}
	// Windows cannot delete a file with a live handle; only target remaining
	// proves the staging handle was actually closed and the temp removed.
	n1WantFiles(t, dir, "keep.txt")
	a.handle(&wa.Msg{T: "fend", ID: "u-disc"})
	n1ExpectErr(t, a, "u-disc")
}

func TestN1IdleSweepClosesUploadsAndRemovesStaging(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	put := &wa.Msg{T: "put", ID: "u-idle", Path: target, Size: 10}
	n1PutStart(t, a, put)
	a.handle(&wa.Msg{T: "fchunk", ID: "u-idle", D: n1B64("hello")})
	// A sweep with the current time must not touch an active upload.
	a.sweepIdleUploads(time.Now(), uploadIdleTimeout)
	n1ExpectNoReply(t, a)
	if n := n1Uploads(a); n != 1 {
		t.Fatalf("active upload was swept early: %d", n)
	}
	a.sweepIdleUploads(time.Now().Add(2*uploadIdleTimeout+time.Second), uploadIdleTimeout)
	m := n1ExpectErr(t, a, "u-idle")
	if !strings.Contains(m.Msg, "idle") {
		t.Fatalf("idle error not reported: %q", m.Msg)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("idle sweep left %d uploads", n)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("idle sweep changed target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	a.handle(&wa.Msg{T: "fend", ID: "u-idle"})
	n1ExpectErr(t, a, "u-idle")
}

func TestN1TarPutDisconnectCleansStagingAndPipe(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(root, "a.txt")
	if err := os.WriteFile(oldPath, []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	stream := n1MakeTarStream(t, map[string]string{"a.txt": "NEW-DATA", "b.txt": "B"})
	a := n1Agent()
	a.handle(&wa.Msg{T: "tarput", ID: "tp-disc", Path: root})
	if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	a.handle(&wa.Msg{T: "fchunk", ID: "tp-disc", D: base64.StdEncoding.EncodeToString(stream[:520])})
	// Staging directory lives next to the target root.
	des, derr := os.ReadDir(parent)
	if derr != nil {
		t.Fatal(derr)
	}
	stagingFound := false
	for _, d := range des {
		if d.IsDir() && strings.HasPrefix(d.Name(), ".lykod-tar-") {
			stagingFound = true
		}
	}
	if !stagingFound {
		t.Fatalf("tarput did not create an isolated staging dir: %v", des)
	}
	a.cleanupUploadsOnDisconnect()
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("disconnect left %d tarput uploads", n)
	}
	if got := n1Read(t, oldPath); got != "OLD-A" {
		t.Fatalf("disconnect corrupted old file: %q", got)
	}
	n1WantFiles(t, parent, "dest/a.txt")
	des, derr = os.ReadDir(parent)
	if derr != nil {
		t.Fatal(derr)
	}
	if len(des) != 1 || des[0].Name() != "dest" {
		t.Fatalf("tarput staging dir was not removed: %v", des)
	}
	a.handle(&wa.Msg{T: "fend", ID: "tp-disc"})
	n1ExpectErr(t, a, "tp-disc")
}

func TestN1IdleSweepCleansTarPutAndStaging(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "dest")
	stream := n1MakeTarStream(t, map[string]string{"a.txt": "AAA"})
	a := n1Agent()
	a.handle(&wa.Msg{T: "tarput", ID: "tp-idle", Path: root})
	if fack := n1NextReply(t, a); fack.T != "fack" || !fack.OK {
		t.Fatalf("unexpected fack: %+v", fack)
	}
	n1SendChunks(a, "tp-idle", stream[:520], 520)
	a.sweepIdleUploads(time.Now().Add(2*uploadIdleTimeout+time.Second), uploadIdleTimeout)
	m := n1ExpectErr(t, a, "tp-idle")
	if !strings.Contains(m.Msg, "idle") {
		t.Fatalf("idle error not reported: %q", m.Msg)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("idle sweep left %d uploads", n)
	}
	n1WantFiles(t, parent)
	des, _ := os.ReadDir(parent)
	if len(des) != 0 {
		t.Fatalf("idle sweep left staging dirs: %v", des)
	}
}

// TestN1RunDisconnectInvokesUploadCleanup drives the real run() read loop against
// a local WebSocket server that sends put+chunk and closes mid-upload.
func TestN1RunDisconnectInvokesUploadCleanup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, data, rerr := c.ReadMessage()
			if rerr != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr == nil && m.T == "hello" {
				break
			}
		}
		_ = c.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "put", ID: "up-run", Path: target, Size: 10}))
		for {
			_, data, rerr := c.ReadMessage()
			if rerr != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr == nil && m.T == "fack" && m.ID == "up-run" {
				break
			}
		}
		_ = c.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "fchunk", ID: "up-run", D: n1B64("hello")}))
		// Simulate an abrupt control-plane disconnect mid-upload.
		_ = c.Close()
	}))
	defer srv.Close()

	a := n1Agent()
	a.id = "node-test"
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	errCh := make(chan error, 1)
	go func() { errCh <- a.run([]string{wsURL}, "", "", "", "", true, nil) }()
	select {
	case <-errCh:
	case <-time.After(10 * time.Second):
		t.Fatal("run() did not return after server disconnect")
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("run() disconnect left %d active uploads", n)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("disconnected upload changed target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
}

// ---------- get ----------

type n1FakeInfo struct {
	name string
	size int64
	dir  bool
	mod  time.Time
}

func (i n1FakeInfo) Name() string       { return i.name }
func (i n1FakeInfo) Size() int64        { return i.size }
func (i n1FakeInfo) ModTime() time.Time { return i.mod }
func (i n1FakeInfo) IsDir() bool        { return i.dir }
func (i n1FakeInfo) Sys() any           { return nil }
func (i n1FakeInfo) Mode() os.FileMode {
	if i.dir {
		return os.ModeDir | 0o755
	}
	return 0o644
}

type n1FakeSource struct {
	data      []byte
	pos       int64
	size      int64
	hasSize   bool
	dir       bool
	statErr   error
	closeErr  error
	readErr   error
	readErrAt int64
	reads     int
	closed    int
}

func (s *n1FakeSource) Stat() (os.FileInfo, error) {
	if s.statErr != nil {
		return nil, s.statErr
	}
	sz := int64(len(s.data))
	if s.hasSize {
		sz = s.size
	}
	return n1FakeInfo{name: "fake", size: sz, dir: s.dir, mod: time.Unix(1700000000, 0)}, nil
}

func (s *n1FakeSource) Read(p []byte) (int, error) {
	s.reads++
	if s.readErr != nil && s.pos >= s.readErrAt {
		return 0, s.readErr
	}
	if s.pos >= int64(len(s.data)) {
		return 0, io.EOF
	}
	max := int64(len(s.data)) - s.pos
	if s.readErr != nil && s.readErrAt > s.pos && s.readErrAt-s.pos < max {
		max = s.readErrAt - s.pos
	}
	if int64(len(p)) < max {
		max = int64(len(p))
	}
	n := copy(p, s.data[s.pos:s.pos+max])
	s.pos += int64(n)
	return n, nil
}

func (s *n1FakeSource) Seek(off int64, whence int) (int64, error) {
	var base int64
	switch whence {
	case io.SeekStart:
		base = 0
	case io.SeekCurrent:
		base = s.pos
	case io.SeekEnd:
		base = int64(len(s.data))
	default:
		return 0, errors.New("bad whence")
	}
	np := base + off
	if np < 0 {
		return 0, errors.New("negative position")
	}
	s.pos = np
	return np, nil
}

func (s *n1FakeSource) Close() error {
	s.closed++
	return s.closeErr
}

func n1Drain(t *testing.T, a *agent) []*wa.Msg {
	t.Helper()
	var out []*wa.Msg
	for {
		select {
		case b := <-a.hiQ:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			out = append(out, m)
		case b := <-a.loQ:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			out = append(out, m)
		default:
			return out
		}
	}
}

func n1FindMsg(msgs []*wa.Msg, typ string) *wa.Msg {
	for _, m := range msgs {
		if m.T == typ {
			return m
		}
	}
	return nil
}

func TestN1GetReadErrorIsNotReportedAsEOF(t *testing.T) {
	a := n1Agent()
	src := &n1FakeSource{data: []byte("hello"), readErr: errors.New("disk read failure"), readErrAt: 2}
	a.serveGet("g-read", "fake", 0, 0, src)
	msgs := n1Drain(t, a)
	if n1FindMsg(msgs, "fbegin") == nil {
		t.Fatalf("missing fbegin: %+v", msgs)
	}
	if fend := n1FindMsg(msgs, "fend"); fend != nil {
		t.Fatalf("read error must not produce fend (got %+v)", fend)
	}
	er := n1FindMsg(msgs, "err")
	if er == nil || !strings.Contains(er.Msg, "disk read failure") {
		t.Fatalf("read error reply missing: %+v", msgs)
	}
	if src.closed != 1 {
		t.Fatalf("source closed %d times, want 1", src.closed)
	}
	var got string
	for _, m := range msgs {
		if m.T == "fbegin" && m.ID != "g-read" {
			t.Fatalf("wrong id: %+v", m)
		}
		if m.T == "fchunk" {
			b, derr := base64.StdEncoding.DecodeString(m.D)
			if derr != nil {
				t.Fatalf("decode chunk: %v", derr)
			}
			got += string(b)
		}
	}
	if got != "he" {
		t.Fatalf("sent bytes = %q, want prefix before error", got)
	}
}

func TestN1GetCloseErrorIsNotSuccess(t *testing.T) {
	a := n1Agent()
	src := &n1FakeSource{data: []byte("hello"), closeErr: errors.New("close failure")}
	a.serveGet("g-close", "fake", 0, 0, src)
	msgs := n1Drain(t, a)
	if fend := n1FindMsg(msgs, "fend"); fend != nil {
		t.Fatalf("close error must not produce fend: %+v", fend)
	}
	er := n1FindMsg(msgs, "err")
	if er == nil || !strings.Contains(er.Msg, "close") {
		t.Fatalf("close error reply missing: %+v", msgs)
	}
	if src.closed != 1 {
		t.Fatalf("source closed %d times, want 1", src.closed)
	}
}

func TestN1GetStatAndSizeChangeRejected(t *testing.T) {
	a := n1Agent()
	src := &n1FakeSource{statErr: errors.New("stat failure")}
	a.serveGet("g-stat", "fake", 0, 0, src)
	msgs := n1Drain(t, a)
	if n1FindMsg(msgs, "fbegin") != nil || n1FindMsg(msgs, "fend") != nil {
		t.Fatalf("stat error must only produce err: %+v", msgs)
	}
	if er := n1FindMsg(msgs, "err"); er == nil || !strings.Contains(er.Msg, "stat failure") {
		t.Fatalf("stat error reply missing: %+v", msgs)
	}
	if src.closed != 1 {
		t.Fatalf("source not closed after stat failure")
	}

	// File shrinks/grows relative to the fbegin size: never report a successful fend.
	a2 := n1Agent()
	src2 := &n1FakeSource{data: []byte("hello"), size: 10, hasSize: true}
	a2.serveGet("g-size", "fake", 0, 0, src2)
	msgs = n1Drain(t, a2)
	if fend := n1FindMsg(msgs, "fend"); fend != nil {
		t.Fatalf("size change must not produce fend: %+v", fend)
	}
	if er := n1FindMsg(msgs, "err"); er == nil || !strings.Contains(er.Msg, "size") {
		t.Fatalf("size change error missing: %+v", msgs)
	}

	// Directory and invalid offsets are rejected before fbegin.
	a3 := n1Agent()
	src3 := &n1FakeSource{dir: true}
	a3.serveGet("g-dir", "fake", 0, 0, src3)
	msgs = n1Drain(t, a3)
	if n1FindMsg(msgs, "fbegin") != nil || n1FindMsg(msgs, "fend") != nil || n1FindMsg(msgs, "err") == nil {
		t.Fatalf("directory get must fail early: %+v", msgs)
	}
	a4 := n1Agent()
	src4 := &n1FakeSource{data: []byte("abc")}
	a4.serveGet("g-off", "fake", 9, 0, src4)
	msgs = n1Drain(t, a4)
	if n1FindMsg(msgs, "fbegin") != nil || n1FindMsg(msgs, "err") == nil {
		t.Fatalf("invalid offset must fail early: %+v", msgs)
	}
}

func TestN1GetResumePrefixDigestAndChunkOffsets(t *testing.T) {
	a := n1Agent()
	content := "hello world"
	src := &n1FakeSource{data: []byte(content)}
	a.serveGet("g-ok", "fake", 6, 0, src)
	msgs := n1Drain(t, a)
	fbegin := n1FindMsg(msgs, "fbegin")
	if fbegin == nil || !fbegin.OK || fbegin.Size != int64(len(content)) || fbegin.Offset != 6 {
		t.Fatalf("unexpected fbegin: %+v", fbegin)
	}
	if fbegin.E != n1SHAStr(content[:6]) {
		t.Fatalf("fbegin.E prefix digest = %q, want %q", fbegin.E, n1SHAStr(content[:6]))
	}
	var chunks []*wa.Msg
	for _, m := range msgs {
		if m.T == "fchunk" {
			chunks = append(chunks, m)
		}
	}
	if len(chunks) != 1 {
		t.Fatalf("expected one chunk, got %+v", chunks)
	}
	b, err := base64.StdEncoding.DecodeString(chunks[0].D)
	if err != nil {
		t.Fatal(err)
	}
	if chunks[0].Offset != 6 || chunks[0].Size != int64(len(b)) || string(b) != "world" {
		t.Fatalf("unexpected chunk metadata/content: off=%d size=%d data=%q", chunks[0].Offset, chunks[0].Size, b)
	}
	fend := n1FindMsg(msgs, "fend")
	if fend == nil || !fend.OK || fend.Size != int64(len(content)) || fend.SHA256 != n1SHAStr(content) {
		t.Fatalf("unexpected fend: %+v", fend)
	}
}

func TestN1GetStopsWhenConnectionSendFails(t *testing.T) {
	a := n1Agent()
	a.conn = nil // no active control connection: every send fails
	big := bytes.Repeat([]byte("x"), 200*1024)
	src := &n1FakeSource{data: big}
	a.serveGet("g-dead", "fake", 0, 0, src)
	if src.closed != 1 {
		t.Fatalf("source closed %d times, want 1", src.closed)
	}
	if src.pos != 0 {
		t.Fatalf("send failure did not stop reading: read %d bytes", src.pos)
	}
	if msgs := n1Drain(t, a); len(msgs) != 0 {
		t.Fatalf("connection with nil writer produced messages: %+v", msgs)
	}
}

// ---------- ls / stat completeness markers ----------

func TestN1LsReturnsCompleteOnlyOnFullSuccess(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("bravo!"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	a.handle(&wa.Msg{T: "ls", ID: "ls-rec", Path: dir, Recursive: true})
	rep := n1NextReply(t, a)
	if rep.T != "ls" || rep.ID != "ls-rec" || !rep.OK || rep.State != "complete" {
		t.Fatalf("recursive ls must mark complete: %+v", rep)
	}
	got := map[string]wa.Entry{}
	for _, e := range rep.Entries {
		got[e.Name] = e
	}
	for name, size := range map[string]int64{"a.txt": 5, "sub/b.txt": 6} {
		e, ok := got[name]
		if !ok || e.Dir || e.Size != size || e.MTime == 0 {
			t.Fatalf("entry %s missing or incomplete: %+v (all=%+v)", name, e, rep.Entries)
		}
	}
	if e, ok := got["sub"]; !ok || !e.Dir {
		t.Fatalf("directory entry missing: %+v", rep.Entries)
	}
	a.handle(&wa.Msg{T: "ls", ID: "ls-flat", Path: dir})
	rep = n1NextReply(t, a)
	if rep.T != "ls" || !rep.OK || rep.State != "complete" {
		t.Fatalf("flat ls must mark complete: %+v", rep)
	}
	// A traversal error must never be swallowed into a "complete" listing.
	oldWalk := walkDirFn
	defer func() { walkDirFn = oldWalk }()
	walkDirFn = func(root string, fn fs.WalkDirFunc) error { return errors.New("walk denied") }
	a.handle(&wa.Msg{T: "ls", ID: "ls-err", Path: dir, Recursive: true})
	rep = n1NextReply(t, a)
	if rep.T != "err" || rep.ID != "ls-err" || !strings.Contains(rep.Msg, "walk denied") {
		t.Fatalf("ls traversal error must be reported, not marked complete: %+v", rep)
	}
	// Missing path is reported as not-found (404), never as an empty complete listing.
	a.handle(&wa.Msg{T: "ls", ID: "ls-404", Path: filepath.Join(dir, "missing")})
	rep = n1NextReply(t, a)
	if rep.T != "err" || rep.Code != 404 {
		t.Fatalf("ls of missing path must be err+404: %+v", rep)
	}
}

func TestN1StatNotFoundCode404AndHash(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	a.handle(&wa.Msg{T: "stat", ID: "st-ok", Path: p, Hash: true})
	rep := n1NextReply(t, a)
	if rep.T != "stat" || !rep.OK || rep.ID != "st-ok" || rep.Dir || rep.Size != 7 || rep.SHA256 != n1SHAStr("content") || rep.SHA256 == "" {
		t.Fatalf("unexpected stat reply: %+v", rep)
	}
	a.handle(&wa.Msg{T: "stat", ID: "st-missing", Path: filepath.Join(dir, "nope.txt"), Hash: true})
	rep = n1NextReply(t, a)
	if rep.T != "err" || rep.ID != "st-missing" || rep.Code != 404 {
		t.Fatalf("stat of missing path must be err+404: %+v", rep)
	}
	// Non-not-found failures must not be mislabelled as 404.
	a.handle(&wa.Msg{T: "stat", ID: "st-invalid", Path: "bad\x00name"})
	rep = n1NextReply(t, a)
	if rep.T != "err" || rep.ID != "st-invalid" || rep.Code == 404 {
		t.Fatalf("invalid path failure must not report 404: %+v", rep)
	}
	// Directory with Hash=true must still return a stat reply (no file hash).
	a.handle(&wa.Msg{T: "stat", ID: "st-dir", Path: dir, Hash: true})
	rep = n1NextReply(t, a)
	if rep.T != "stat" || !rep.OK || !rep.Dir || rep.SHA256 != "" {
		t.Fatalf("unexpected dir stat: %+v", rep)
	}
}

// ---------- update_stage compatibility / duplicate id / rename failure ----------

func TestN1UpdateStageUploadShapeStillWorksAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".u-stage.tmp")
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	// Mirrors doUpdateStage in update.go: upload{f, p} with all new fields zero.
	a.mu.Lock()
	a.uploads["u-stage"] = &upload{f: f, p: tmp}
	a.mu.Unlock()
	a.handle(&wa.Msg{T: "fchunk", ID: "u-stage", D: n1B64("stage-data")})
	a.handle(&wa.Msg{T: "fend", ID: "u-stage"})
	rep := n1NextReply(t, a)
	if rep.T != "fend" || rep.ID != "u-stage" || !rep.OK || rep.Size != 10 || rep.SHA256 != n1SHAStr("stage-data") {
		t.Fatalf("update_stage-style upload must keep working: %+v", rep)
	}
	if got := n1Read(t, tmp); got != "stage-data" {
		t.Fatalf("staged update file = %q", got)
	}
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("upload table still has %d entries", n)
	}

	// A second update-stage-style upload interrupted by disconnect must lose its temp file.
	tmp2 := filepath.Join(dir, ".u-stage2.tmp")
	f2, err := os.Create(tmp2)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.uploads["u-stage2"] = &upload{f: f2, p: tmp2}
	a.mu.Unlock()
	a.handle(&wa.Msg{T: "fchunk", ID: "u-stage2", D: n1B64("partial")})
	a.cleanupUploadsOnDisconnect()
	if _, err := os.Stat(tmp2); !os.IsNotExist(err) {
		t.Fatalf("disconnect left update_stage temp file behind: %v", err)
	}
	n1WantFiles(t, dir, ".u-stage.tmp")
}

func TestN1IdleSweepHandlesDirectUploadWithZeroLastActive(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".u-idle.tmp")
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	a.mu.Lock()
	a.uploads["u-direct"] = &upload{f: f, p: tmp} // zero lastActive, like doUpdateStage
	a.mu.Unlock()
	now := time.Now()
	// First sweep gives directly-registered uploads a grace period instead of instant expiry.
	a.sweepIdleUploads(now, uploadIdleTimeout)
	if n := n1Uploads(a); n != 1 {
		t.Fatalf("first sweep expired direct upload immediately: %d", n)
	}
	n1ExpectNoReply(t, a)
	a.sweepIdleUploads(now.Add(uploadIdleTimeout+time.Second), uploadIdleTimeout)
	n1ExpectErr(t, a, "u-direct")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("idle sweep left %d uploads", n)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("idle sweep left update temp behind: %v", err)
	}
}

func TestN1PutDuplicateUploadIDRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-dup-id", Path: target, Size: 5})
	a.handle(&wa.Msg{T: "put", ID: "u-dup-id", Path: target, Size: 5})
	m := n1ExpectErr(t, a, "u-dup-id")
	if !strings.Contains(m.Msg, "already") {
		t.Fatalf("duplicate upload id error unclear: %q", m.Msg)
	}
	if n := n1Uploads(a); n != 1 {
		t.Fatalf("duplicate put disturbed the active upload: %d", n)
	}
	// The original upload still completes normally.
	a.handle(&wa.Msg{T: "fchunk", ID: "u-dup-id", D: n1B64("hello")})
	a.handle(&wa.Msg{T: "fend", ID: "u-dup-id"})
	fend := n1NextReply(t, a)
	if fend.T != "fend" || !fend.OK || fend.Size != 5 || fend.SHA256 != n1SHAStr("hello") {
		t.Fatalf("unexpected fend after duplicate-id rejection: %+v", fend)
	}
	n1WantFiles(t, dir, "keep.txt")
}

func TestN1PutCommitRenameFailureKeepsOldTargetAndCleansStage(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1Agent()
	n1PutStart(t, a, &wa.Msg{T: "put", ID: "u-rename", Path: target, Size: 5, SHA256: n1SHAStr("hello")})
	a.handle(&wa.Msg{T: "fchunk", ID: "u-rename", D: n1B64("hello")})
	oldRename := renameFile
	defer func() { renameFile = oldRename }()
	renameFile = func(from, to string) error { return errors.New("simulated rename failure") }
	a.handle(&wa.Msg{T: "fend", ID: "u-rename"})
	m := n1ExpectErr(t, a, "u-rename")
	if !strings.Contains(m.Msg, "commit") {
		t.Fatalf("rename failure not reported: %q", m.Msg)
	}
	if got := n1Read(t, target); got != "OLD" {
		t.Fatalf("rename failure changed target: %q", got)
	}
	n1WantFiles(t, dir, "keep.txt")
	if n := n1Uploads(a); n != 0 {
		t.Fatalf("rename failure left %d uploads", n)
	}
}

// ---------- tar get ----------

func n1CollectTarGet(t *testing.T, a *agent, id string) []*wa.Msg {
	t.Helper()
	var out []*wa.Msg
	for i := 0; i < 10000; i++ {
		m := n1NextReply(t, a)
		out = append(out, m)
		if m.ID == id && (m.T == "fend" || m.T == "err") {
			return out
		}
	}
	t.Fatalf("tar get did not terminate: %d replies", len(out))
	return nil
}

func TestN1TarGetStreamsValidArchiveAndReportsWireHash(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("bravo"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		state  string
		expect map[string]string
	}{
		{"plain", "", map[string]string{"a.txt": "alpha", "sub/b.txt": "bravo"}},
		{"gzip", "gz", map[string]string{"a.txt": "alpha", "sub/b.txt": "bravo"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := n1Agent()
			id := "tg-" + tc.name
			a.handle(&wa.Msg{T: "tar", ID: id, Path: dir, State: tc.state})
			msgs := n1CollectTarGet(t, a, id)
			var stream []byte
			var fbegin, fend *wa.Msg
			for _, m := range msgs {
				switch m.T {
				case "fbegin":
					fbegin = m
				case "fchunk":
					b, derr := base64.StdEncoding.DecodeString(m.D)
					if derr != nil {
						t.Fatalf("decode tar chunk: %v", derr)
					}
					stream = append(stream, b...)
				case "fend":
					fend = m
				case "err":
					t.Fatalf("tar get failed: %+v", m)
				}
			}
			if fbegin == nil || fend == nil || !fend.OK {
				t.Fatalf("incomplete tar get replies: %+v", msgs)
			}
			if fend.Size != int64(len(stream)) || fend.SHA256 != n1SHA(stream) {
				t.Fatalf("tar fend hash/size mismatch: size=%d sha=%s, stream=%d/%s", fend.Size, fend.SHA256, len(stream), n1SHA(stream))
			}
			raw := stream
			if tc.state == "gz" {
				zr, gerr := gzip.NewReader(bytes.NewReader(stream))
				if gerr != nil {
					t.Fatalf("gzip reader: %v", gerr)
				}
				raw, gerr = io.ReadAll(zr)
				if gerr != nil {
					t.Fatalf("gunzip tar: %v", gerr)
				}
				if cerr := zr.Close(); cerr != nil {
					t.Fatalf("close gzip: %v", cerr)
				}
			}
			tr := tar.NewReader(bytes.NewReader(raw))
			got := map[string]string{}
			for {
				hdr, terr := tr.Next()
				if terr == io.EOF {
					break
				}
				if terr != nil {
					t.Fatalf("tar next: %v", terr)
				}
				if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
					continue
				}
				b, rerr := io.ReadAll(tr)
				if rerr != nil {
					t.Fatalf("tar read %s: %v", hdr.Name, rerr)
				}
				got[filepath.ToSlash(hdr.Name)] = string(b)
			}
			for name, want := range tc.expect {
				if got[name] != want {
					t.Fatalf("archive entry %s = %q, want %q", name, got[name], want)
				}
			}
		})
	}
}

func TestN1TarGetWriteErrorIsReportedNotSwallowed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := writeTarDirFn
	defer func() { writeTarDirFn = old }()
	writeTarDirFn = func(tw *tar.Writer, root string) (int, int64, error) {
		return 0, 0, errors.New("simulated tar read error")
	}
	a := n1Agent()
	a.handle(&wa.Msg{T: "tar", ID: "tg-err", Path: dir})
	msgs := n1CollectTarGet(t, a, "tg-err")
	var sawErr, sawFend bool
	for _, m := range msgs {
		switch m.T {
		case "err":
			sawErr = true
			if !strings.Contains(m.Msg, "simulated tar read error") {
				t.Fatalf("tar write error not surfaced: %q", m.Msg)
			}
		case "fend":
			sawFend = true
		}
	}
	if !sawErr || sawFend {
		t.Fatalf("tar write failure must end in err only: %+v", msgs)
	}
}
