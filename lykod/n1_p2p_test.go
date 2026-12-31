//go:build windows

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func n1P2PAgent(id string, s *p2pSess) *agent {
	a := n1Agent()
	a.p2p = map[string]*p2pSess{id: s}
	return a
}

func n1P2PMessages(t *testing.T, a *agent) []*wa.Msg {
	t.Helper()
	var out []*wa.Msg
	for {
		select {
		case b := <-a.hiQ:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode p2p message: %v", err)
			}
			if m.T == "p2p" {
				out = append(out, m)
			}
		default:
			return out
		}
	}
}

func n1P2PTerminal(t *testing.T, msgs []*wa.Msg) *wa.Msg {
	t.Helper()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Cmd == "done" || msgs[i].Cmd == "err" {
			return msgs[i]
		}
	}
	t.Fatalf("no p2p done/err reply in %+v", msgs)
	return nil
}

// n1Recv 返回一个直接把 data 写到 base 偏移的注入接收器；hook 在写入前执行，
// 用来模拟传输期间目标被第三方改动。
func n1Recv(data string, hook func()) p2pRecvFunc {
	return func(w io.WriterAt, base int64) (int64, error) {
		if hook != nil {
			hook()
		}
		if len(data) > 0 {
			if _, err := w.WriteAt([]byte(data), base); err != nil {
				return 0, err
			}
		}
		return int64(len(data)), nil
	}
}

func n1ReadOrMissing(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "<missing>"
		}
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func TestN1P2PPutRejectsTargetModifiedDuringTransfer(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	const data = "new-content"
	a := n1P2PAgent("p1", &p2pSess{})
	recv := n1Recv(data, func() {
		// 第三方在传输期间用新版本覆盖目标。
		if err := os.WriteFile(target, []byte("v2-new-version"), 0o644); err != nil {
			t.Errorf("overwrite target: %v", err)
		}
	})
	keep := a.p2pPut("p1", p2pReq{op: "put", path: target, sha: n1SHAStr(data)}, a.p2p["p1"], recv)
	if !keep {
		t.Fatal("target conflict is a local policy refusal and must keep the UDP link")
	}
	msgs := n1P2PMessages(t, a)
	term := n1P2PTerminal(t, msgs)
	if term.Cmd != "err" || term.Msg != "target-changed" {
		t.Fatalf("expected target-changed err, got %+v", term)
	}
	for _, m := range msgs {
		if m.Cmd == "done" {
			t.Fatalf("conflicting upload must not send done: %+v", msgs)
		}
	}
	if got := n1ReadOrMissing(t, target); got != "v2-new-version" {
		t.Fatalf("new target version was overwritten: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutRejectsSameSizeSameMtimeModification(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("AAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	mtime := st.ModTime()
	const data = "BBBB"
	a := n1P2PAgent("p2", &p2pSess{})
	recv := n1Recv(data, func() {
		if err := os.WriteFile(target, []byte(data), 0o644); err != nil {
			t.Errorf("write target: %v", err)
		}
		if err := os.Chtimes(target, mtime, mtime); err != nil {
			t.Errorf("restore mtime: %v", err)
		}
	})
	a.p2pPut("p2", p2pReq{op: "put", path: target, sha: n1SHAStr(data)}, a.p2p["p2"], recv)
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "target-changed" {
		t.Fatalf("same-size same-mtime rewrite must be detected by digest snapshot: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != data {
		t.Fatalf("modified target was overwritten: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutShaMismatchKeepsOldTargetAndCleansPart(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("p3", &p2pSess{})
	a.p2pPut("p3", p2pReq{op: "put", path: target, sha: n1SHAStr("expected-content")}, a.p2p["p3"], n1Recv("other-content", nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "sha-mismatch" {
		t.Fatalf("expected sha-mismatch, got %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "old" {
		t.Fatalf("sha mismatch replaced old target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutSuccessAtomicallyReplacesAndSignalsDone(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	const data = "fresh-content"
	a := n1P2PAgent("p4", &p2pSess{})
	// 在真正 rename 之前检查：目标仍是旧版本、暂存文件已完整存在（不是先删旧再放新）。
	oldRename := renameFile
	defer func() { renameFile = oldRename }()
	renameCalls := 0
	renameFile = func(from, to string) error {
		renameCalls++
		if to != target {
			t.Errorf("unexpected rename destination %q", to)
		}
		if got := n1ReadOrMissing(t, target); got != "old" {
			t.Errorf("target was removed or modified before atomic rename: %q", got)
		}
		if got := n1ReadOrMissing(t, from); got != data {
			t.Errorf("staged part content = %q, want %q", got, data)
		}
		return oldRename(from, to)
	}
	keep := a.p2pPut("p4", p2pReq{op: "put", path: target, sha: n1SHAStr(data)}, a.p2p["p4"], n1Recv(data, nil))
	if !keep {
		t.Fatal("successful put must keep the link")
	}
	if renameCalls != 1 {
		t.Fatalf("rename called %d times, want 1", renameCalls)
	}
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "done" || term.SHA256 != n1SHAStr(data) || term.Size != int64(len(data)) {
		t.Fatalf("unexpected done: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != data {
		t.Fatalf("target = %q, want %q", got, data)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutRequiresFullDigest(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("p5", &p2pSess{})
	a.p2pPut("p5", p2pReq{op: "put", path: target}, a.p2p["p5"], n1Recv("new", nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "missing-sha" {
		t.Fatalf("upload without expected digest must fail closed: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "old" {
		t.Fatalf("digest-less upload replaced target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutResumeVerifiesFullDigestAndPrefix(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("HELLO"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := "HELLOWORLD"
	a := n1P2PAgent("p6", &p2pSess{})
	// 1) 缺摘要的续传直接拒绝，保留旧文件。
	a.p2pPut("p6", p2pReq{op: "put", path: target, offset: 5}, a.p2p["p6"], n1Recv(full[5:], nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "missing-sha" {
		t.Fatalf("resume without digest must fail closed: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "HELLO" {
		t.Fatalf("digest-less resume changed target: %q", got)
	}
	// 2) 正确摘要的续传通过整文件摘要验证并提交。
	a.p2pPut("p6", p2pReq{op: "put", path: target, offset: 5, sha: n1SHAStr(full)}, a.p2p["p6"], n1Recv(full[5:], nil))
	msgs := n1P2PMessages(t, a)
	term = n1P2PTerminal(t, msgs)
	if term.Cmd != "done" || term.SHA256 != n1SHAStr(full) || term.Size != int64(len(full)) {
		t.Fatalf("unexpected resume done: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != full {
		t.Fatalf("resumed target = %q, want %q", got, full)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutResumeRejectsInconsistentPrefix(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("HELLX"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := "HELLOWORLD"
	a := n1P2PAgent("p7", &p2pSess{})
	a.p2pPut("p7", p2pReq{op: "put", path: target, offset: 5, sha: n1SHAStr(full)}, a.p2p["p7"], n1Recv(full[5:], nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "sha-mismatch" {
		t.Fatalf("inconsistent remote prefix must be caught by final digest: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "HELLX" {
		t.Fatalf("bad resume overwrote target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutResumeRejectsTargetChangedDuringTransfer(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("HELLO"), 0o644); err != nil {
		t.Fatal(err)
	}
	full := "HELLOWORLD"
	a := n1P2PAgent("p8", &p2pSess{})
	recv := n1Recv(full[5:], func() {
		// 第三方追加了内容（旧前缀仍一致，最终摘要也恰好匹配本地期望），但目标已是新版本。
		if err := os.WriteFile(target, []byte("HELLO!"), 0o644); err != nil {
			t.Errorf("modify target: %v", err)
		}
	})
	a.p2pPut("p8", p2pReq{op: "put", path: target, offset: 5, sha: n1SHAStr(full)}, a.p2p["p8"], recv)
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "target-changed" {
		t.Fatalf("target changed during resume must be rejected: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "HELLO!" {
		t.Fatalf("new target version was overwritten: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutRejectsTargetCreatedDuringTransfer(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	const data = "new-file"
	a := n1P2PAgent("p9", &p2pSess{})
	recv := n1Recv(data, func() {
		if err := os.WriteFile(target, []byte("created-by-someone-else"), 0o644); err != nil {
			t.Errorf("create target: %v", err)
		}
	})
	a.p2pPut("p9", p2pReq{op: "put", path: target, sha: n1SHAStr(data)}, a.p2p["p9"], recv)
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "target-changed" {
		t.Fatalf("newly created target must not be overwritten: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "created-by-someone-else" {
		t.Fatalf("concurrently created target was overwritten: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutGzipSuccessAndTempCleanup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	plain := "gunzipped-new-content"
	gz := n1GzipBytes(t, []byte(plain))
	a := n1P2PAgent("p10", &p2pSess{})
	a.p2pPut("p10", p2pReq{op: "put", path: target, gzip: true, sha: n1SHAStr(plain)}, a.p2p["p10"], n1Recv(string(gz), nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "done" || term.SHA256 != n1SHAStr(plain) || term.Size != int64(len(plain)) {
		t.Fatalf("unexpected gzip done: %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != plain {
		t.Fatalf("gzip target = %q, want %q", got, plain)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutGzipFailuresCleanTempsAndKeepOldTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1) 非法 gzip 流：gunzip 失败，旧目标与目录保持干净。
	a := n1P2PAgent("p11", &p2pSess{})
	a.p2pPut("p11", p2pReq{op: "put", path: target, gzip: true, sha: n1SHAStr("whatever")}, a.p2p["p11"], n1Recv("definitely-not-gzip", nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "gunzip-fail" {
		t.Fatalf("expected gunzip-fail, got %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "old" {
		t.Fatalf("failed gunzip replaced target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
	// 2) 合法 gzip 但内容摘要与期望不符：sha-mismatch，清理 .part/.gz.part。
	a2 := n1P2PAgent("p12", &p2pSess{})
	gz := n1GzipBytes(t, []byte("other-content"))
	a2.p2pPut("p12", p2pReq{op: "put", path: target, gzip: true, sha: n1SHAStr("wanted-content")}, a2.p2p["p12"], n1Recv(string(gz), nil))
	term = n1P2PTerminal(t, n1P2PMessages(t, a2))
	if term.Cmd != "err" || term.Msg != "sha-mismatch" {
		t.Fatalf("expected sha-mismatch, got %+v", term)
	}
	if got := n1ReadOrMissing(t, target); got != "old" {
		t.Fatalf("gzip sha mismatch replaced target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutGzipResumeRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("p13", &p2pSess{})
	a.p2pPut("p13", p2pReq{op: "put", path: target, offset: 3, gzip: true, sha: n1SHAStr("old")}, a.p2p["p13"], n1Recv("x", nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "bad-gzip-resume" {
		t.Fatalf("expected bad-gzip-resume, got %+v", term)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutReceiveErrorCleansPartAndDropsLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("p14", &p2pSess{})
	recv := p2pRecvFunc(func(w io.WriterAt, base int64) (int64, error) {
		if _, err := w.WriteAt([]byte("partial"), 0); err != nil {
			return 0, err
		}
		return 0, errors.New("simulated udp stall")
	})
	keep := a.p2pPut("p14", p2pReq{op: "put", path: target, sha: n1SHAStr("complete")}, a.p2p["p14"], recv)
	if keep {
		t.Fatal("receive/transport error must drop the UDP link")
	}
	msgs := n1P2PMessages(t, a)
	term := n1P2PTerminal(t, msgs)
	if term.Cmd != "err" || !strings.HasPrefix(term.Msg, "rx:") {
		t.Fatalf("expected rx error, got %+v", term)
	}
	for _, m := range msgs {
		if m.Cmd == "done" {
			t.Fatalf("failed receive must not send done: %+v", msgs)
		}
	}
	if got := n1ReadOrMissing(t, target); got != "old" {
		t.Fatalf("failed receive changed target: %q", got)
	}
	n1WantFiles(t, dir, "t.txt")
}

func TestN1P2PPutTargetDirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "adir")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("p15", &p2pSess{})
	a.p2pPut("p15", p2pReq{op: "put", path: target, sha: n1SHAStr("x")}, a.p2p["p15"], n1Recv("x", nil))
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "target-is-dir" {
		t.Fatalf("expected target-is-dir, got %+v", term)
	}
	n1WantFiles(t, dir)
}

// ---------- p2p get ----------

func TestN1P2PGetSendErrorReportsTxWithoutDone(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(p, []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("g1", &p2pSess{})
	keep := a.p2pGet("g1", p2pReq{op: "get", path: p}, a.p2p["g1"], func(f *os.File, start, length int64) error {
		if start != 0 || length != int64(len("hello world")) {
			t.Errorf("unexpected range start=%d length=%d", start, length)
		}
		return errors.New("simulated tx failure")
	})
	if keep {
		t.Fatal("send error must drop the UDP link")
	}
	msgs := n1P2PMessages(t, a)
	term := n1P2PTerminal(t, msgs)
	if term.Cmd != "err" || !strings.HasPrefix(term.Msg, "tx:") {
		t.Fatalf("expected tx error, got %+v", term)
	}
	for _, m := range msgs {
		if m.Cmd == "done" {
			t.Fatalf("send failure must not send done: %+v", msgs)
		}
	}
}

func TestN1P2PGetSuccessReportsFullSHA(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.txt")
	content := "hello world"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	a := n1P2PAgent("g2", &p2pSess{})
	keep := a.p2pGet("g2", p2pReq{op: "get", path: p}, a.p2p["g2"], func(f *os.File, start, length int64) error { return nil })
	if !keep {
		t.Fatal("successful get must keep the link")
	}
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "done" || term.SHA256 != n1SHAStr(content) || term.Size != int64(len(content)) {
		t.Fatalf("unexpected get done: %+v", term)
	}
}

func TestN1P2PGetMissingFileKeepsLink(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "missing.txt")
	a := n1P2PAgent("g3", &p2pSess{})
	keep := a.p2pGet("g3", p2pReq{op: "get", path: p}, a.p2p["g3"], func(f *os.File, start, length int64) error {
		t.Error("send must not be attempted for missing file")
		return nil
	})
	if !keep {
		t.Fatal("missing file must keep the UDP link")
	}
	term := n1P2PTerminal(t, n1P2PMessages(t, a))
	if term.Cmd != "err" || term.Msg != "read-file" {
		t.Fatalf("expected read-file err, got %+v", term)
	}
}
