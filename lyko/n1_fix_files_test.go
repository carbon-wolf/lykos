package main

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- F2b：普通 WSS 下载必须同时接受 fbegin.OK 与 fend.OK ----------
//
// 这些用例先在旧实现上失败（旧实现只核对大小/摘要，忽略两个阶段的否定状态），
// 修复后要求：任一否定状态即使大小/摘要正确也清理暂存、保留旧文件并明确失败。

func n1FixBeginOK(size, offset int64, ok bool) wa.Msg {
	return wa.Msg{T: "fbegin", ID: n1DlID, Size: size, Offset: offset, OK: ok}
}

func n1FixEndOK(size int64, sha string, ok bool) wa.Msg {
	return wa.Msg{T: "fend", ID: n1DlID, Size: size, SHA256: sha, OK: ok}
}

func TestN1FixWSSDownloadRejectsNegativeStatus(t *testing.T) {
	const normal = "hello"
	normalSHA := n1SHA(normal)
	const prefix = "ABCDEF"
	const full = prefix + "GHIJ"
	fullSHA := n1SHA(full)

	for _, tc := range []struct {
		name     string
		localOld string
		offset   int64
		exp      *fileExpectation
		msgs     []wa.Msg
	}{
		{
			name: "normal-fbegin-ok-false", localOld: "old-good",
			msgs: []wa.Msg{
				n1FixBeginOK(int64(len(normal)), 0, false),
				n1Chunk(normal, 0, int64(len(normal))),
				n1FixEndOK(int64(len(normal)), normalSHA, true),
			},
		},
		{
			name: "normal-fend-ok-false", localOld: "old-good",
			msgs: []wa.Msg{
				n1FixBeginOK(int64(len(normal)), 0, true),
				n1Chunk(normal, 0, int64(len(normal))),
				n1FixEndOK(int64(len(normal)), normalSHA, false),
			},
		},
		{
			name: "empty-fbegin-ok-false", localOld: "old-good",
			msgs: []wa.Msg{
				n1FixBeginOK(0, 0, false),
				n1FixEndOK(0, n1SHA(""), true),
			},
		},
		{
			name: "empty-fend-ok-false", localOld: "old-good",
			msgs: []wa.Msg{
				n1FixBeginOK(0, 0, true),
				n1FixEndOK(0, n1SHA(""), false),
			},
		},
		{
			name: "resume-fbegin-ok-false", localOld: prefix, offset: int64(len(prefix)),
			exp: &fileExpectation{Size: int64(len(full)), SHA256: fullSHA},
			msgs: []wa.Msg{
				{T: "fbegin", ID: n1DlID, Size: int64(len(full)), Offset: int64(len(prefix)), SHA256: fullSHA, E: n1SHA(prefix), OK: false},
				{T: "fchunk", ID: n1DlID, D: n1B64("GHIJ"), Offset: int64(len(prefix)), Size: 4},
				n1FixEndOK(int64(len(full)), fullSHA, true),
			},
		},
		{
			name: "resume-fend-ok-false", localOld: prefix, offset: int64(len(prefix)),
			exp: &fileExpectation{Size: int64(len(full)), SHA256: fullSHA},
			msgs: []wa.Msg{
				{T: "fbegin", ID: n1DlID, Size: int64(len(full)), Offset: int64(len(prefix)), SHA256: fullSHA, E: n1SHA(prefix), OK: true},
				{T: "fchunk", ID: n1DlID, D: n1B64("GHIJ"), Offset: int64(len(prefix)), Size: 4},
				n1FixEndOK(int64(len(full)), fullSHA, false),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			local := filepath.Join(dir, "target.bin")
			if err := os.WriteFile(local, []byte(tc.localOld), 0644); err != nil {
				t.Fatal(err)
			}
			_, err, code := n1RunDl(t, local, tc.offset, tc.exp, 2*time.Second, nil, tc.msgs...)
			if err == nil || code == exitOK {
				t.Fatalf("negative remote status must fail download (err=%v code=%d)", err, code)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "ok=false") {
				t.Fatalf("error should explain negative status OK=false, got %v", err)
			}
			n1MustContent(t, local, tc.localOld)
			names := n1DirNames(t, dir)
			if len(names) != 1 || !names["target.bin"] {
				t.Fatalf("temp leftover or target missing after negative-status failure: %v", names)
			}
		})
	}
}

// ---------- F2a：独占压缩临时文件；只清理本次创建的文件 ----------

func n1FixGunzipFile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open compressed temp: %v", err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	b, rerr := io.ReadAll(zr)
	zerr := zr.Close()
	if rerr != nil || zerr != nil {
		t.Fatalf("read compressed temp: read=%v close=%v", rerr, zerr)
	}
	return b
}

func n1FixCompressedTemps(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var out []string
	for _, d := range des {
		name := d.Name()
		if strings.HasPrefix(name, ".") && strings.Contains(name, ".tx-") && strings.HasSuffix(name, ".gz") {
			out = append(out, name)
		}
	}
	return out
}

func n1FixAssertOnlySourceAndSibling(t *testing.T, dir, src, sibling string) {
	t.Helper()
	names := n1DirNames(t, dir)
	if len(names) != 2 || !names[filepath.Base(src)] || !names[filepath.Base(sibling)] {
		t.Fatalf("unexpected directory contents (owned temp leftover or sibling lost): %v", names)
	}
}

func TestN1FixGzipToExclusiveTempOwnership(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	sibling := src + ".tx.gz"
	const sourceBytes = "source-content-for-compression-0123456789"
	const siblingBytes = "pre-existing file at the legacy fixed suffix"
	if err := os.WriteFile(src, []byte(sourceBytes), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte(siblingBytes), 0644); err != nil {
		t.Fatal(err)
	}

	// 1) 成功：返回本次独占创建的新路径，内容为源文件 gzip；相邻文件与源文件不变。
	tmp, size, err := gzipToExclusiveTemp(src)
	if err != nil {
		t.Fatalf("gzipToExclusiveTemp: %v", err)
	}
	if tmp == src || tmp == sibling {
		t.Fatalf("compressed temp %q must not be the source or the legacy fixed path", tmp)
	}
	if filepath.Dir(tmp) != dir {
		t.Fatalf("compressed temp dir = %q, want %q", filepath.Dir(tmp), dir)
	}
	if got := n1FixGunzipFile(t, tmp); string(got) != sourceBytes {
		t.Fatalf("compressed temp content = %q, want source bytes", got)
	}
	if fi, serr := os.Stat(tmp); serr != nil || fi.Size() != size {
		t.Fatalf("compressed temp size mismatch: stat=%v reported=%d", serr, size)
	}
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, sourceBytes)
	if err := os.Remove(tmp); err != nil {
		t.Fatalf("cleanup owned temp: %v", err)
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)

	// 2) 压缩失败：只删除本次创建的部分临时文件，绝不触碰相邻文件。
	oldWriter := gzipToTempWriter
	t.Cleanup(func() { gzipToTempWriter = oldWriter })
	gzipToTempWriter = func(src string, out *os.File) error {
		if _, werr := out.Write([]byte("partial-compressed-bytes")); werr != nil {
			return werr
		}
		return errors.New("injected compression failure")
	}
	if _, _, gerr := gzipToExclusiveTemp(src); gerr == nil {
		t.Fatal("injected compression failure must be returned")
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, sourceBytes)
	gzipToTempWriter = oldWriter

	// 3) 两次并行压缩：各自独占路径、内容正确、互不覆盖，也都不触碰相邻文件。
	start := make(chan struct{})
	type result struct {
		path string
		size int64
		err  error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			p, n, e := gzipToExclusiveTemp(src)
			results <- result{p, n, e}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	seen := map[string]bool{}
	for r := range results {
		if r.err != nil {
			t.Fatalf("parallel compress failed: %v", r.err)
		}
		if r.path == src || r.path == sibling || seen[r.path] {
			t.Fatalf("parallel compress produced colliding/unsafe temp path %q", r.path)
		}
		seen[r.path] = true
		if got := n1FixGunzipFile(t, r.path); string(got) != sourceBytes {
			t.Fatalf("parallel temp content mismatch: %q", got)
		}
		if fi, serr := os.Stat(r.path); serr != nil || fi.Size() != r.size {
			t.Fatalf("parallel temp size mismatch: %v vs %d", serr, r.size)
		}
		if err := os.Remove(r.path); err != nil {
			t.Fatalf("cleanup parallel temp: %v", err)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("parallel compress should create two distinct temps, got %d", len(seen))
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, sourceBytes)
}

func TestN1FixCompressedPutSendLifecycle(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	sibling := src + ".tx.gz"
	content := strings.Repeat("compressed-send-payload-", 512)
	const siblingBytes = "sibling-sentinel-must-survive"
	if err := os.WriteFile(src, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte(siblingBytes), 0644); err != nil {
		t.Fatal(err)
	}
	oldHook := p2pPutRunHook
	t.Cleanup(func() { p2pPutRunHook = oldHook })
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}

	// 1) 发送成功：发送期间恰好存在一个本次独占的压缩临时文件（gzip 内容等于源），
	//    返回后临时文件被清理，源与相邻文件字节不变。
	observed := false
	p2pPutRunHook = func(c *ctl, agentID string, op p2pOp, transfer func(*wa.P2P, <-chan wa.Msg, string) (p2pRes, error)) (p2pRes, error) {
		if op.op != "put" || !op.gzip {
			t.Errorf("unexpected op reached send: %+v", op)
		}
		temps := n1FixCompressedTemps(t, dir)
		if len(temps) != 1 {
			t.Errorf("expected exactly one owned compressed temp during send, got %v", temps)
		} else {
			p := filepath.Join(dir, temps[0])
			if p == src || p == sibling {
				t.Errorf("owned temp %q collided with source/sibling", p)
			}
			if got := n1FixGunzipFile(t, p); string(got) != content {
				t.Errorf("owned temp gzip content mismatch (len=%d)", len(got))
			}
		}
		n1MustContent(t, sibling, siblingBytes)
		n1MustContent(t, src, content)
		observed = true
		return p2pRes{SHA256: n1SHA(content), Size: int64(len(content)), Mode: "direct"}, nil
	}
	res, err := c.p2pPutFile("agent-1", "C:\\remote\\payload.bin", src, 0, true, time.Second, nil)
	if err != nil || !observed {
		t.Fatalf("compressed put success path failed: err=%v observed=%v", err, observed)
	}
	if res.Size != int64(len(content)) || res.SHA256 != n1SHA(content) || res.Mode != "direct" {
		t.Fatalf("unexpected compressed put result: %+v", res)
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, content)

	// 2) 发送失败：同样只清理本次创建的临时文件。
	p2pPutRunHook = func(c *ctl, agentID string, op p2pOp, transfer func(*wa.P2P, <-chan wa.Msg, string) (p2pRes, error)) (p2pRes, error) {
		if temps := n1FixCompressedTemps(t, dir); len(temps) != 1 {
			t.Errorf("expected one owned temp during failed send, got %v", temps)
		}
		return p2pRes{}, newP2PError("put", p2pStateUnknown, "direct", "injected-send-failure", errors.New("injected send failure"))
	}
	if _, serr := c.p2pPutFile("agent-1", "C:\\remote\\payload.bin", src, 0, true, time.Second, nil); serr == nil {
		t.Fatal("injected send failure must be returned")
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, content)
}

func TestN1FixCompressedPutFailureCleansOwnTempOnly(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	sibling := src + ".tx.gz"
	content := strings.Repeat("compress-failure-source-", 128)
	const siblingBytes = "sibling-sentinel-compress-failure"
	if err := os.WriteFile(src, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte(siblingBytes), 0644); err != nil {
		t.Fatal(err)
	}
	oldWriter := gzipToTempWriter
	t.Cleanup(func() { gzipToTempWriter = oldWriter })
	gzipToTempWriter = func(src string, out *os.File) error {
		if _, werr := out.Write([]byte("partial-compressed-bytes")); werr != nil {
			return werr
		}
		return errors.New("injected compression failure")
	}
	oldHook := p2pPutRunHook
	t.Cleanup(func() { p2pPutRunHook = oldHook })
	p2pPutRunHook = func(c *ctl, agentID string, op p2pOp, transfer func(*wa.P2P, <-chan wa.Msg, string) (p2pRes, error)) (p2pRes, error) {
		t.Error("compression failure must not proceed to send")
		return p2pRes{}, errors.New("unreachable")
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	_, err := c.p2pPutFile("agent-1", "C:\\remote\\payload.bin", src, 0, true, time.Second, nil)
	if err == nil {
		t.Fatal("compression failure must be returned")
	}
	var pe *p2pError
	if !errors.As(err, &pe) || pe.State != p2pStateNotStarted || pe.Kind != failureLocal {
		t.Fatalf("compression failure must stay a definite local pre-dispatch error, got %#v", err)
	}
	n1FixAssertOnlySourceAndSibling(t, dir, src, sibling)
	n1MustContent(t, sibling, siblingBytes)
	n1MustContent(t, src, content)
}
