package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type n1PutHookRecorder struct {
	snaps     []remoteSnapshot
	snapCalls int
	p2pCalls  int
	wssCalls  int
	p2pRes    p2pRes
	p2pErr    error
	wssRes    *fileOut
	wssCode   int
	wssOpts   xferOpts
}

func n1InstallPutHooks(t *testing.T, r *n1PutHookRecorder) {
	t.Helper()
	oldP2P, oldSnap, oldWSS := putP2PFileHook, putSnapshotRemoteHook, putWSSHook
	t.Cleanup(func() { putP2PFileHook, putSnapshotRemoteHook, putWSSHook = oldP2P, oldSnap, oldWSS })
	putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
		idx := r.snapCalls
		r.snapCalls++
		if len(r.snaps) == 0 {
			return remoteSnapshot{}
		}
		if idx >= len(r.snaps) {
			idx = len(r.snaps) - 1
		}
		return r.snaps[idx]
	}
	putP2PFileHook = func(c *ctl, agentID, remote, local string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		r.p2pCalls++
		return r.p2pRes, r.p2pErr
	}
	putWSSHook = func(c *ctl, agentID, local, remote string, fileSize int64, sum string, rate int, timeout time.Duration, opts xferOpts, res *fileOut, plan putPlan) (*fileOut, int) {
		r.wssCalls++
		r.wssOpts = opts
		if r.wssRes != nil {
			return r.wssRes, r.wssCode
		}
		res.OK = true
		res.Mode = "wss-relay"
		res.Result = putResultCommitted
		res.Size = fileSize
		res.SHA256 = sum
		return res, exitOK
	}
}

func n1LocalInput(t *testing.T, content string) (string, string, int64) {
	t.Helper()
	local := filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(local, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return local, n1SHA(content), int64(len(content))
}

func n1OldSnapshot(content string) remoteSnapshot {
	return remoteSnapshot{Known: true, Exists: true, Size: int64(len(content)), SHA256: n1SHA(content)}
}

func n1AbsentSnapshot() remoteSnapshot {
	return remoteSnapshot{Known: true, Exists: false}
}

func TestN1P2PErrorSemantics(t *testing.T) {
	for _, tc := range []struct {
		state p2pCommitState
		may   bool
	}{
		{p2pStateNotStarted, false},
		{p2pStateFailed, false},
		{p2pStateCommitted, true},
		{p2pStateUnknown, true},
	} {
		e := &p2pError{Op: "put", State: tc.state, Err: errors.New("x")}
		if e.MayHaveCommitted() != tc.may {
			t.Fatalf("state %s MayHaveCommitted=%v, want %v", tc.state, e.MayHaveCommitted(), tc.may)
		}
		if !errors.Is(e, e.Err) {
			t.Fatalf("state %s must unwrap to cause", tc.state)
		}
	}

	err := p2pTransferError("put", "udp-relay", &p2pNodeError{msg: "target-changed"})
	state, mode, code := p2pErrorDetails(err)
	if state != p2pStateFailed || mode != "udp-relay" || code != "target-changed" {
		t.Fatalf("node error details = %s/%s/%s", state, mode, code)
	}
	err = p2pTransferError("put", "direct", errors.New("local read failure"))
	state, mode, _ = p2pErrorDetails(err)
	if state != p2pStateUnknown || mode != "direct" {
		t.Fatalf("stream error details = %s/%s, want unknown/direct", state, mode)
	}
	orig := &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "sha-mismatch", Err: errors.New("sha-mismatch")}
	err = p2pTransferError("put", "udp-relay", orig)
	state, mode, code = p2pErrorDetails(err)
	if state != p2pStateFailed || mode != "direct" || code != "sha-mismatch" {
		t.Fatalf("wrapped p2p error changed semantics: %s/%s/%s", state, mode, code)
	}
	state, _, _ = p2pErrorDetails(errors.New("plain unknown error"))
	if state != p2pStateUnknown {
		t.Fatalf("plain error must be treated as unknown, got %s", state)
	}
	if p2pReuseFailureRetryable("put") {
		t.Fatal("put must never be retried on a fresh channel after a reuse failure")
	}
	if !p2pReuseFailureRetryable("get") {
		t.Fatal("get may retry on a fresh channel")
	}
}

// done 丢失后，即使一次只读 stat 恰好看到与期望一致的内容，也不能证明这是本次
// 提交（A 的迟到提交与 B 写入相同内容对 stat 不可区分）。旧实现据此报 committed，
// 已被 AUDIT §9.2 F3 否定；现在必须报 unknown 且不得重放。
func TestN1PutDoneLostStatEqualsExpectedStaysUnknown(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	rec := &n1PutHookRecorder{
		snaps:  []remoteSnapshot{n1AbsentSnapshot(), {Known: true, Exists: true, Size: size, SHA256: sum}},
		p2pErr: &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")},
	}
	n1InstallPutHooks(t, rec)
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
	if code == exitOK || res.OK {
		t.Fatalf("done-lost stat match must not report success: code=%d res=%+v", code, res)
	}
	if res.Result != putResultUnknown {
		t.Fatalf("result = %q, want unknown", res.Result)
	}
	if !strings.Contains(strings.ToLower(res.Error), "unknown") || !strings.Contains(res.Error, "refusing to overwrite") {
		t.Fatalf("error should explain unknown/refusal: %q", res.Error)
	}
	if rec.wssCalls != 0 {
		t.Fatalf("WSS must not be called after an unknown write, calls=%d", rec.wssCalls)
	}
	if rec.snapCalls != 2 || rec.p2pCalls != 1 {
		t.Fatalf("snapshot/p2p calls = %d/%d, want 2/1 (baseline + one read-only observation)", rec.snapCalls, rec.p2pCalls)
	}
}

func TestN1PutConflictWhenTargetChangedBeforeReceipt(t *testing.T) {
	local, _, _ := n1LocalInput(t, "hello")
	rec := &n1PutHookRecorder{
		snaps:  []remoteSnapshot{n1OldSnapshot("old!!"), {Known: true, Exists: true, Size: 7, SHA256: n1SHA("newdata")}},
		p2pErr: &p2pError{Op: "put", State: p2pStateUnknown, Mode: "udp-relay", Err: errors.New("connection closed")},
	}
	n1InstallPutHooks(t, rec)
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
	if code == exitOK || res.OK {
		t.Fatalf("third-party modification must not report success: code=%d res=%+v", code, res)
	}
	if res.Result != putResultConflict {
		t.Fatalf("result = %q, want conflict", res.Result)
	}
	if !strings.Contains(strings.ToLower(res.Error), "conflict") || !strings.Contains(res.Error, "refusing to overwrite") {
		t.Fatalf("error should explain conflict/refusal: %q", res.Error)
	}
	if rec.wssCalls != 0 {
		t.Fatalf("WSS must not overwrite conflicted target, calls=%d", rec.wssCalls)
	}
}

func TestN1PutUnknownWhenRemoteCannotBeVerified(t *testing.T) {
	local, _, _ := n1LocalInput(t, "hello")
	for _, tc := range []struct {
		name string
		post remoteSnapshot
	}{
		{"stat-failed", remoteSnapshot{}},
		{"unknown-content", remoteSnapshot{Known: true, Exists: true, Size: 7, SHA256: n1SHA("newdata")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{
				snaps:  []remoteSnapshot{{Known: false}, tc.post},
				p2pErr: &p2pError{Op: "put", State: p2pStateUnknown, Mode: "direct", Err: errors.New("connection closed")},
			}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code == exitOK || res.OK {
				t.Fatalf("unknown result must not report success: %+v", res)
			}
			if res.Result != putResultUnknown {
				t.Fatalf("result = %q, want unknown", res.Result)
			}
			if !strings.Contains(strings.ToLower(res.Error), "unknown") || !strings.Contains(res.Error, "refusing to overwrite") {
				t.Fatalf("error should explain unknown/refusal: %q", res.Error)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("WSS must not run when result is unknown, calls=%d", rec.wssCalls)
			}
		})
	}
}

// 只有“确定未派发”或“节点明确未提交且写者已停止”、且属于瞬时网络原因，并且
// 目标前置条件仍保持时，才允许唯一一次换路。旧实现把“基线未变/仍不存在/未知基线”
// 当作安全回退依据（AUDIT §9.2 F3 已否定），这里保留合法的明确未发正例并逐项钉住
// 否定侧、精确调用次数与字节结果。
func TestN1PutFallsBackToWSSOnlyWhenSafe(t *testing.T) {
	local, _, _ := n1LocalInput(t, "hello")
	old := n1OldSnapshot("old!!")
	for _, tc := range []struct {
		name       string
		baseline   remoteSnapshot
		post       remoteSnapshot
		p2pErr     error
		wantWSS    int
		wantSnaps  int
		wantOK     bool
		wantResult putResult
	}{
		// 明确未派发（init 未发出）且属于瞬时网络建链失败，目标仍同基线：可换路一次。
		{"not-sent-network-target-unchanged", old, old,
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			1, 2, true, putResultCommitted},
		{"not-sent-network-absent-target-unchanged", n1AbsentSnapshot(), n1AbsentSnapshot(),
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			1, 2, true, putResultCommitted},
		// 节点经信令明确拒绝（未提交且写者已停止）且属于瞬时网络原因：可换路一次。
		{"node-transient-rejection-target-unchanged", old, old,
			&p2pError{Op: "put", State: p2pStateFailed, Code: "cand-wait-timeout", Err: errors.New("cand-wait-timeout")},
			1, 2, true, putResultCommitted},
		// 结果未知/写者可能活跃：即使快照未变或仍不存在也不得换路。
		{"unknown-state-baseline-unchanged", old, old,
			&p2pError{Op: "put", State: p2pStateUnknown, Err: errors.New("stream timeout")},
			0, 2, false, putResultUnknown},
		{"unknown-state-target-still-absent", n1AbsentSnapshot(), n1AbsentSnapshot(),
			&p2pError{Op: "put", State: p2pStateUnknown, Err: errors.New("stream timeout")},
			0, 2, false, putResultUnknown},
		{"unknown-baseline-post-absent", remoteSnapshot{}, n1AbsentSnapshot(),
			&p2pError{Op: "put", State: p2pStateUnknown, Err: errors.New("stream timeout")},
			0, 2, false, putResultUnknown},
		// 基线未知时无法确认目标前置条件：明确未派发也不能换路。
		{"not-sent-baseline-unknown", remoteSnapshot{}, remoteSnapshot{},
			&p2pError{Op: "put", State: p2pStateNotStarted, Kind: failureNetwork, Err: errors.New("transient network error before dispatch")},
			0, 2, false, putResultNotCommitted},
		// 完整性失败：接收方明确未提交但不是瞬时网络原因，直接停止。
		{"node-integrity-failure", n1AbsentSnapshot(), remoteSnapshot{},
			&p2pError{Op: "put", State: p2pStateFailed, Code: "sha-mismatch", Err: errors.New("sha-mismatch")},
			0, 1, false, putResultNotCommitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{snaps: []remoteSnapshot{tc.baseline, tc.post}, p2pErr: tc.p2pErr}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if (code == exitOK) != tc.wantOK || res.OK != tc.wantOK {
				t.Fatalf("code=%d ok=%v, want ok=%v: %+v", code, res.OK, tc.wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if rec.wssCalls != tc.wantWSS {
				t.Fatalf("wss calls = %d, want %d", rec.wssCalls, tc.wantWSS)
			}
			if rec.snapCalls != tc.wantSnaps {
				t.Fatalf("snapshot calls = %d, want %d (baseline + pre-fallback recheck)", rec.snapCalls, tc.wantSnaps)
			}
			if rec.p2pCalls != 1 {
				t.Fatalf("p2p calls = %d, want 1", rec.p2pCalls)
			}
			if tc.wantOK && (res.Mode != "wss-relay" || res.Result != putResultCommitted) {
				t.Fatalf("mode/result = %q/%q, want wss-relay/committed", res.Mode, res.Result)
			}
		})
	}
}

func TestN1PutTargetChangedFromNodeConflictNoFallback(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	for _, tc := range []struct {
		name       string
		post       remoteSnapshot
		wantResult putResult
		wantOK     bool
		wantCode   int
	}{
		{"still-third-party", n1OldSnapshot("newdata"), putResultConflict, false, exitFailed},
		// 节点明确 target-changed 后即使目标现状等于期望内容，也不得抹掉冲突改判成功。
		{"already-equals-expected", remoteSnapshot{Known: true, Exists: true, Size: size, SHA256: sum}, putResultConflict, false, exitFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &n1PutHookRecorder{
				snaps:  []remoteSnapshot{n1OldSnapshot("old!!"), tc.post},
				p2pErr: &p2pError{Op: "put", State: p2pStateFailed, Mode: "direct", Code: "target-changed", Err: errors.New("target-changed")},
			}
			n1InstallPutHooks(t, rec)
			c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
			res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{})
			if code != tc.wantCode || res.OK != tc.wantOK {
				t.Fatalf("code=%d ok=%v, want %d/%v: %+v", code, res.OK, tc.wantCode, tc.wantOK, res)
			}
			if res.Result != tc.wantResult {
				t.Fatalf("result = %q, want %q", res.Result, tc.wantResult)
			}
			if rec.wssCalls != 0 {
				t.Fatalf("WSS must not run after target-changed, calls=%d", rec.wssCalls)
			}
			if rec.snapCalls != 1 {
				t.Fatalf("explicit conflict must not be re-queried/washed by stat: snapshot calls=%d, want only the baseline", rec.snapCalls)
			}
		})
	}
}

func TestN1PutResumeWithUnknownRemoteStateSkipsP2P(t *testing.T) {
	local, sum, size := n1LocalInput(t, "hello")
	rec := &n1PutHookRecorder{snaps: []remoteSnapshot{{Known: false}}}
	n1InstallPutHooks(t, rec)
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	res, code := c.putJSON("agent-1", local, "C:\\remote\\x.bin", 0, time.Second, xferOpts{Resume: true})
	if code != exitOK || !res.OK {
		t.Fatalf("resume should fall back to WSS when remote state is unknown: code=%d res=%+v", code, res)
	}
	if rec.p2pCalls != 0 {
		t.Fatalf("P2P resume must be skipped when remote state is unknown, calls=%d", rec.p2pCalls)
	}
	if rec.wssCalls != 1 || !rec.wssOpts.Resume {
		t.Fatalf("WSS fallback must keep Resume=true: calls=%d resume=%v", rec.wssCalls, rec.wssOpts.Resume)
	}
	if res.Size != size || res.SHA256 != sum || res.Result != putResultCommitted {
		t.Fatalf("result wrong: %+v", res)
	}
}

func TestN1PlanWSSPutResumePrefixVerification(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "local.bin")
	if err := os.WriteFile(local, []byte("ABCDEF"), 0644); err != nil {
		t.Fatal(err)
	}
	ok := &wa.Msg{T: "fack", OK: true, Offset: 3, SHA256: n1SHA("ABC")}
	if off, err := planWSSPut(local, 6, true, ok); err != nil || off != 3 {
		t.Fatalf("valid resume prefix refused: off=%d err=%v", off, err)
	}
	if _, err := planWSSPut(local, 6, true, &wa.Msg{T: "fack", OK: true, Offset: 3, SHA256: n1SHA("XYZ")}); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("wrong remote prefix sha must be rejected, got %v", err)
	}
	if _, err := planWSSPut(local, 6, true, &wa.Msg{T: "fack", OK: true, Offset: 3}); err == nil {
		t.Fatal("resume offset>0 without remote prefix sha must be rejected")
	}
	if off, err := planWSSPut(local, 6, true, &wa.Msg{T: "fack", OK: true, Offset: 0}); err != nil || off != 0 {
		t.Fatalf("resume on absent remote must start at 0: off=%d err=%v", off, err)
	}
	if off, err := planWSSPut(local, 6, false, &wa.Msg{T: "fack", OK: true, Offset: 0}); err != nil || off != 0 {
		t.Fatalf("fresh upload must start at 0: off=%d err=%v", off, err)
	}
	if _, err := planWSSPut(local, 6, false, &wa.Msg{T: "fack", OK: true, Offset: 2}); err == nil {
		t.Fatal("non-resume upload with remote offset must be rejected")
	}
	if _, err := planWSSPut(local, 6, true, &wa.Msg{T: "fack", OK: true, Offset: 7, SHA256: n1SHA("ABCDEF")}); err == nil {
		t.Fatal("remote offset larger than local size must be rejected")
	}
}

func TestN1WSSPutRequestAndFendProtocolFields(t *testing.T) {
	req := buildPutRequest("agent-1", "p-1", "C:\\remote\\x.bin", 5, n1SHA("hello"), true)
	if req.T != "put" || req.Size != 5 || req.SHA256 != n1SHA("hello") || !req.Resume {
		t.Fatalf("put request = %+v", req)
	}
	fend := buildPutFend("agent-1", "p-1", 5, n1SHA("hello"))
	if fend.T != "fend" || fend.Size != 5 || fend.SHA256 != n1SHA("hello") {
		t.Fatalf("fend request = %+v", fend)
	}
	good := &wa.Msg{T: "fend", ID: "p-1", OK: true, Size: 5, SHA256: n1SHA("hello")}
	if err := validatePutFend(good, 5, n1SHA("hello")); err != nil {
		t.Fatalf("valid fend rejected: %v", err)
	}
	if err := validatePutFend(&wa.Msg{T: "fend", OK: true, Size: 4, SHA256: n1SHA("hello")}, 5, n1SHA("hello")); err == nil {
		t.Fatal("fend size mismatch must fail")
	}
	if err := validatePutFend(&wa.Msg{T: "fend", OK: true, Size: 5, SHA256: n1SHA("other")}, 5, n1SHA("hello")); err == nil {
		t.Fatal("fend sha mismatch must fail")
	}
	if err := validatePutFend(&wa.Msg{T: "fend", OK: false, Size: 5, SHA256: n1SHA("hello")}, 5, n1SHA("hello")); err == nil {
		t.Fatal("fend OK=false must fail")
	}
	// Empty digest is accepted by validatePutFend only so the WSS adapter can apply the
	// legacy compatibility check (matched positive fend receipt + matching length +
	// one read-only stat of the same target). A lost receipt never reaches this branch.
	if err := validatePutFend(&wa.Msg{T: "fend", OK: true, Size: 5}, 5, n1SHA("hello")); err != nil {
		t.Fatalf("empty digest should be deferred to the legacy compatibility check, got %v", err)
	}
}

// 目标观察只描述“同基线 / 同期望 / 非预期变化 / 未知”，不再自行推导“已提交”
// 或“可回退”。旧 classifyP2PPostState 把 absent-now、baseline-unchanged 当作
// 可回退依据、把事后等于期望当作 committed，已被 AUDIT §9.2 F3 否定。
func TestN1ClassifyPutObservation(t *testing.T) {
	old := n1OldSnapshot("old!!")
	sum := n1SHA("hello")
	size := int64(5)
	expected := remoteSnapshot{Known: true, Exists: true, Size: size, SHA256: sum}
	other := n1OldSnapshot("newdata")
	for _, tc := range []struct {
		name     string
		baseline remoteSnapshot
		post     remoteSnapshot
		want     putObservation
	}{
		{"expected-content-from-old-target", old, expected, targetExpected},
		{"target-disappeared", old, n1AbsentSnapshot(), targetChanged},
		{"baseline-unchanged", old, old, targetSameBaseline},
		{"absent-baseline-other-created", n1AbsentSnapshot(), other, targetChanged},
		{"baseline-replaced", old, other, targetChanged},
		{"baseline-unknown-post-other", remoteSnapshot{}, other, targetUnknown},
		{"baseline-unknown-post-expected", remoteSnapshot{}, expected, targetUnknown},
		{"post-unknown", old, remoteSnapshot{}, targetUnknown},
		{"baseline-absent-post-absent", n1AbsentSnapshot(), n1AbsentSnapshot(), targetSameBaseline},
		{"baseline-already-expected-and-unchanged", expected, expected, targetSameBaseline},
		{"absent-baseline-now-expected", n1AbsentSnapshot(), expected, targetExpected},
		{"directory-target", remoteSnapshot{Known: true, Exists: true, Dir: true}, remoteSnapshot{Known: true, Exists: true, Dir: true}, targetChanged},
	} {
		if got := classifyPutObservation(tc.baseline, tc.post, size, sum); got != tc.want {
			t.Fatalf("%s: observation=%d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestN1SnapshotFromStat(t *testing.T) {
	if s := snapshotFromStat(&statOut{OK: true, Size: 5, SHA256: n1SHA("hello")}, exitOK); !s.Known || !s.Exists || s.Size != 5 || s.SHA256 != n1SHA("hello") {
		t.Fatalf("stat with hash = %+v", s)
	}
	if s := snapshotFromStat(&statOut{OK: true, Size: 5}, exitOK); s.Known {
		t.Fatalf("stat without hash must be unknown content, got %+v", s)
	}
	if s := snapshotFromStat(&statOut{OK: true, Dir: true}, exitOK); !s.Known || !s.Exists || !s.Dir {
		t.Fatalf("stat dir = %+v", s)
	}
	if s := snapshotFromStat(&statOut{OK: false, NotFound: true}, exitFailed); !s.Known || s.Exists {
		t.Fatalf("stat not-found = %+v", s)
	}
	if s := snapshotFromStat(&statOut{OK: false, Error: "timeout"}, exitTimeout); s.Known {
		t.Fatalf("stat timeout must be unknown, got %+v", s)
	}
}

func TestN1P2PResumeDownloadUsesWholeFileSizeAndVerifiesPrefix(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("ABC"), 0644); err != nil {
		t.Fatal(err)
	}
	full := "ABCDEF"
	fullSHA := n1SHA(full)
	total := int64(len(full))
	oldHook := p2pGetRangeHook
	t.Cleanup(func() { p2pGetRangeHook = oldHook })
	seen := false
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		if offset != 3 || length != 0 || gzip {
			return p2pRes{}, errors.New("unexpected range parameters")
		}
		b, rerr := os.ReadFile(partPath)
		if rerr != nil || string(b) != "ABC" {
			return p2pRes{}, errors.New("temp file did not contain copied local prefix")
		}
		f, oerr := os.OpenFile(partPath, os.O_WRONLY|os.O_APPEND, 0644)
		if oerr != nil {
			return p2pRes{}, oerr
		}
		_, werr := f.WriteString("DEF")
		cerr := f.Close()
		if werr != nil {
			return p2pRes{}, werr
		}
		if cerr != nil {
			return p2pRes{}, cerr
		}
		seen = true
		// p2pGetRange(length==0) returns the whole-file size and digest.
		return p2pRes{SHA256: fullSHA, Size: total, Mode: "direct"}, nil
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	exp := &fileExpectation{Size: total, SHA256: fullSHA}
	res, err := c.p2pGetFile("agent-1", "remote/x", local, 3, false, time.Second, nil, exp)
	if err != nil {
		t.Fatalf("p2p resume download failed: %v", err)
	}
	if !seen || res.Size != total || res.SHA256 != fullSHA || res.Mode != "direct" {
		t.Fatalf("p2p resume result wrong: seen=%v res=%+v", seen, res)
	}
	n1MustContent(t, local, full)
	if names := n1DirNames(t, dir); len(names) != 1 || !names["target.bin"] {
		t.Fatalf("leftover temp files after p2p resume: %v", names)
	}

	// Expectation mismatch must fail before replacing the existing local target.
	if err := os.WriteFile(local, []byte("ABC"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.p2pGetFile("agent-1", "remote/x", local, 3, false, time.Second, nil, &fileExpectation{Size: total, SHA256: n1SHA("other")}); err == nil {
		t.Fatal("p2p resume with mismatching approved digest must fail")
	}
	n1MustContent(t, local, "ABC")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover temp files after failed p2p resume: %v", names)
	}

	// Transfer failure after partial temp writes preserves the old file and cleans up.
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		_ = os.WriteFile(partPath, []byte("garbage"), 0644)
		return p2pRes{}, errors.New("injected p2p transfer failure")
	}
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.p2pGetFile("agent-1", "remote/x", local, 0, false, time.Second, nil, nil); err == nil {
		t.Fatal("p2p transfer failure must fail")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover temp files after p2p failure: %v", names)
	}
}

func TestN1P2PRelayFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name      string
		op        string
		in        error
		wantState p2pCommitState
		wantCode  string
		wantMode  string
	}{
		{"relay-pre-transfer-get", "get", &p2pPreTransferError{err: errors.New("relay-setup failed")}, p2pStateNotStarted, "", ""},
		// put 的 init 已携带操作发出：本地中继建链失败不能证明写者未开始/已停止。
		{"relay-pre-transfer-put", "put", &p2pPreTransferError{err: errors.New("relay-setup failed")}, p2pStateUnknown, "", ""},
		{"relay-transfer-unknown", "put", &p2pError{Op: "put", State: p2pStateUnknown, Mode: "udp-relay", Err: errors.New("stream timeout")}, p2pStateUnknown, "", "udp-relay"},
		{"relay-plain-transfer-error", "put", errors.New("plain transfer failure"), p2pStateUnknown, "", ""},
		{"relay-node-error", "put", &p2pNodeError{msg: "target-changed"}, p2pStateFailed, "target-changed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := p2pRelayFailure(tc.op, tc.in)
			state, mode, code := p2pErrorDetails(err)
			if state != tc.wantState || code != tc.wantCode || (tc.wantMode != "" && mode != tc.wantMode) {
				t.Fatalf("classification = %s/%s/%s, want %s/%s/%s", state, mode, code, tc.wantState, tc.wantMode, tc.wantCode)
			}
			var pe *p2pError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *p2pError, got %T", err)
			}
			wantMay := tc.wantState == p2pStateUnknown || tc.wantState == p2pStateCommitted
			if pe.MayHaveCommitted() != wantMay {
				t.Fatalf("MayHaveCommitted=%v, want %v", pe.MayHaveCommitted(), wantMay)
			}
		})
	}
}

func TestN1P2PGetSegmentsSuccessAndDigestFailure(t *testing.T) {
	data := []byte("0123456789")
	fullSHA := n1BytesSHA(data)
	oldHook := p2pGetRangeHook
	t.Cleanup(func() { p2pGetRangeHook = oldHook })
	writePart := func(part string, offset, length int64, payload []byte) error {
		f, err := os.OpenFile(part, os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, werr := f.WriteAt(payload, offset)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		if offset < 0 || length <= 0 || offset+length > int64(len(data)) {
			return p2pRes{}, errors.New("bad segment range")
		}
		if err := writePart(partPath, offset, length, data[offset:offset+length]); err != nil {
			return p2pRes{}, err
		}
		return p2pRes{SHA256: "", Size: length, Mode: "direct"}, nil
	}
	res, err := c.p2pGetSegments("agent-1", "remote/x", local, int64(len(data)), fullSHA, 3, time.Second, nil, nil)
	if err != nil {
		t.Fatalf("segmented download failed: %v", err)
	}
	if res.Size != int64(len(data)) || res.SHA256 != fullSHA || res.Mode != "direct-seg3" {
		t.Fatalf("segmented result = %+v", res)
	}
	n1MustContent(t, local, string(data))
	if names := n1DirNames(t, dir); len(names) != 1 || !names["target.bin"] {
		t.Fatalf("temp leftover after segmented success: %v", names)
	}

	// A corrupted segment payload must fail the whole-file digest check before rename,
	// keeping the previous target intact and cleaning the temp file.
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		payload := append([]byte(nil), data[offset:offset+length]...)
		if offset == 0 {
			payload[0] = 'X'
		}
		if err := writePart(partPath, offset, length, payload); err != nil {
			return p2pRes{}, err
		}
		return p2pRes{SHA256: "", Size: length, Mode: "direct"}, nil
	}
	if _, err := c.p2pGetSegments("agent-1", "remote/x", local, int64(len(data)), fullSHA, 3, time.Second, nil, nil); err == nil {
		t.Fatal("corrupted segmented download must fail digest verification")
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 || !names["target.bin"] {
		t.Fatalf("temp leftover after segmented digest failure: %v", names)
	}

	// Replace-time baseline recheck: a local target edited during the segmented
	// download is not overwritten even though the downloaded data is verified.
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(local)
	if err != nil {
		t.Fatal(err)
	}
	exp := &fileExpectation{
		Size: int64(len(data)), SHA256: fullSHA,
		CheckBase: true, BaseExists: true, BaseSize: 8, BaseMTime: fi.ModTime().UnixNano(), BaseSHA256: n1SHA("old-good"),
	}
	var editedOnce sync.Once
	var editErr error
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		editedOnce.Do(func() {
			editErr = os.WriteFile(local, []byte("edited-mid-segments"), 0644)
		})
		if editErr != nil {
			return p2pRes{}, editErr
		}
		if err := writePart(partPath, offset, length, data[offset:offset+length]); err != nil {
			return p2pRes{}, err
		}
		return p2pRes{SHA256: "", Size: length, Mode: "direct"}, nil
	}
	if _, err := c.p2pGetSegments("agent-1", "remote/x", local, int64(len(data)), fullSHA, 3, time.Second, nil, exp); err == nil || !strings.Contains(err.Error(), "changed before replace") {
		t.Fatalf("segmented download must refuse to replace a locally changed target: %v", err)
	}
	n1MustContent(t, local, "edited-mid-segments")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("temp leftover after segmented baseline refusal: %v", names)
	}
}

func TestN1P2PGetFileRejectsLocalBaselineChangeBeforeRename(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(local)
	if err != nil {
		t.Fatal(err)
	}
	full := "hello"
	total := int64(len(full))
	fullSHA := n1SHA(full)
	exp := &fileExpectation{
		Size: total, SHA256: fullSHA,
		CheckBase: true, BaseExists: true, BaseSize: 8, BaseMTime: fi.ModTime().UnixNano(), BaseSHA256: n1SHA("old-good"),
	}
	oldHook := p2pGetRangeHook
	t.Cleanup(func() { p2pGetRangeHook = oldHook })
	p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
		if err := os.WriteFile(local, []byte("edited-mid-p2p"), 0644); err != nil {
			return p2pRes{}, err
		}
		if err := os.WriteFile(partPath, []byte(full), 0644); err != nil {
			return p2pRes{}, err
		}
		return p2pRes{SHA256: fullSHA, Size: total, Mode: "direct"}, nil
	}
	c := &ctl{doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
	if _, err := c.p2pGetFile("agent-1", "remote/x", local, 0, false, time.Second, nil, exp); err == nil || !strings.Contains(err.Error(), "changed before replace") {
		t.Fatalf("p2p get must refuse to replace a locally changed target: %v", err)
	}
	n1MustContent(t, local, "edited-mid-p2p")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("temp leftover after p2p baseline refusal: %v", names)
	}
}
