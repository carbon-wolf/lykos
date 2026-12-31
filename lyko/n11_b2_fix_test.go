package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// N1.1 B2 审计修复（task-29）：
// M1 PF/VNC 忽略控制帧发送错误（阻塞/写失败/超时）必须显式终止且不能静默丢帧；
// M2 getJSON/putWSS 首帧排队预算耗尽必须 exitTimeout + 未发送 + 零后续帧/无
// observe 请求，发送与接收共享同一绝对预算。

func n11B2FixWaitLog(t *testing.T, logs <-chan string, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case msg := <-logs:
			if strings.Contains(msg, want) {
				return
			}
		case <-deadline:
			t.Fatalf("expected log containing %q was not emitted", want)
			return
		}
	}
}

func TestN11FixPFWriteFailureTerminates(t *testing.T) {
	t.Run("pfdata write failure closes tunnel without higher-offset frames", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		if err := c.conn.Close(); err != nil {
			t.Fatalf("close control conn: %v", err)
		}
		s := newPfSess(c, "agent-1", nil)
		local, peer := net.Pipe()
		defer peer.Close()
		ch := make(chan wa.Msg, 8)
		pumpDone := make(chan struct{})
		go func() {
			s.pumpConnWith("rq-pf-1", local, ch)
			close(pumpDone)
		}()
		writeDone := make(chan error, 1)
		go func() {
			_, err := peer.Write([]byte("hello-pf"))
			writeDone <- err
		}()
		if err := waitResult(t, writeDone, "peer write"); err != nil {
			t.Fatalf("peer write: %v", err)
		}
		select {
		case <-pumpDone:
		case <-time.After(2 * time.Second):
			t.Fatal("pumpConnWith did not terminate after pfdata send failure (error ignored / bytes silently accumulated)")
		}
		if n := h.Count("pfdata"); n != 0 {
			t.Fatalf("pfdata frame reached the hub after the write failed: %d", n)
		}
		if _, err := peer.Write([]byte("x")); err == nil {
			t.Fatal("local tunnel peer is still writable after pfdata send failure")
		}
	})

	t.Run("blocked pfdata write budget expiry terminates both pumps", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		s := newPfSess(c, "agent-1", nil)
		local, peer := net.Pipe()
		defer peer.Close()
		ch := make(chan wa.Msg, 8)
		pumpDone := make(chan struct{})
		go func() {
			s.pumpConnWith("rq-pf-1", local, ch)
			close(pumpDone)
		}()
		writeDone := make(chan error, 1)
		go func() {
			_, err := peer.Write([]byte("hello-pf"))
			writeDone <- err
		}()
		if err := waitResult(t, writeDone, "peer write"); err != nil {
			t.Fatalf("peer write: %v", err)
		}
		clk.waitTimerOf(t, 10*time.Second, "pfdata queued on the shared write token")
		clk.Advance(10 * time.Second)
		release()
		select {
		case <-pumpDone:
		case <-time.After(2 * time.Second):
			t.Fatal("pumpConnWith did not terminate after the pfdata write budget expired")
		}
		if n := h.Count("pfdata"); n != 0 {
			t.Fatalf("budget-expired pfdata frame reached the hub: %d", n)
		}
		if _, err := peer.Write([]byte("x")); err == nil {
			t.Fatal("local tunnel peer is still writable after the pfdata budget expired")
		}
	})

	t.Run("pf ack send failure stops both pumps", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		s := newPfSess(c, "agent-1", nil)
		local, peer := net.Pipe()
		defer peer.Close()
		ch := make(chan wa.Msg, 8)
		pumpDone := make(chan struct{})
		go func() {
			s.pumpConnWith("rq-pf-1", local, ch)
			close(pumpDone)
		}()
		ch <- wa.Msg{T: "pfdata", ID: "rq-pf-1", Agent: "agent-1", D: base64.StdEncoding.EncodeToString([]byte("abc"))}
		buf := make([]byte, 3)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(peer, buf); err != nil {
			t.Fatalf("read local data from down-pump: %v", err)
		}
		clk.waitTimerOf(t, 10*time.Second, "pf ack queued on the shared write token")
		clk.Advance(10 * time.Second)
		release()
		select {
		case <-pumpDone:
		case <-time.After(2 * time.Second):
			t.Fatal("pumpConnWith did not terminate after the pf ack send budget expired")
		}
		if n := h.Count("pf"); n != 0 {
			t.Fatalf("budget-expired pf ack frame reached the hub: %d", n)
		}
	})
}

func TestN11FixVNCWriteFailureDropsViewer(t *testing.T) {
	t.Run("refresh send failure closes the viewer with a notice", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		v := &vncViewer{c: c, aid: "agent-1", sessID: "rq-vnc-refresh", opts: vncOpts{}}
		logs := make(chan string, 16)
		logf := func(format string, args ...interface{}) {
			select {
			case logs <- fmt.Sprintf(format, args...):
			default:
			}
		}
		srv := httptest.NewServer(v.mux(logf))
		defer srv.Close()
		release := occupyWriteToken(c)
		defer release()
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
		ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial viewer: %v", err)
		}
		defer ws.Close()
		clk.waitTimerOf(t, 10*time.Second, "vnc refresh queued on the shared write token")
		clk.Advance(10 * time.Second)
		n11B2FixWaitLog(t, logs, "刷新请求发送失败")
		if got := h.Total(); got != 0 {
			t.Fatalf("refresh frame reached the hub after the write failed: %d", got)
		}
		_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, rerr := ws.ReadMessage(); rerr == nil {
			t.Fatal("viewer websocket stayed open after refresh send failure")
		}
	})

	t.Run("vin send failure closes the viewer without pretending it was sent", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		v := &vncViewer{c: c, aid: "agent-1", sessID: "rq-vnc-vin", opts: vncOpts{}}
		logs := make(chan string, 16)
		logf := func(format string, args ...interface{}) {
			select {
			case logs <- fmt.Sprintf(format, args...):
			default:
			}
		}
		srv := httptest.NewServer(v.mux(logf))
		defer srv.Close()
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
		ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial viewer: %v", err)
		}
		defer ws.Close()
		refresh := h.Next(t, "vnc refresh frame")
		if refresh.T != "vnc" || refresh.Cmd != "refresh" || refresh.ID != v.sessID {
			t.Fatalf("unexpected refresh frame: %+v", refresh)
		}
		release := occupyWriteToken(c)
		defer release()
		if err := ws.WriteMessage(websocket.TextMessage, []byte(`{"t":"mm","x":1,"y":2}`)); err != nil {
			t.Fatalf("write browser input: %v", err)
		}
		clk.waitTimerOf(t, 10*time.Second, "vnc vin queued on the shared write token")
		clk.Advance(10 * time.Second)
		n11B2FixWaitLog(t, logs, "输入发送失败")
		if got := h.Total(); got != 1 {
			t.Fatalf("vin frame reached the hub after the write failed (total=%d, want only the refresh frame)", got)
		}
		_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, rerr := ws.ReadMessage(); rerr == nil {
			t.Fatal("viewer websocket stayed open after vin send failure")
		}
	})

	t.Run("vnc start send failure returns an error without opening a viewer", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		done := make(chan error, 1)
		go func() {
			done <- c.vncOpen("agent-1", vncOpts{}, func(string, ...interface{}) {})
		}()
		clk.waitTimerOf(t, 10*time.Second, "vnc start queued on the shared write token")
		clk.Advance(10 * time.Second)
		var err error
		select {
		case err = <-done:
		case <-time.After(800 * time.Millisecond):
			h.Disconnect()
			t.Fatal("vncOpen did not return after vnc start send failure (error ignored?)")
		}
		if err == nil || !strings.Contains(err.Error(), "vnc start") {
			t.Fatalf("vnc start send failure err=%v, want explicit start/not-sent error", err)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("vnc start frame reached the hub after the write failed: %d", got)
		}
		h.Disconnect()
	})
}

func TestN11FixFirstFrameBudgetExpiry(t *testing.T) {
	t.Run("getJSON send queue and receive share one absolute budget", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		dir := t.TempDir()
		local := filepath.Join(dir, "target.bin")
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.getJSON("agent-1", "remote/target.bin", local, 0, 0, 30*time.Millisecond, xferOpts{Path: pathPolicy{RelayOnly: true}})
			done <- result{res, code}
		}()
		clk.waitTimerOf(t, 30*time.Millisecond, "getJSON send queued on write token")
		clk.Advance(10 * time.Millisecond) // send consumes 10ms of the shared 30ms budget
		release()                          // send proceeds; receive must use the remaining 20ms
		frame := h.Next(t, "get request")
		if frame.T != "get" || !strings.HasPrefix(frame.ID, trackedRequestPrefix) {
			t.Fatalf("unexpected get frame: %+v", frame)
		}
		clk.waitTimerOf(t, 20*time.Millisecond, "getJSON receive wait (remaining budget)")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "getJSON shared budget expiry")
		if r.code != exitTimeout || r.res == nil || r.res.OK || !strings.Contains(r.res.Error, "timeout") {
			t.Fatalf("shared send+receive budget expiry result=%+v code=%d", r.res, r.code)
		}
		if got := h.Total(); got != 1 {
			t.Fatalf("getJSON shared budget expiry wrote extra frames: total=%d want 1", got)
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("getJSON first-frame queue expiry is exitTimeout, not sent, zero frames", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		dir := t.TempDir()
		local := filepath.Join(dir, "target.bin")
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			res, code := c.getJSON("agent-1", "remote/target.bin", local, 0, 0, 20*time.Millisecond, xferOpts{Path: pathPolicy{RelayOnly: true}})
			done <- result{res, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "getJSON first-frame queue wait")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "getJSON first-frame expiry")
		if r.code != exitTimeout {
			t.Fatalf("getJSON pre-send budget expiry code=%d want exitTimeout(%d): %+v", r.code, exitTimeout, r.res)
		}
		if r.res == nil || r.res.OK || !strings.Contains(r.res.Error, "not sent") || !strings.Contains(r.res.Error, "before the get request could be sent") {
			t.Fatalf("getJSON pre-send expiry must preserve not-sent semantics: %+v", r.res)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("getJSON pre-send expiry wrote %d frame(s)", got)
		}
		if names, err := os.ReadDir(dir); err != nil || len(names) != 0 {
			t.Fatalf("getJSON pre-send expiry left local temp files: names=%v err=%v", names, err)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("putWSS first-frame queue expiry is exitTimeout, not committed, no observe", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		release := occupyWriteToken(c)
		defer release()
		dir := t.TempDir()
		local := filepath.Join(dir, "input.bin")
		content := "hello fix"
		if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := n1SHA(content)
		size := int64(len(content))

		oldSnap := putSnapshotRemoteHook
		var snapCalls atomic.Int64
		putSnapshotRemoteHook = func(c *ctl, agentID, remote string, timeout time.Duration) remoteSnapshot {
			snapCalls.Add(1)
			return remoteSnapshot{}
		}
		t.Cleanup(func() { putSnapshotRemoteHook = oldSnap })

		plan := putPlan{
			sourceSize: size, sourceSHA: sum,
			baseline: remoteSnapshot{Known: true, Exists: false},
			nextPath: "", tried: map[writePath]bool{},
		}
		pres := &fileOut{Agent: "agent-1", Remote: "C:\\remote\\x.bin", Local: local, Size: size, SHA256: sum}
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			r, code := c.putWSS("agent-1", local, "C:\\remote\\x.bin", size, sum, 0, 20*time.Millisecond, xferOpts{}, pres, plan)
			done <- result{r, code}
		}()
		clk.waitTimerOf(t, 20*time.Millisecond, "putWSS first-frame queue wait")
		clk.Advance(20 * time.Millisecond)
		r := waitResult(t, done, "putWSS first-frame expiry")
		if r.code != exitTimeout {
			t.Fatalf("putWSS pre-send budget expiry code=%d want exitTimeout(%d): %+v", r.code, exitTimeout, r.res)
		}
		if r.res == nil || r.res.OK || r.res.Result != putResultNotCommitted {
			t.Fatalf("putWSS pre-send expiry must be not-committed and not OK: %+v", r.res)
		}
		if !strings.Contains(r.res.Error, "not sent") || !strings.Contains(r.res.Error, "before the put request could be sent") {
			t.Fatalf("putWSS pre-send expiry must preserve not-sent semantics: %q", r.res.Error)
		}
		if got := snapCalls.Load(); got != 0 {
			t.Fatalf("putWSS pre-send expiry started an observe snapshot request (%d calls)", got)
		}
		if got := h.Total(); got != 0 {
			t.Fatalf("putWSS pre-send expiry wrote %d frame(s)", got)
		}
		release()
		h.AssertNoExtraFrames(t)
	})

	t.Run("putWSS budget-exhausted fend timeout starts no observe request", func(t *testing.T) {
		h := newN11TestHub(t)
		c := h.Ctl
		clk := newFakeBudgetClock()
		c.budgetClk = clk
		dir := t.TempDir()
		local := filepath.Join(dir, "input.bin")
		content := "hello fend"
		if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := n1SHA(content)
		size := int64(len(content))
		plan := putPlan{
			sourceSize: size, sourceSHA: sum,
			baseline: remoteSnapshot{Known: true, Exists: false},
			nextPath: "", tried: map[writePath]bool{},
		}
		pres := &fileOut{Agent: "agent-1", Remote: "C:\\remote\\x.bin", Local: local, Size: size, SHA256: sum}
		type result struct {
			res  *fileOut
			code int
		}
		done := make(chan result, 1)
		go func() {
			r, code := c.putWSS("agent-1", local, "C:\\remote\\x.bin", size, sum, 0, 20*time.Millisecond, xferOpts{}, pres, plan)
			done <- result{r, code}
		}()
		defer clk.Advance(20 * time.Second)
		put := h.Next(t, "put request")
		if put.T != "put" || !strings.HasPrefix(put.ID, trackedRequestPrefix) {
			t.Fatalf("unexpected put request: %+v", put)
		}
		h.Route(wa.Msg{T: "fack", ID: put.ID, Agent: "agent-1", OK: true, Offset: 0})
		for {
			m := h.Next(t, "chunk/fend frame")
			if m.T == "fchunk" {
				continue
			}
			if m.T == "fend" {
				break
			}
			t.Fatalf("unexpected frame while uploading: %+v", m)
		}
		clk.waitTimerOf(t, 20*time.Millisecond, "putWSS fend receipt wait")
		clk.Advance(20 * time.Millisecond)
		select {
		case r := <-done:
			if r.res == nil || r.res.OK || r.res.Result == putResultCommitted {
				t.Fatalf("fend timeout must not report success: %+v", r.res)
			}
			if got := h.Count("stat"); got != 0 {
				t.Fatalf("budget-exhausted putWSS started a new observe stat request: %d", got)
			}
		case m := <-h.Sent:
			t.Fatalf("budget-exhausted putWSS wrote a new frame (observe/stat?) after expiry: %+v", m)
		case <-time.After(3 * time.Second):
			t.Fatal("putWSS neither returned nor wrote a frame after its budget expired")
		}
		h.AssertNoExtraFrames(t)
	})
}

func TestN11FixScreenshotSendFailure(t *testing.T) {
	h := newN11TestHub(t)
	c := h.Ctl
	clk := newFakeBudgetClock()
	c.budgetClk = clk
	release := occupyWriteToken(c)
	defer release()
	dir := t.TempDir()
	local := filepath.Join(dir, "shot.png")
	type result struct {
		res  *shotOut
		code int
	}
	done := make(chan result, 1)
	go func() {
		res, code := c.screenshot("agent-1", local, 30*time.Millisecond)
		done <- result{res, code}
	}()
	clk.waitTimerOf(t, 30*time.Millisecond, "screenshot send queued on write token")
	clk.Advance(30 * time.Millisecond)
	r := waitResult(t, done, "screenshot send failure")
	if r.code != exitTimeout || r.res == nil || r.res.OK || !strings.Contains(r.res.Error, "send screenshot") || !strings.Contains(r.res.Error, "before the request could be sent") {
		t.Fatalf("screenshot pre-send expiry must be explicit exitTimeout/not-sent: code=%d res=%+v", r.code, r.res)
	}
	if got := h.Total(); got != 0 {
		t.Fatalf("screenshot pre-send expiry wrote %d frame(s)", got)
	}
	if _, err := os.Stat(local); !os.IsNotExist(err) {
		t.Fatalf("screenshot pre-send expiry created local file: %v", err)
	}
	release()
	h.AssertNoExtraFrames(t)
}

func TestN11FixGenerateWriteBudgetCapped(t *testing.T) {
	old := generateRegisterWaitTimeout
	generateRegisterWaitTimeout = 20 * time.Millisecond
	t.Cleanup(func() { generateRegisterWaitTimeout = old })

	h := newN11TestHub(t)
	c := h.Ctl
	clk := newFakeBudgetClock()
	c.budgetClk = clk
	release := occupyWriteToken(c)
	defer release()
	type result struct {
		state genSendState
		err   error
	}
	done := make(chan result, 1)
	go func() {
		st, err := sendGenerateAddKey(c, &wa.Msg{T: "addkey", ID: "rq-gk-cap", D: strings.Repeat("ab", 32), Msg: "cap"})
		done <- result{st, err}
	}()
	clk.waitTimerOf(t, 20*time.Millisecond, "generate addkey write budget capped at ack wait budget")
	clk.Advance(20 * time.Millisecond)
	r := waitResult(t, done, "generate addkey capped budget expiry")
	if r.state != genSendDefinitelyNotSent || !errors.Is(r.err, errBudgetExpired) {
		t.Fatalf("generate addkey capped budget expiry state=%v err=%v, want definitely-not-sent/errBudgetExpired", r.state, r.err)
	}
	if got := h.Total(); got != 0 {
		t.Fatalf("generate addkey capped budget expiry wrote %d frame(s)", got)
	}
	release()
	h.AssertNoExtraFrames(t)
}

func TestN11FixServerRequestSendFailure(t *testing.T) {
	c := newIdleCtl()
	r := &replState{c: c}
	done := make(chan error, 1)
	go func() {
		_, err := r.serverRequest("keys", "")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "send keys request") || !strings.Contains(err.Error(), "connection is not initialized") {
			t.Fatalf("serverRequest send failure err=%v, want explicit send error (not a 10s reply wait)", err)
		}
	case <-time.After(800 * time.Millisecond):
		t.Fatal("serverRequest waited for a reply after its send failed (legacy error ignored)")
	}
	if got := c.activeRequestCount(); got != 0 {
		t.Fatalf("serverRequest send failure left active subscriptions=%d", got)
	}
}
