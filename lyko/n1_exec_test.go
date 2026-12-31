package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- 测试夹具：本地假 hub 通道 ----------

type fakeExecHub struct {
	srv     *httptest.Server
	srvConn *websocket.Conn
	sent    chan wa.Msg // 客户端发往 hub 的消息
	c       *ctl
}

func newFakeExecCtl(t *testing.T) (*ctl, *fakeExecHub) {
	t.Helper()
	up := websocket.Upgrader{}
	connCh := make(chan *websocket.Conn, 1)
	sent := make(chan wa.Msg, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		connCh <- sc
		for {
			_, data, err := sc.ReadMessage()
			if err != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			sent <- *m
		}
	}))
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	cc, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		srv.Close()
		t.Fatalf("dial fake hub: %v", err)
	}
	var sc *websocket.Conn
	select {
	case sc = <-connCh:
	case <-time.After(2 * time.Second):
		_ = cc.Close()
		srv.Close()
		t.Fatal("fake hub: server side websocket not established")
	}
	c := &ctl{
		conn:   cc,
		msgCh:  make(chan wa.Msg, 16),
		agCh:   make(chan wa.Msg, 4),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		tag:    "t1",
		paths:  map[string]string{},
		files:  map[string]*os.File{},
	}
	h := &fakeExecHub{srv: srv, srvConn: sc, sent: sent, c: c}
	t.Cleanup(func() {
		_ = cc.Close()
		_ = sc.Close()
		srv.Close()
	})
	return c, h
}

func (h *fakeExecHub) next(t *testing.T, what string) wa.Msg {
	t.Helper()
	select {
	case m := <-h.sent:
		return m
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return wa.Msg{}
	}
}

// newIdleCtl 构造一个没有任何连接的 ctl：c.send 必然返回 "connection is not initialized"。
func newIdleCtl() *ctl {
	return &ctl{
		msgCh:  make(chan wa.Msg, 8),
		agCh:   make(chan wa.Msg, 2),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		tag:    "idle",
	}
}

// setExecTestWaits 缩短测试用的超时后取消确认窗口与轮询间隔。
func setExecTestWaits(t *testing.T, grace, poll time.Duration) {
	t.Helper()
	oldGrace, oldPoll := execCancelConfirmWait, jobPollInterval
	execCancelConfirmWait, jobPollInterval = grace, poll
	t.Cleanup(func() {
		execCancelConfirmWait, jobPollInterval = oldGrace, oldPoll
	})
}

type execCall struct {
	res  *execOut
	code int
}

type jobCall struct {
	res  *jobStartOut
	code int
}

type jobsCall struct {
	res  *jobsOut
	code int
}

type logCall struct {
	res  *jobLogOut
	code int
}

func waitResult[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return in time", what)
		var zero T
		return zero
	}
}

func noClaimKilled(t *testing.T, errText string) {
	t.Helper()
	if strings.Contains(strings.ToLower(errText), "command killed") {
		t.Fatalf("error text still claims command killed: %q", errText)
	}
}

// ---------- doExecJSON ----------

func TestExecFirstSendFailureNotSent(t *testing.T) {
	c := newIdleCtl()
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 400*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitFailed {
		t.Fatalf("code=%d want exitFailed(%d)", r.code, exitFailed)
	}
	if r.res.OK || r.res.Status != execStatusNotSent || r.res.Request != reqNotSent {
		t.Fatalf("unexpected result: %+v", r.res)
	}
	if r.res.Cancel != "" || r.res.Terminal || r.res.ResultUnknown {
		t.Fatalf("send failure must not claim cancel/terminal/unknown: %+v", r.res)
	}
	if !strings.Contains(r.res.Error, "not sent") || !strings.Contains(r.res.Error, "not executed") {
		t.Fatalf("error should state request not sent and not executed: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecSendWriteErrorUncertain(t *testing.T) {
	c, _ := newFakeExecCtl(t)
	if err := c.conn.Close(); err != nil {
		t.Fatalf("close client conn: %v", err)
	}
	res, code := c.doExecJSON("agent-1", "echo hi", 400*time.Millisecond, 1<<20)
	if code != exitFailed {
		t.Fatalf("code=%d want exitFailed", code)
	}
	if res.Status != execStatusUnknown || res.Request != reqUncertain || !res.ResultUnknown {
		t.Fatalf("write error after connect must be delivery-uncertain: %+v", res)
	}
	if !strings.Contains(res.Error, "send failed") || !strings.Contains(res.Error, "uncertain") {
		t.Fatalf("unexpected error text: %q", res.Error)
	}
	noClaimKilled(t, res.Error)
}

func TestExecSuccessAndRemoteError(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 2*time.Second, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	if req.T != "exec" || req.Agent != "agent-1" || req.Cmd != "echo hi" || req.ID == "" {
		t.Fatalf("unexpected exec request: %+v", req)
	}
	c.routeMsg(wa.Msg{T: "out", ID: req.ID, Agent: "agent-1", D: "hello "})
	c.routeMsg(wa.Msg{T: "eout", ID: req.ID, Agent: "agent-1", E: "warn"})
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 0})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitOK || !r.res.OK || r.res.Exit == nil || *r.res.Exit != 0 {
		t.Fatalf("unexpected success result: %+v code=%d", r.res, r.code)
	}
	if r.res.Stdout != "hello " || r.res.Stderr != "warn" {
		t.Fatalf("stdout/stderr mismatch: %+v", r.res)
	}
	if r.res.Status != execStatusOK || r.res.Request != reqSent || !r.res.Terminal || r.res.ResultUnknown || r.res.Error != "" {
		t.Fatalf("unexpected status fields: %+v", r.res)
	}

	// 节点拒绝（如只读/gate）必须保留既有 Error 文本与 exit 1 语义
	done2 := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 2*time.Second, 1<<20)
		done2 <- execCall{res, code}
	}()
	req2 := h.next(t, "exec request 2")
	c.routeMsg(wa.Msg{T: "err", ID: req2.ID, Agent: "agent-1", Msg: "agent is running in read-only mode"})
	r2 := waitResult(t, done2, "doExecJSON 2")
	if r2.code != exitFailed || r2.res.OK {
		t.Fatalf("remote err should be exitFailed: %+v code=%d", r2.res, r2.code)
	}
	if r2.res.Error != "agent is running in read-only mode" || r2.res.Status != execStatusRemoteErr {
		t.Fatalf("remote err text/status mismatch: %+v", r2.res)
	}
	if r2.res.Request != reqSent || r2.res.ResultUnknown || r2.res.Terminal {
		t.Fatalf("remote err should be definite and delivered: %+v", r2.res)
	}
}

func TestExecDisconnectAfterSend(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 5*time.Second, 1<<20)
		done <- execCall{res, code}
	}()
	_ = h.next(t, "exec request")
	close(c.doneCh)
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitNoAgent {
		t.Fatalf("code=%d want exitNoAgent(%d)", r.code, exitNoAgent)
	}
	if r.res.OK || r.res.Status != execStatusUnknown || r.res.Request != reqSent || !r.res.ResultUnknown {
		t.Fatalf("disconnect after send must report sent+unknown: %+v", r.res)
	}
	if !strings.Contains(r.res.Error, "connection closed") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("disconnect text must say delivery unconfirmed and may still be running: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecQueuedExitPreferredOverDisconnect(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 5*time.Second, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 5})
	close(c.doneCh)
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitOK || !r.res.OK || r.res.Exit == nil || *r.res.Exit != 5 {
		t.Fatalf("queued exit before disconnect should be treated as terminal: %+v code=%d", r.res, r.code)
	}
}

func TestExecTimeoutCancelConfirmed(t *testing.T) {
	setExecTestWaits(t, 600*time.Millisecond, 10*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 30*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	kill := h.next(t, "kill request")
	if kill.T != "kill" || kill.ID != req.ID || kill.Agent != "agent-1" {
		t.Fatalf("unexpected kill request: %+v", kill)
	}
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "cancel_requested", Msg: "cancel requested"})
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 1})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout {
		t.Fatalf("code=%d want exitTimeout(%d)", r.code, exitTimeout)
	}
	if r.res.OK || r.res.Status != execStatusTimeout || r.res.Cancel != cancelConfirmed || !r.res.Terminal || r.res.ResultUnknown {
		t.Fatalf("unexpected cancel-confirmed result: %+v", r.res)
	}
	if r.res.Exit == nil || *r.res.Exit != 1 {
		t.Fatalf("exit code from confirmed terminal should be recorded: %+v", r.res.Exit)
	}
	if !strings.Contains(r.res.Error, "timeout after") || !strings.Contains(r.res.Error, "cancellation confirmed") || !strings.Contains(r.res.Error, "terminated") {
		t.Fatalf("unexpected timeout text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutCancelFailed(t *testing.T) {
	setExecTestWaits(t, 400*time.Millisecond, 10*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: false, State: "kill_failed", Msg: "access denied"})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout {
		t.Fatalf("code=%d want exitTimeout", r.code)
	}
	if r.res.Status != execStatusTimeout || r.res.Cancel != cancelFailed || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected cancel-failed result: %+v", r.res)
	}
	if !strings.Contains(r.res.Error, "cancellation failed") || !strings.Contains(r.res.Error, "access denied") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected cancel-failed text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutCancelUnconfirmed(t *testing.T) {
	setExecTestWaits(t, 40*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "cancel_requested"})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout {
		t.Fatalf("code=%d want exitTimeout", r.code)
	}
	if r.res.OK || r.res.Status != execStatusTimeout || r.res.Cancel != cancelRequested || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected unconfirmed result: %+v", r.res)
	}
	if r.res.Exit != nil {
		t.Fatalf("exit must be unset when terminal not confirmed: %+v", r.res.Exit)
	}
	if !strings.Contains(r.res.Error, "cancellation requested") || !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected unconfirmed text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutKillNotAcknowledged(t *testing.T) {
	setExecTestWaits(t, 30*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 15*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	_ = h.next(t, "exec request")
	_ = h.next(t, "kill request")
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.Cancel != cancelUnacknowledged || !r.res.ResultUnknown {
		t.Fatalf("unexpected unacknowledged result: %+v code=%d", r.res, r.code)
	}
	if !strings.Contains(r.res.Error, "not acknowledged") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected unacknowledged text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutNodeReportsAlreadyExited(t *testing.T) {
	setExecTestWaits(t, 25*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "echo hi", 15*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "already_exited", Msg: "command already exited"})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout || r.res.Status != execStatusTimeout || r.res.Cancel != cancelConfirmed || !r.res.Terminal || r.res.ResultUnknown {
		t.Fatalf("already_exited from node is a terminal confirmation: %+v code=%d", r.res, r.code)
	}
	if r.res.Exit != nil {
		t.Fatalf("exit code was never received, must stay unset: %+v", r.res.Exit)
	}
	if !strings.Contains(r.res.Error, "already exited") || !strings.Contains(r.res.Error, "exit code not received") {
		t.Fatalf("unexpected already-exited text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutKillSendFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		breakConn func(c *ctl)
		want      string
		wantText  string
	}{
		{
			name: "not_initialized",
			breakConn: func(c *ctl) {
				c.mu.Lock()
				c.conn = nil
				c.mu.Unlock()
			},
			want:     cancelNotSent,
			wantText: "cancellation not sent",
		},
		{
			name: "write_error",
			breakConn: func(c *ctl) {
				_ = c.conn.Close()
			},
			want:     cancelSendUncertain,
			wantText: "delivery uncertain",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setExecTestWaits(t, 40*time.Millisecond, 5*time.Millisecond)
			c, h := newFakeExecCtl(t)
			done := make(chan execCall, 1)
			go func() {
				res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
				done <- execCall{res, code}
			}()
			_ = h.next(t, "exec request")
			tc.breakConn(c)
			r := waitResult(t, done, "doExecJSON")
			if r.code != exitTimeout || r.res.Status != execStatusTimeout {
				t.Fatalf("code/status mismatch: code=%d res=%+v", r.code, r.res)
			}
			if r.res.Cancel != tc.want || !r.res.ResultUnknown || r.res.Terminal {
				t.Fatalf("unexpected cancel state: %+v", r.res)
			}
			if !strings.Contains(r.res.Error, tc.wantText) || !strings.Contains(r.res.Error, "may still be running") {
				t.Fatalf("unexpected text: %q", r.res.Error)
			}
			noClaimKilled(t, r.res.Error)
		})
	}
}

func TestExecTimeoutKillRejectedByRoute(t *testing.T) {
	setExecTestWaits(t, 400*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "err", ID: req.ID, Agent: "agent-1", Msg: "no active session for request id"})
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout || r.res.Cancel != cancelRejected || !r.res.ResultUnknown {
		t.Fatalf("unexpected rejected result: %+v code=%d", r.res, r.code)
	}
	if !strings.Contains(r.res.Error, "cancellation rejected") || !strings.Contains(r.res.Error, "no active session") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected rejected text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecTimeoutKillNotFound(t *testing.T) {
	t.Run("late terminal confirms", func(t *testing.T) {
		setExecTestWaits(t, 400*time.Millisecond, 5*time.Millisecond)
		c, h := newFakeExecCtl(t)
		done := make(chan execCall, 1)
		go func() {
			res, code := c.doExecJSON("agent-1", "echo hi", 20*time.Millisecond, 1<<20)
			done <- execCall{res, code}
		}()
		req := h.next(t, "exec request")
		_ = h.next(t, "kill request")
		c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: false, State: "not_found", Msg: "no running command"})
		c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 7})
		r := waitResult(t, done, "doExecJSON")
		if r.code != exitTimeout || r.res.Cancel != cancelConfirmed || !r.res.Terminal || r.res.ResultUnknown {
			t.Fatalf("late terminal after not_found must confirm termination: %+v code=%d", r.res, r.code)
		}
		if r.res.Exit == nil || *r.res.Exit != 7 {
			t.Fatalf("late exit code should be recorded: %+v", r.res.Exit)
		}
		noClaimKilled(t, r.res.Error)
	})

	t.Run("no terminal stays unknown", func(t *testing.T) {
		setExecTestWaits(t, 30*time.Millisecond, 5*time.Millisecond)
		c, h := newFakeExecCtl(t)
		done := make(chan execCall, 1)
		go func() {
			res, code := c.doExecJSON("agent-1", "echo hi", 15*time.Millisecond, 1<<20)
			done <- execCall{res, code}
		}()
		req := h.next(t, "exec request")
		_ = h.next(t, "kill request")
		c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: false, State: "not_found", Msg: "no running command"})
		r := waitResult(t, done, "doExecJSON")
		if r.code != exitTimeout || r.res.Cancel != cancelUnknown || !r.res.ResultUnknown || r.res.Terminal {
			t.Fatalf("not_found without terminal must stay unconfirmed: %+v code=%d", r.res, r.code)
		}
		if !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "no running command") {
			t.Fatalf("unexpected not_found text: %q", r.res.Error)
		}
		noClaimKilled(t, r.res.Error)
	})
}

func TestExecDisconnectDuringCancelWait(t *testing.T) {
	setExecTestWaits(t, 500*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 20*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	c.routeMsg(wa.Msg{T: "kill", ID: req.ID, Agent: "agent-1", OK: true, State: "cancel_requested"})
	close(c.doneCh)
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout {
		t.Fatalf("timeout must keep exit code 3 even if connection closes later: %d", r.code)
	}
	if r.res.Cancel != cancelRequested || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected disconnect-during-cancel result: %+v", r.res)
	}
	if !strings.Contains(r.res.Error, "connection closed") || !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestExecLateTerminalAfterTimeoutIsIgnored(t *testing.T) {
	setExecTestWaits(t, 20*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := c.doExecJSON("agent-1", "ping -n 30 127.0.0.1", 10*time.Millisecond, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.next(t, "exec request")
	_ = h.next(t, "kill request")
	r := waitResult(t, done, "doExecJSON")
	if r.code != exitTimeout || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("expected unconfirmed timeout: %+v code=%d", r.res, r.code)
	}
	// 返回之后迟到的终态只能被路由层缓存，不能阻塞或改写已经返回的结果。
	c.routeMsg(wa.Msg{T: "exit", ID: req.ID, Agent: "agent-1", Code: 0})
	c.routeMu.Lock()
	refs := 0
	if e := c.routes[req.ID]; e != nil {
		refs = e.refs
	}
	c.routeMu.Unlock()
	if refs != 0 {
		t.Fatalf("late terminal left active subscription refs=%d", refs)
	}
	if r.res.OK || r.res.Status != execStatusTimeout || r.res.Cancel != cancelUnacknowledged {
		t.Fatalf("late terminal must not mutate returned result: %+v", r.res)
	}
}

func TestExecOutJSONCompatibleExtension(t *testing.T) {
	b, err := json.Marshal(execOut{Agent: "a", Stdout: "s"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, want := range []string{`"ok":false`, `"agent":"a"`, `"stdout":"s"`, `"stderr":""`, `"elapsedMs":0`} {
		if !strings.Contains(s, want) {
			t.Fatalf("existing field %s missing from %s", want, s)
		}
	}
	for _, omit := range []string{`"status"`, `"request"`, `"cancel"`, `"terminal"`, `"resultUnknown"`} {
		if strings.Contains(s, omit) {
			t.Fatalf("extension field %s should be omitted when empty: %s", omit, s)
		}
	}
	b2, err := json.Marshal(&execOut{Agent: "a", Status: execStatusTimeout, Request: reqSent, Cancel: cancelRequested, ResultUnknown: true, Error: "e"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s2 := string(b2)
	for _, want := range []string{`"status":"timeout"`, `"request":"sent"`, `"cancel":"requested"`, `"resultUnknown":true`, `"error":"e"`} {
		if !strings.Contains(s2, want) {
			t.Fatalf("extension field %s missing from %s", want, s2)
		}
	}
}

// ---------- 异步 job：execAsync / listJobs / jobLog / jobKill ----------

func TestExecAsyncSendFailureAndResults(t *testing.T) {
	c := newIdleCtl()
	res, code := c.execAsync("agent-1", "ping -n 30 127.0.0.1")
	if code != exitFailed || res.OK || res.Status != execStatusNotSent || res.Request != reqNotSent {
		t.Fatalf("not-sent execAsync: code=%d res=%+v", code, res)
	}
	if res.ResultUnknown || !strings.Contains(res.Error, "not sent") || !strings.Contains(res.Error, "not started") {
		t.Fatalf("not-sent execAsync fields/message: %+v", res)
	}

	c2, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c2.execAsync("agent-1", "ping -n 30 127.0.0.1")
		done <- jobCall{res, code}
	}()
	req := h.next(t, "exec_async request")
	if req.T != "exec_async" || req.Agent != "agent-1" || req.Cmd != "ping -n 30 127.0.0.1" {
		t.Fatalf("unexpected exec_async request: %+v", req)
	}
	c2.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: "running", OK: true})
	r := waitResult(t, done, "execAsync")
	if r.code != exitOK || !r.res.OK || r.res.Job != "j1" || r.res.State != "running" {
		t.Fatalf("unexpected execAsync success: %+v code=%d", r.res, r.code)
	}
	if r.res.Status != execStatusOK || r.res.Request != reqSent || r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected execAsync status fields: %+v", r.res)
	}

	done2 := make(chan jobCall, 1)
	go func() {
		res, code := c2.execAsync("agent-1", "ping -n 30 127.0.0.1")
		done2 <- jobCall{res, code}
	}()
	req2 := h.next(t, "exec_async request 2")
	c2.routeMsg(wa.Msg{T: "err", ID: req2.ID, Agent: "agent-1", Msg: "agent is running in read-only mode"})
	r2 := waitResult(t, done2, "execAsync 2")
	if r2.code != exitFailed || r2.res.OK || r2.res.Status != execStatusRemoteErr || r2.res.Error != "agent is running in read-only mode" {
		t.Fatalf("unexpected execAsync remote error: %+v code=%d", r2.res, r2.code)
	}
}

func TestExecAsyncTimeoutKeepsExit3(t *testing.T) {
	old := jobStartWait
	jobStartWait = 25 * time.Millisecond
	t.Cleanup(func() { jobStartWait = old })
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.execAsync("agent-1", "ping -n 30 127.0.0.1")
		done <- jobCall{res, code}
	}()
	if req := h.next(t, "exec_async request"); req.T != "exec_async" {
		t.Fatalf("unexpected request: %+v", req)
	}
	r := waitResult(t, done, "execAsync timeout")
	if r.code != exitTimeout || r.res.OK || r.res.Status != execStatusTimeout || r.res.Request != reqSent || !r.res.ResultUnknown {
		t.Fatalf("unexpected execAsync timeout: %+v code=%d", r.res, r.code)
	}
	if !strings.Contains(r.res.Error, "timeout after") || !strings.Contains(r.res.Error, "may have been started") {
		t.Fatalf("unexpected execAsync timeout text: %q", r.res.Error)
	}
}

func TestListJobsSendFailureDisconnectTimeout(t *testing.T) {
	c := newIdleCtl()
	res, code := c.listJobs("agent-1", 300*time.Millisecond)
	if code != exitFailed || res.OK || res.Status != execStatusNotSent || res.Request != reqNotSent {
		t.Fatalf("not-sent listJobs: code=%d res=%+v", code, res)
	}
	if res.ResultUnknown || !strings.Contains(res.Error, "not sent") {
		t.Fatalf("not-sent listJobs fields/message: %+v", res)
	}

	c2, h := newFakeExecCtl(t)
	done := make(chan jobsCall, 1)
	go func() {
		res, code := c2.listJobs("agent-1", 25*time.Millisecond)
		done <- jobsCall{res, code}
	}()
	if req := h.next(t, "jobs request"); req.T != "jobs" || req.Agent != "agent-1" {
		t.Fatalf("unexpected jobs request: %+v", req)
	}
	r := waitResult(t, done, "listJobs timeout")
	if r.code != exitTimeout || r.res.OK || r.res.Status != execStatusTimeout || r.res.Request != reqSent || !r.res.ResultUnknown {
		t.Fatalf("unexpected listJobs timeout: %+v code=%d", r.res, r.code)
	}
	if !strings.Contains(r.res.Error, "timeout after") || !strings.Contains(r.res.Error, "result unknown") {
		t.Fatalf("unexpected listJobs timeout text: %q", r.res.Error)
	}

	c3, h3 := newFakeExecCtl(t)
	done3 := make(chan jobsCall, 1)
	go func() {
		res, code := c3.listJobs("agent-1", 5*time.Second)
		done3 <- jobsCall{res, code}
	}()
	_ = h3.next(t, "jobs request 3")
	close(c3.doneCh)
	r3 := waitResult(t, done3, "listJobs disconnect")
	if r3.code != exitNoAgent || r3.res.Status != execStatusUnknown || r3.res.Request != reqSent || !r3.res.ResultUnknown {
		t.Fatalf("unexpected listJobs disconnect: %+v code=%d", r3.res, r3.code)
	}
	if !strings.Contains(r3.res.Error, "connection closed") {
		t.Fatalf("unexpected listJobs disconnect text: %q", r3.res.Error)
	}
}

func TestJobLogSendFailureNotSent(t *testing.T) {
	c := newIdleCtl()
	res, code := c.jobLog("agent-1", "j1", false, 300*time.Millisecond, 1<<20)
	if code != exitFailed || res.OK || res.Status != execStatusNotSent || res.Request != reqNotSent {
		t.Fatalf("not-sent jobLog: code=%d res=%+v", code, res)
	}
	if !res.ResultUnknown || !strings.Contains(res.Error, "not sent") || !strings.Contains(res.Error, "may still be running") {
		t.Fatalf("not-sent jobLog fields/message: %+v", res)
	}
}

func TestJobLogPollSendFailurePreservesOutput(t *testing.T) {
	setExecTestWaits(t, 200*time.Millisecond, 10*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan logCall, 1)
	go func() {
		res, code := c.jobLog("agent-1", "j1", true, 2*time.Second, 1<<20)
		done <- logCall{res, code}
	}()
	req := h.next(t, "job_poll request")
	if req.T != "job_poll" || req.Job != "j1" || req.Agent != "agent-1" {
		t.Fatalf("unexpected job_poll request: %+v", req)
	}
	c.routeMsg(wa.Msg{
		T: "job_data", ID: req.ID, Job: req.Job, Agent: "agent-1", State: "running", OK: true, Code: 0,
		D: base64.StdEncoding.EncodeToString([]byte("hello")), TotOut: 5,
	})
	_ = c.conn.Close() // 下一次轮询写入失败
	r := waitResult(t, done, "jobLog")
	if r.code != exitFailed {
		t.Fatalf("code=%d want exitFailed", r.code)
	}
	if r.res.Stdout != "hello" {
		t.Fatalf("previously polled output should be preserved, got %q", r.res.Stdout)
	}
	if r.res.Status != execStatusUnknown || r.res.Request != reqUncertain || !r.res.ResultUnknown {
		t.Fatalf("unexpected second-poll send failure fields: %+v", r.res)
	}
	if !strings.Contains(r.res.Error, "send failed") || !strings.Contains(r.res.Error, "uncertain") || !strings.Contains(r.res.Error, "may still be running") {
		t.Fatalf("unexpected second-poll send failure text: %q", r.res.Error)
	}
}

func TestJobLogFollowTimeoutAndTerminal(t *testing.T) {
	t.Run("follow timeout keeps exit 3", func(t *testing.T) {
		setExecTestWaits(t, 200*time.Millisecond, 5*time.Millisecond)
		c, h := newFakeExecCtl(t)
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", true, 35*time.Millisecond, 1<<20)
			done <- logCall{res, code}
		}()
		for {
			select {
			case req := <-h.sent:
				if req.T != "job_poll" {
					t.Fatalf("unexpected request while following: %+v", req)
				}
				c.routeMsg(wa.Msg{
					T: "job_data", ID: req.ID, Job: req.Job, Agent: "agent-1", State: "running", OK: true, Code: 0,
					D: base64.StdEncoding.EncodeToString([]byte("x")), TotOut: 1,
				})
			case r := <-done:
				if r.code != exitTimeout || r.res.OK {
					t.Fatalf("follow timeout code=%d res=%+v", r.code, r.res)
				}
				if r.res.Status != execStatusTimeout || r.res.Request != reqSent || !r.res.ResultUnknown || r.res.Terminal {
					t.Fatalf("unexpected follow timeout fields: %+v", r.res)
				}
				if r.res.State != "running" {
					t.Fatalf("last observed state should be preserved, got %q", r.res.State)
				}
				if r.res.Exit != nil {
					t.Fatalf("exit must be unset for non-terminal job: %+v", r.res.Exit)
				}
				if !strings.Contains(r.res.Error, "timeout after") || !strings.Contains(r.res.Error, "not confirmed") {
					t.Fatalf("unexpected follow timeout text: %q", r.res.Error)
				}
				return
			case <-time.After(5 * time.Second):
				t.Fatal("jobLog follow timeout did not return")
			}
		}
	})

	t.Run("follow ends on terminal state", func(t *testing.T) {
		setExecTestWaits(t, 200*time.Millisecond, 5*time.Millisecond)
		c, h := newFakeExecCtl(t)
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", true, 2*time.Second, 1<<20)
			done <- logCall{res, code}
		}()
		first := h.next(t, "first job_poll")
		c.routeMsg(wa.Msg{T: "job_data", ID: first.ID, Job: first.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
		second := h.next(t, "second job_poll")
		c.routeMsg(wa.Msg{
			T: "job_data", ID: second.ID, Job: second.Job, Agent: "agent-1", State: "killed", OK: true, Code: 3,
			D: base64.StdEncoding.EncodeToString([]byte("bye")), TotOut: 3,
		})
		r := waitResult(t, done, "jobLog follow")
		if r.code != exitOK || !r.res.OK || r.res.Status != execStatusOK || !r.res.Terminal || r.res.ResultUnknown {
			t.Fatalf("unexpected follow terminal result: %+v code=%d", r.res, r.code)
		}
		if r.res.State != "killed" || r.res.Exit == nil || *r.res.Exit != 3 || r.res.Stdout != "bye" {
			t.Fatalf("unexpected follow terminal data: %+v", r.res)
		}
	})

	t.Run("no follow running keeps snapshot honest", func(t *testing.T) {
		c, h := newFakeExecCtl(t)
		done := make(chan logCall, 1)
		go func() {
			res, code := c.jobLog("agent-1", "j1", false, 2*time.Second, 1<<20)
			done <- logCall{res, code}
		}()
		req := h.next(t, "job_poll")
		c.routeMsg(wa.Msg{T: "job_data", ID: req.ID, Job: req.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
		r := waitResult(t, done, "jobLog snapshot")
		if r.code != exitOK || !r.res.OK || r.res.State != "running" || r.res.Terminal || r.res.Exit != nil {
			t.Fatalf("running snapshot must not carry exit/terminal: %+v code=%d", r.res, r.code)
		}
	})
}

// TestJobLogPollTimeoutNotConfirmed 确定性覆盖“轮询等待超时”分支（节点不回包，overall 截止时
// waitMsg 返回 errTimeout）：文案必须显式 not confirmed，不能与顶层 deadline 分支漂移。
func TestJobLogPollTimeoutNotConfirmed(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan logCall, 1)
	go func() {
		res, code := c.jobLog("agent-1", "j1", false, 25*time.Millisecond, 1<<20)
		done <- logCall{res, code}
	}()
	req := h.next(t, "job_poll request")
	if req.T != "job_poll" || req.Job != "j1" {
		t.Fatalf("unexpected job_poll request: %+v", req)
	}
	r := waitResult(t, done, "jobLog poll timeout")
	if r.code != exitTimeout || r.res.OK || r.res.Status != execStatusTimeout || r.res.Request != reqSent || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected poll-timeout result: %+v code=%d", r.res, r.code)
	}
	if r.res.Exit != nil {
		t.Fatalf("exit must be unset when job state is not confirmed: %+v", r.res.Exit)
	}
	for _, want := range []string{"timeout after", "waiting for job data", "not confirmed", "may still be running"} {
		if !strings.Contains(r.res.Error, want) {
			t.Fatalf("poll-timeout text missing %q: %q", want, r.res.Error)
		}
	}
}

func TestJobKillSendFailureNotSent(t *testing.T) {
	c := newIdleCtl()
	res, code := c.jobKill("agent-1", "j1", 300*time.Millisecond)
	if code != exitFailed || res.OK || res.Status != execStatusNotSent || res.Request != reqNotSent {
		t.Fatalf("not-sent jobKill: code=%d res=%+v", code, res)
	}
	if res.ResultUnknown || !strings.Contains(res.Error, "not sent") || !strings.Contains(res.Error, "not signalled") {
		t.Fatalf("not-sent jobKill fields/message: %+v", res)
	}
	noClaimKilled(t, res.Error)
}

func TestJobKillRemoteError(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 2*time.Second)
		done <- jobCall{res, code}
	}()
	req := h.next(t, "job_kill request")
	if req.T != "job_kill" || req.Job != "j1" || req.Agent != "agent-1" {
		t.Fatalf("unexpected job_kill request: %+v", req)
	}
	c.routeMsg(wa.Msg{T: "err", ID: req.ID, Agent: "agent-1", Msg: "cancel failed: access denied (job may still be running)"})
	r := waitResult(t, done, "jobKill")
	if r.code != exitFailed || r.res.OK || r.res.Status != execStatusRemoteErr || r.res.Cancel != cancelFailed || !r.res.ResultUnknown {
		t.Fatalf("unexpected jobKill remote error: %+v code=%d", r.res, r.code)
	}
	if r.res.Error != "cancel failed: access denied (job may still be running)" {
		t.Fatalf("remote error text should be preserved: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}

func TestJobKillAlreadyExitedNotKilled(t *testing.T) {
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 2*time.Second)
		done <- jobCall{res, code}
	}()
	req := h.next(t, "job_kill request")
	c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: "exited", Code: 0, Msg: "already exited", OK: true})
	r := waitResult(t, done, "jobKill")
	if r.code != exitOK || !r.res.OK || r.res.State != "exited" || !r.res.Terminal || r.res.Cancel != cancelConfirmed || r.res.ResultUnknown {
		t.Fatalf("already-exited jobKill must report exited, not killed: %+v code=%d", r.res, r.code)
	}
	if r.res.Exit == nil || *r.res.Exit != 0 || r.res.Msg != "already exited" {
		t.Fatalf("unexpected already-exited result: %+v", r.res)
	}
	noClaimKilled(t, r.res.Error)
}

func TestJobKillAckThenTerminalConfirmed(t *testing.T) {
	setExecTestWaits(t, 200*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 2*time.Second)
		done <- jobCall{res, code}
	}()
	req := h.next(t, "job_kill request")
	c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: "running", Msg: "cancel requested", OK: true})
	poll := h.next(t, "job_poll after cancel ack")
	if poll.T != "job_poll" || poll.Job != "j1" {
		t.Fatalf("expected job_poll to confirm termination, got %+v", poll)
	}
	c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "killed", Code: 1, Msg: "ping -n 30 127.0.0.1", OK: true})
	r := waitResult(t, done, "jobKill")
	if r.code != exitOK || !r.res.OK || r.res.Status != execStatusOK || r.res.State != "killed" || r.res.Cancel != cancelConfirmed || !r.res.Terminal || r.res.ResultUnknown {
		t.Fatalf("unexpected confirmed jobKill: %+v code=%d", r.res, r.code)
	}
	if r.res.Exit == nil || *r.res.Exit != 1 || r.res.Error != "" {
		t.Fatalf("unexpected confirmed jobKill fields: %+v", r.res)
	}
}

func TestJobKillAckUnconfirmedTimeout(t *testing.T) {
	setExecTestWaits(t, 200*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 45*time.Millisecond)
		done <- jobCall{res, code}
	}()
	req := h.next(t, "job_kill request")
	c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: "running", Msg: "cancel requested", OK: true})
	for {
		select {
		case poll := <-h.sent:
			if poll.T != "job_poll" {
				t.Fatalf("unexpected request while confirming cancel: %+v", poll)
			}
			c.routeMsg(wa.Msg{T: "job_data", ID: poll.ID, Job: poll.Job, Agent: "agent-1", State: "running", OK: true, Code: 0})
		case r := <-done:
			if r.code != exitTimeout || r.res.OK || r.res.Status != execStatusTimeout {
				t.Fatalf("unconfirmed jobKill code=%d res=%+v", r.code, r.res)
			}
			if r.res.Cancel != cancelRequested || !r.res.ResultUnknown || r.res.Terminal || r.res.State != "running" {
				t.Fatalf("unexpected unconfirmed jobKill fields: %+v", r.res)
			}
			if !strings.Contains(r.res.Error, "cancel requested") || !strings.Contains(r.res.Error, "not confirmed") || !strings.Contains(r.res.Error, "may still be running") {
				t.Fatalf("unexpected unconfirmed jobKill text: %q", r.res.Error)
			}
			noClaimKilled(t, r.res.Error)
			return
		case <-time.After(5 * time.Second):
			t.Fatal("jobKill did not return after timeout")
		}
	}
}

func TestJobKillAckThenDisconnect(t *testing.T) {
	setExecTestWaits(t, 200*time.Millisecond, 5*time.Millisecond)
	c, h := newFakeExecCtl(t)
	done := make(chan jobCall, 1)
	go func() {
		res, code := c.jobKill("agent-1", "j1", 2*time.Second)
		done <- jobCall{res, code}
	}()
	req := h.next(t, "job_kill request")
	c.routeMsg(wa.Msg{T: "job", ID: req.ID, Agent: "agent-1", Job: "j1", State: "running", Msg: "cancel requested", OK: true})
	_ = h.next(t, "job_poll after cancel ack")
	close(c.doneCh)
	r := waitResult(t, done, "jobKill")
	if r.code != exitNoAgent || r.res.Status != execStatusUnknown || r.res.Cancel != cancelRequested || !r.res.ResultUnknown || r.res.Terminal {
		t.Fatalf("unexpected ack-then-disconnect jobKill: %+v code=%d", r.res, r.code)
	}
	if !strings.Contains(r.res.Error, "connection closed") || !strings.Contains(r.res.Error, "not confirmed") {
		t.Fatalf("unexpected ack-then-disconnect text: %q", r.res.Error)
	}
	noClaimKilled(t, r.res.Error)
}
