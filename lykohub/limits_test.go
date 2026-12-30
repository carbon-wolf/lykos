package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

func TestAcquireConnLimitsPerRole(t *testing.T) {
	h := &hub{maxAgents: 1, maxCtrls: 1}
	rr := httptest.NewRecorder()
	if !h.acquireConn(rr, "agent", "192.0.2.1") {
		t.Fatalf("first agent connection rejected: %s", rr.Body.String())
	}
	rr2 := httptest.NewRecorder()
	if h.acquireConn(rr2, "agent", "192.0.2.2") {
		t.Fatal("second agent connection over max-agents was accepted")
	}
	if rr2.Code != http.StatusServiceUnavailable {
		t.Fatalf("over-limit status = %d, want 503", rr2.Code)
	}
	// 不同角色互不占用配额。
	if !h.acquireConn(httptest.NewRecorder(), "ctrl", "192.0.2.3") {
		t.Fatal("ctrl connection rejected while only agent limit is full")
	}
	h.releaseConn("agent")
	if !h.acquireConn(httptest.NewRecorder(), "agent", "192.0.2.4") {
		t.Fatal("slot was not released")
	}
	h.shuttingDown.Store(true)
	rr3 := httptest.NewRecorder()
	if h.acquireConn(rr3, "agent", "192.0.2.5") {
		t.Fatal("connection accepted while shutting down")
	}
	if rr3.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutting-down status = %d, want 503", rr3.Code)
	}
}

func wsDialRaw(srvURL, role, key string) (*websocket.Conn, *http.Response, error) {
	u, err := url.Parse(srvURL)
	if err != nil {
		return nil, nil, err
	}
	u.Scheme = "ws"
	hdr := http.Header{}
	hdr.Set("X-CT-Token", wa.MakeToken(key))
	hdr.Set("X-CT-Role", role)
	return websocket.DefaultDialer.Dial(u.String(), hdr)
}

func TestMaxConnectionsRejectBeforeUpgrade(t *testing.T) {
	env := newTestHubWithConfig(t, func(h *hub) {
		h.maxAgents = 1
		h.maxCtrls = 1
	})
	if a := connectAgent(t, env, "node1", nil); a == nil {
		t.Fatal("first agent did not connect")
	}
	c, resp, err := wsDialRaw(env.srv.URL, "agent", env.agentKey)
	if err == nil {
		_ = c.Close()
		t.Fatal("second agent connection should be rejected by max-agents")
	}
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second agent status = %+v, want 503", resp)
	}

	if ctrl := connectCtrl(t, env); ctrl == nil {
		t.Fatal("first ctrl did not connect")
	}
	c2, resp2, err2 := wsDialRaw(env.srv.URL, "ctrl", env.ctrlKey)
	if err2 == nil {
		_ = c2.Close()
		t.Fatal("second ctrl connection should be rejected by max-ctrls")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second ctrl status = %+v, want 503", resp2)
	}
}

func TestHealthz(t *testing.T) {
	h := &hub{}
	rr := httptest.NewRecorder()
	h.healthz(rr, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("GET /healthz = %d %q", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("healthz missing no-store header: %v", rr.Header())
	}

	rrHead := httptest.NewRecorder()
	h.healthz(rrHead, httptest.NewRequest(http.MethodHead, "/healthz", nil))
	if rrHead.Code != http.StatusOK || rrHead.Body.Len() != 0 {
		t.Fatalf("HEAD /healthz = %d body=%q", rrHead.Code, rrHead.Body.String())
	}

	rrPost := httptest.NewRecorder()
	h.healthz(rrPost, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rrPost.Code != http.StatusMethodNotAllowed || rrPost.Header().Get("Allow") == "" {
		t.Fatalf("POST /healthz = %d allow=%q", rrPost.Code, rrPost.Header().Get("Allow"))
	}

	h.shuttingDown.Store(true)
	rrDown := httptest.NewRecorder()
	h.healthz(rrDown, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rrDown.Code != http.StatusServiceUnavailable || !strings.Contains(rrDown.Body.String(), `"ok":false`) {
		t.Fatalf("shutting-down GET /healthz = %d %q", rrDown.Code, rrDown.Body.String())
	}
}

func TestCloseAllConnectionsAndWaitNoConnections(t *testing.T) {
	env := newTestHub(t)
	connectAgent(t, env, "node1", nil)
	connectCtrl(t, env)
	if a, c := env.h.activeConnCount(); a != 1 || c != 1 {
		t.Fatalf("active conns = agents:%d ctrls:%d, want 1/1", a, c)
	}
	env.h.closeAllConnections()
	if !env.h.waitNoConnections(2 * time.Second) {
		t.Fatal("connection cleanup timed out")
	}
	if a, c := env.h.activeConnCount(); a != 0 || c != 0 {
		t.Fatalf("after closeAllConnections active conns = agents:%d ctrls:%d, want 0/0", a, c)
	}
}

func TestShutdownClosesWebSocketBeforeFirstFrame(t *testing.T) {
	var clients []*websocket.Conn
	env := newTestHub(t)
	for _, tc := range []struct{ role, key string }{{"agent", env.agentKey}, {"ctrl", env.ctrlKey}} {
		c, _, err := wsDialRaw(env.srv.URL, tc.role, tc.key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		// Complete the upgrade without sending hello or ctrl.
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	env.h.closeAllConnections()
	for _, c := range clients {
		if _, _, err := c.ReadMessage(); err == nil || os.IsTimeout(err) {
			t.Fatalf("upgraded socket was not actively closed: %v", err)
		}
	}
	if !env.h.waitNoConnections(time.Second) {
		t.Fatal("connection cleanup timed out")
	}
	if a, c := env.h.activeConnCount(); a != 0 || c != 0 {
		t.Fatalf("unreleased connection slots: agents=%d ctrls=%d", a, c)
	}
}
