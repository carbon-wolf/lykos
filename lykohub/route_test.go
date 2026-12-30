package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

type testHubEnv struct {
	h         *hub
	srv       *httptest.Server
	agentKey  string
	ctrlKey   string
	ctrlROKey string
}

func newTestHub(t *testing.T) *testHubEnv {
	return newTestHubWithClock(t, nil)
}

func newTestHubWithClock(t *testing.T, clock func() time.Time) *testHubEnv {
	return newTestHubWithClockAndConfig(t, clock, nil)
}

func newTestHubWithConfig(t *testing.T, configure func(*hub)) *testHubEnv {
	return newTestHubWithClockAndConfig(t, nil, configure)
}

func newTestHubWithClockAndConfig(t *testing.T, clock func() time.Time, configure func(*hub)) *testHubEnv {
	t.Helper()
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	agentKey := strings.Repeat("11", 32)
	ctrlKey := strings.Repeat("22", 32)
	ctrlROKey := strings.Repeat("33", 32)
	keys := agentKey + " agent test-agent\n" +
		ctrlROKey + " ctrl-ro test-readonly\n"
	if err := os.WriteFile(kf, []byte(keys), 0600); err != nil {
		t.Fatal(err)
	}
	e, ok := parseKeyLine(ctrlKey, true)
	if !ok {
		t.Fatal("bad ctrl key")
	}
	h := &hub{
		agents:          map[string]*peer{},
		ctrls:           map[*peer]bool{},
		routes:          map[routeKey]*routeEntry{},
		clientIndex:     map[routeKey]string{},
		childAgentIndex: map[routeKey]string{},
		children:        map[string]map[string]struct{}{},
		routeCount:      map[*peer]int{},
		auth:            &tokenChecker{static: []keyEntry{e}, file: kf, seen: map[string]int64{}},
	}
	if clock != nil {
		h.now = clock
	}
	if configure != nil {
		configure(h)
	}
	srv := httptest.NewServer(http.HandlerFunc(h.ws))
	t.Cleanup(srv.Close)
	return &testHubEnv{h: h, srv: srv, agentKey: agentKey, ctrlKey: ctrlKey, ctrlROKey: ctrlROKey}
}

type wsClient struct {
	t       *testing.T
	conn    *websocket.Conn
	mu      sync.Mutex
	msgs    chan *wa.Msg
	readErr error
}

func dialClient(t *testing.T, srvURL, role, key string) *wsClient {
	return dialClientMode(t, srvURL, role, key, true)
}

func dialClientMode(t *testing.T, srvURL, role, key string, withReader bool) *wsClient {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme = "ws"
	hdr := http.Header{}
	hdr.Set("X-CT-Token", wa.MakeToken(key))
	hdr.Set("X-CT-Role", role)
	c, _, err := websocket.DefaultDialer.Dial(u.String(), hdr)
	if err != nil {
		t.Fatalf("dial %s: %v", role, err)
	}
	wc := &wsClient{t: t, conn: c, msgs: make(chan *wa.Msg, 4096)}
	if withReader {
		go func() {
			defer close(wc.msgs)
			for {
				_, data, err := c.ReadMessage()
				if err != nil {
					wc.mu.Lock()
					wc.readErr = err
					wc.mu.Unlock()
					return
				}
				m, derr := wa.DecodeMsg(data)
				if derr != nil {
					continue
				}
				wc.msgs <- m
			}
		}()
	}
	t.Cleanup(func() { _ = c.Close() })
	return wc
}

func (c *wsClient) lastReadErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readErr
}

func connectCtrl(t *testing.T, env *testHubEnv) *wsClient {
	t.Helper()
	c := dialClient(t, env.srv.URL, "ctrl", env.ctrlKey)
	c.send(&wa.Msg{T: "ctrl"})
	if m := c.nextType("agents", 2*time.Second); m == nil {
		t.Fatalf("ctrl did not receive initial agents list (readErr=%v)", c.lastReadErr())
	}
	return c
}

func connectCtrlRO(t *testing.T, env *testHubEnv) *wsClient {
	t.Helper()
	c := dialClient(t, env.srv.URL, "ctrl", env.ctrlROKey)
	c.send(&wa.Msg{T: "ctrl"})
	if m := c.nextType("agents", 2*time.Second); m == nil {
		t.Fatalf("ctrl-ro did not receive initial agents list (readErr=%v)", c.lastReadErr())
	}
	return c
}

func connectAgent(t *testing.T, env *testHubEnv, id string, handle func(m *wa.Msg, send func(*wa.Msg))) *wsClient {
	t.Helper()
	a := dialClient(t, env.srv.URL, "agent", env.agentKey)
	a.send(&wa.Msg{T: "hello", ID: id, Host: id, User: "u", Arch: "amd64", Ver: "test"})
	if m := a.nextType("hello_ack", 2*time.Second); m == nil {
		t.Fatal("agent did not receive hello_ack")
	}
	if handle != nil {
		go func() {
			for m := range a.msgs {
				handle(m, a.send)
			}
		}()
	}
	return a
}

func (c *wsClient) send(m *wa.Msg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := c.conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(m)); err != nil {
		c.t.Errorf("send: %v", err)
	}
}

func (c *wsClient) next(timeout time.Duration) *wa.Msg {
	if c.msgs == nil {
		return nil
	}
	select {
	case m, ok := <-c.msgs:
		if !ok {
			return nil
		}
		return m
	case <-time.After(timeout):
		return nil
	}
}

// nextNonAgents returns the next message that is not an "agents" broadcast.
func (c *wsClient) nextNonAgents(timeout time.Duration) *wa.Msg {
	deadline := time.After(timeout)
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				return nil
			}
			if m.T == "agents" {
				continue
			}
			return m
		case <-deadline:
			return nil
		}
	}
}

// nextType returns the next non-"agents" message of the given type, discarding others.
func (c *wsClient) nextType(typ string, timeout time.Duration) *wa.Msg {
	deadline := time.After(timeout)
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				return nil
			}
			if m.T == typ {
				return m
			}
			if m.T == "agents" {
				continue
			}
		case <-deadline:
			return nil
		}
	}
}

// expectQuiet asserts that the connection stays open and no non-"agents" message arrives within d.
func (c *wsClient) expectQuiet(d time.Duration) {
	c.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				c.t.Fatalf("connection closed while expecting silence (readErr=%v)", c.lastReadErr())
			}
			if m.T == "agents" {
				continue
			}
			c.t.Fatalf("unexpected message %q id=%q D=%q", m.T, m.ID, m.D)
		case <-deadline:
			return
		}
	}
}

// assertCtrlAlive performs a hub round-trip to prove the controller connection is still usable.
func assertCtrlAlive(t *testing.T, c *wsClient) {
	t.Helper()
	c.send(&wa.Msg{T: "list"})
	if m := c.nextType("agents", 2*time.Second); m == nil {
		t.Fatalf("controller connection not alive (readErr=%v)", c.lastReadErr())
	}
}

func hasRoute(env *testHubEnv, agent, clientID string) bool {
	env.h.mu.Lock()
	defer env.h.mu.Unlock()
	id, ok := env.h.clientIndex[routeKey{agent: agent, id: clientID}]
	if !ok {
		return false
	}
	return env.h.routes[routeKey{agent: agent, id: id}] != nil
}

func routeCountForPeers(env *testHubEnv) int {
	env.h.mu.Lock()
	defer env.h.mu.Unlock()
	n := 0
	for _, c := range env.h.routeCount {
		n += c
	}
	return n
}

func childRouteCount(env *testHubEnv) int {
	env.h.mu.Lock()
	defer env.h.mu.Unlock()
	n := 0
	for _, e := range env.h.routes {
		if e.kind == kindChild {
			n++
		}
	}
	return n
}

// ---------- 基础定向路由 ----------

func TestDirectedRoutingIsolatesControllers(t *testing.T) {
	env := newTestHub(t)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			send(&wa.Msg{T: "out", ID: m.ID, Agent: "node1", D: "echo:" + m.D})
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "exec", Agent: "node1", ID: "a-1", Cmd: "x", D: "AAA"})
	ctrlB.send(&wa.Msg{T: "exec", Agent: "node1", ID: "b-1", Cmd: "x", D: "BBB"})

	ma := ctrlA.nextNonAgents(2 * time.Second)
	if ma == nil || ma.T != "out" || ma.ID != "a-1" || ma.D != "echo:AAA" {
		t.Fatalf("ctrlA got wrong reply: %+v", ma)
	}
	mb := ctrlB.nextNonAgents(2 * time.Second)
	if mb == nil || mb.T != "out" || mb.ID != "b-1" || mb.D != "echo:BBB" {
		t.Fatalf("ctrlB got wrong reply: %+v", mb)
	}
	ctrlA.expectQuiet(150 * time.Millisecond)
	ctrlB.expectQuiet(150 * time.Millisecond)
	assertCtrlAlive(t, ctrlA)
	assertCtrlAlive(t, ctrlB)
}

func TestSessionRoutingAndUnknownMessageDropped(t *testing.T) {
	env := newTestHub(t)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "shell_start":
			send(&wa.Msg{T: "sout", ID: m.ID, Agent: "node1", D: "welcome"})
		case "sin":
			send(&wa.Msg{T: "sout", ID: m.ID, Agent: "node1", D: "ran:" + m.D})
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-a"})
	ctrlA.send(&wa.Msg{T: "sin", Agent: "node1", ID: "sh-a", D: "whoami"})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "sout" || m.ID != "sh-a" || m.D != "welcome" {
		t.Fatalf("ctrlA missing welcome: %+v", m)
	}
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "sout" || m.ID != "sh-a" || m.D != "ran:whoami" {
		t.Fatalf("ctrlA missing shell output: %+v", m)
	}
	// 未注册过的 ID 绝不能广播给任何控制端
	agent.send(&wa.Msg{T: "out", ID: "ghost-1", Agent: "node1", D: "secret"})
	ctrlA.expectQuiet(150 * time.Millisecond)
	ctrlB.expectQuiet(150 * time.Millisecond)
	assertCtrlAlive(t, ctrlA)
	assertCtrlAlive(t, ctrlB)
}

func TestPFRConnChildRoutedToOwner(t *testing.T) {
	env := newTestHub(t)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "pf" && m.Cmd == "rlisten" {
			send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "open", OK: true})
			send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "rconn", Path: "rc-child-1"})
			// 子连接建立后节点回发的 open/ack/pfdata 也必须送达发起方
			send(&wa.Msg{T: "pf", ID: "rc-child-1", Agent: "node1", Cmd: "open", OK: true})
			send(&wa.Msg{T: "pfdata", ID: "rc-child-1", Agent: "node1", Offset: 0, D: "aGVsbG8="})
			send(&wa.Msg{T: "pf", ID: "rc-child-1", Agent: "node1", Cmd: "ack", Offset: 5})
			send(&wa.Msg{T: "pfend", ID: "rc-child-1", Agent: "node1", Cmd: "eof"})
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "pf", Agent: "node1", ID: "rfl-1", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "pf" || m.ID != "rfl-1" || m.Cmd != "open" {
		t.Fatalf("ctrlA expected listen open, got %+v", m)
	}
	rc := ctrlA.nextNonAgents(2 * time.Second)
	if rc == nil || rc.T != "pf" || rc.ID != "rfl-1" || rc.Cmd != "rconn" {
		t.Fatalf("ctrlA expected rconn, got %+v", rc)
	}
	token := rc.Path
	if token == "" || token == "rc-child-1" {
		t.Fatalf("rconn Path should be hub child token, got %q", token)
	}
	for _, want := range []struct{ typ, cmd, d string }{
		{"pf", "open", ""},
		{"pfdata", "", "aGVsbG8="},
		{"pf", "ack", ""},
		{"pfend", "eof", ""},
	} {
		m := ctrlA.nextNonAgents(2 * time.Second)
		if m == nil || m.T != want.typ || m.ID != token || (want.cmd != "" && m.Cmd != want.cmd) {
			t.Fatalf("ctrlA expected %s/%s on token, got %+v", want.typ, want.cmd, m)
		}
	}
	ctrlB.expectQuiet(150 * time.Millisecond)
	assertCtrlAlive(t, ctrlA)
	assertCtrlAlive(t, ctrlB)
}

// 节点用 rconn Path 指向其他控制端的 clientID，在 hub 内部分配操作 ID 后无法遮蔽该请求：
// 控制端 a-req 的回包仍直达 ctrlA，子连接使用独立的 hub 令牌。
func TestPFRConnCannotShadowRequestRoute(t *testing.T) {
	env := newTestHub(t)
	lsSeen := make(chan string, 4)
	var allowReply atomic.Int32
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "ls":
			select {
			case lsSeen <- m.ID:
			default:
			}
			if allowReply.Load() == 1 {
				send(&wa.Msg{T: "ls", ID: m.ID, Agent: "node1", OK: true})
			}
		case "pf":
			if m.Cmd == "rlisten" {
				send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "open", OK: true})
				send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "rconn", Path: "a-req"})
				send(&wa.Msg{T: "pfdata", ID: "a-req", Agent: "node1", Offset: 0, D: "eA=="})
			}
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "ls", Agent: "node1", ID: "a-req", Path: "."})
	var internalLS string
	select {
	case internalLS = <-lsSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive ctrlA ls")
	}
	if internalLS == "a-req" {
		t.Fatal("agent saw controller clientID directly; internal operation ID isolation missing")
	}

	ctrlB.send(&wa.Msg{T: "pf", Agent: "node1", ID: "b-listen", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "pf" || m.Cmd != "open" {
		t.Fatalf("ctrlB missing open: %+v", m)
	}
	rc := ctrlB.nextNonAgents(2 * time.Second)
	if rc == nil || rc.T != "pf" || rc.Cmd != "rconn" {
		t.Fatalf("ctrlB missing rconn: %+v", rc)
	}
	token := rc.Path
	if token == "a-req" || token == "" {
		t.Fatalf("child token must not reuse raw Path/clientID: %q", token)
	}
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "pfdata" || m.ID != token {
		t.Fatalf("ctrlB child data should use child token: %+v", m)
	}
	// ctrlA 仍应收到自己的 ls 回包（不能被 Path 遮蔽到 ctrlB）
	agent.send(&wa.Msg{T: "ls", ID: internalLS, Agent: "node1", OK: true})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "ls" || m.ID != "a-req" {
		t.Fatalf("ctrlA did not receive its own ls reply: %+v", m)
	}
	ctrlA.expectQuiet(150 * time.Millisecond)
	ctrlB.expectQuiet(150 * time.Millisecond)

	// ctrlA 继续用同一 clientID 请求仍应正常（未被其他控制端抢占）
	allowReply.Store(1)
	ctrlA.send(&wa.Msg{T: "ls", Agent: "node1", ID: "a-req", Path: "."})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "ls" || m.ID != "a-req" {
		t.Fatalf("ctrlA follow-up request failed: %+v", m)
	}
}

// H1：旧路由释放后同名 clientID 被新控制端复用，旧操作的迟到数据/终态不得投递给新控制端，
// 也不得删除新路由。
func TestLateReplyCannotReachNewOwnerAfterIDReuse(t *testing.T) {
	env := newTestHub(t)
	seen := make(chan string, 4)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			seen <- m.ID
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlA.send(&wa.Msg{T: "exec", Agent: "node1", ID: "same-id", Cmd: "old"})
	var internalA string
	select {
	case internalA = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive ctrlA exec")
	}
	_ = ctrlA.conn.Close()
	waitUntil(t, 2*time.Second, func() bool { return routeCountForPeers(env) == 0 && !hasRoute(env, "node1", "same-id") })

	ctrlB := connectCtrl(t, env)
	ctrlB.send(&wa.Msg{T: "exec", Agent: "node1", ID: "same-id", Cmd: "new"})
	var internalB string
	select {
	case internalB = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive ctrlB exec")
	}
	if internalB == internalA {
		t.Fatalf("internal operation ID reused: %q", internalB)
	}
	// 旧操作的迟到输出与终态帧：不得投递给 ctrlB，也不得释放新路由
	agent.send(&wa.Msg{T: "out", ID: internalA, Agent: "node1", D: "old-data"})
	agent.send(&wa.Msg{T: "exit", ID: internalA, Agent: "node1", Code: 0})
	ctrlB.expectQuiet(200 * time.Millisecond)
	if !hasRoute(env, "node1", "same-id") {
		t.Fatal("old operation's late terminal frame released the new route")
	}
	// 新操作的回包正常送达并恢复 clientID
	agent.send(&wa.Msg{T: "out", ID: internalB, Agent: "node1", D: "new-data"})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "out" || m.ID != "same-id" || m.D != "new-data" {
		t.Fatalf("ctrlB did not receive its own reply: %+v", m)
	}
	agent.send(&wa.Msg{T: "exit", ID: internalB, Agent: "node1", Code: 0})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "exit" || m.ID != "same-id" {
		t.Fatalf("ctrlB did not receive its own exit: %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "same-id") })
}

// M2/M1：子连接令牌只属于父监听控制端；重复/超长 Path 不向控制端转发 rconn，并通知节点关闭。
func TestChildNamespaceIsExclusive(t *testing.T) {
	env := newTestHub(t)
	ackCh := make(chan string, 4)
	rstCh := make(chan string, 4)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "pf":
			switch m.Cmd {
			case "rlisten":
				send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "open", OK: true})
				send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "rconn", Path: "child-x"})
			case "ack":
				ackCh <- m.ID
			}
		case "pfend":
			if m.Cmd == "rst" {
				rstCh <- m.ID
			}
		case "ls":
			send(&wa.Msg{T: "ls", ID: m.ID, Agent: "node1", OK: true})
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-a", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "pf" || m.Cmd != "open" {
		t.Fatalf("expected listen open: %+v", m)
	}
	rc := ctrlA.nextNonAgents(2 * time.Second)
	if rc == nil || rc.T != "pf" || rc.Cmd != "rconn" {
		t.Fatalf("expected rconn: %+v", rc)
	}
	token := rc.Path
	if token == "" || token == "child-x" {
		t.Fatalf("expected hub child token, got %q", token)
	}
	// 其他控制端即使拿到令牌也不能注入子连接消息
	ctrlB.send(&wa.Msg{T: "pfdata", Agent: "node1", ID: token, D: "eA=="})
	if m := ctrlB.nextType("err", 2*time.Second); m == nil || m.ID != token {
		t.Fatalf("ctrlB expected conflict for foreign child token, got %+v", m)
	}
	// 控制端用原始节点子连接 ID 作为普通请求 ID 不受影响
	ctrlB.send(&wa.Msg{T: "ls", Agent: "node1", ID: "child-x", Path: "."})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "ls" || m.ID != "child-x" {
		t.Fatalf("ctrlB ls with raw child id failed: %+v", m)
	}
	// 属主使用令牌发 ack 时，hub 翻译回节点侧子连接 ID
	ctrlA.send(&wa.Msg{T: "pf", Agent: "node1", ID: token, Cmd: "ack", Offset: 7})
	select {
	case id := <-ackCh:
		if id != "child-x" {
			t.Fatalf("agent received ack id %q, want raw child id", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive child ack")
	}
	// 重复 rconn（同一节点侧子连接 ID）：hub 拒绝绑定，不转发 rconn，并通知节点 rst
	ctrlA.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-b", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "pf" || m.Cmd != "open" || m.ID != "listen-b" {
		t.Fatalf("expected second listen open: %+v", m)
	}
	select {
	case id := <-rstCh:
		if id != "child-x" {
			t.Fatalf("agent got pfend rst id %q, want child-x", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive pfend rst for rejected rconn")
	}
	ctrlA.expectQuiet(150 * time.Millisecond)
	ctrlB.expectQuiet(150 * time.Millisecond)
	if n := childRouteCount(env); n != 1 {
		t.Fatalf("expected 1 child route, got %d", n)
	}
}

// M1：空 ID 的会话后续消息一律拒绝；vnc stop/refresh 必须命中自己的 VNC 会话（ID+kind）。
func TestVncControlRequiresOwnedSession(t *testing.T) {
	env := newTestHub(t)
	ops := make(chan *wa.Msg, 16)
	vncStart := make(chan string, 1)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "vnc" && m.Cmd == "start" {
			vncStart <- m.ID
		}
		if m.T == "vin" || (m.T == "vnc" && (m.Cmd == "stop" || m.Cmd == "refresh")) {
			ops <- m
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "vnc-a", Cmd: "start"})
	var internalVNC string
	select {
	case internalVNC = <-vncStart:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive vnc start")
	}
	if internalVNC == "vnc-a" {
		t.Fatal("agent should see internal operation id for vnc session")
	}
	waitUntil(t, 2*time.Second, func() bool { return hasRoute(env, "node1", "vnc-a") })

	// 空 ID vnc stop / refresh 被 hub 拒绝，节点收不到
	for _, cmd := range []string{"stop", "refresh"} {
		ctrlB.send(&wa.Msg{T: "vnc", Agent: "node1", Cmd: cmd})
		if m := ctrlB.nextType("err", 2*time.Second); m == nil || !strings.Contains(m.Msg, "no active session") {
			t.Fatalf("empty-id vnc %s expected no-active-session err, got %+v", cmd, m)
		}
	}
	// 借用自己其它类型的流路由 ID 发送 vnc stop：kind 不匹配被拒
	ctrlB.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-b"})
	waitUntil(t, 2*time.Second, func() bool { return hasRoute(env, "node1", "sh-b") })
	ctrlB.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "sh-b", Cmd: "stop"})
	if m := ctrlB.nextType("err", 2*time.Second); m == nil || m.ID != "sh-b" || !strings.Contains(m.Msg, "no active session") {
		t.Fatalf("vnc stop on shell route expected kind-mismatch err, got %+v", m)
	}
	select {
	case m := <-ops:
		t.Fatalf("unauthorized vnc control reached agent: %+v", m)
	case <-time.After(150 * time.Millisecond):
	}
	// 所有者带自己会话 ID 的 stop 正常送达（节点侧为内部 ID）并释放路由
	ctrlA.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "vnc-a", Cmd: "stop"})
	select {
	case m := <-ops:
		if m.T != "vnc" || m.Cmd != "stop" || m.ID != internalVNC {
			t.Fatalf("agent got wrong vnc stop: %+v (want internal id %q)", m, internalVNC)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owner's vnc stop was not delivered")
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "vnc-a") })
}

// M1：sin/shell_stop/pfdata/pfend/pf ack/pf rstop/p2p 后续/kill 携带空 ID 必须被拒。
func TestEmptyIDSessionMessagesRejected(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 32)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
	})
	ctrl := connectCtrl(t, env)
	msgs := []*wa.Msg{
		{T: "sin", Agent: "node1", D: "x"},
		{T: "shell_stop", Agent: "node1"},
		{T: "pfdata", Agent: "node1", D: "eA=="},
		{T: "pfend", Agent: "node1", Cmd: "eof"},
		{T: "pf", Agent: "node1", Cmd: "ack"},
		{T: "pf", Agent: "node1", Cmd: "rstop"},
		{T: "p2p", Agent: "node1", Cmd: "confirm"},
		{T: "p2p", Agent: "node1", Cmd: "stop"},
		{T: "kill", Agent: "node1"},
	}
	for _, m := range msgs {
		ctrl.send(m)
		em := ctrl.nextType("err", 2*time.Second)
		if em == nil || !strings.Contains(em.Msg, "no active session") {
			t.Fatalf("empty-id %s %s expected no-active-session err, got %+v", m.T, m.Cmd, em)
		}
	}
	select {
	case m := <-agentGot:
		t.Fatalf("empty-id session message reached agent: %+v", m)
	case <-time.After(150 * time.Millisecond):
	}
}

// p2p 后续消息跨控制端同 clientID 被拒，属主自己的后续消息使用同一内部操作 ID 转发。
func TestP2PFollowupsBoundToOwner(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-a", Cmd: "init", D: "x", E: "y"})
	initA := <-agentGot
	if initA.T != "p2p" || initA.Cmd != "init" || initA.ID == "" || initA.ID == "p2p-a" {
		t.Fatalf("agent did not receive init with internal id: %+v", initA)
	}
	ctrlB.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-a", Cmd: "confirm", D: "z"})
	if m := ctrlB.nextType("err", 2*time.Second); m == nil || m.ID != "p2p-a" {
		t.Fatalf("cross-ctrl p2p confirm expected conflict err, got %+v", m)
	}
	ctrlB.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-b", Cmd: "init", D: "x", E: "y"})
	initB := <-agentGot
	if initB.T != "p2p" || initB.Cmd != "init" || initB.ID == "" || initB.ID == "p2p-b" || initB.ID == initA.ID {
		t.Fatalf("agent did not receive ctrlB init with distinct internal id: %+v", initB)
	}
	ctrlB.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-b", Cmd: "confirm", D: "z"})
	// 可能先收到上一轮 rlisten 遗留消息？无；直接检查下一条
	m := <-agentGot
	if m.T != "p2p" || m.Cmd != "confirm" || m.ID != initB.ID {
		t.Fatalf("owner's p2p follow-up not forwarded with same internal id: %+v (want %q)", m, initB.ID)
	}
}

// M3：确认节点连接、登记路由与投递在同一临界区内完成；发送失败回滚本次登记并返回错误。
func TestForwardAtomicRollbackAndOffline(t *testing.T) {
	env := newTestHub(t)
	connectCtrl(t, env) // 确保测试用 ctrl 在线（占位，实际 peer 从 hub 取）
	env.h.mu.Lock()
	var cp *peer
	for p := range env.h.ctrls {
		cp = p
	}
	dead := &peer{id: "dead", role: "agent", out: make(chan []byte, 4), done: make(chan struct{})}
	dead.closed.Store(true)
	env.h.agents["dead"] = dead
	env.h.mu.Unlock()
	if cp == nil {
		t.Fatal("no ctrl peer")
	}

	err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "exec", Agent: "nope", ID: "x"})
	if err == nil || err.Error() != "agent offline" {
		t.Fatalf("offline agent: got %v", err)
	}
	err = env.h.forwardCtrlMsg(cp, &wa.Msg{T: "exec", Agent: "dead", ID: "x", Cmd: "id"})
	if err == nil || !strings.Contains(err.Error(), "agent send failed") {
		t.Fatalf("dead agent send: got %v", err)
	}
	if n := routeCountForPeers(env); n != 0 || hasRoute(env, "dead", "x") {
		t.Fatalf("failed forward left route behind: count=%d", n)
	}
	env.h.mu.Lock()
	nRoutes, nClient := len(env.h.routes), len(env.h.clientIndex)
	env.h.mu.Unlock()
	if nRoutes != 0 || nClient != 0 {
		t.Fatalf("failed forward leaked route tables: routes=%d clientIndex=%d", nRoutes, nClient)
	}
}

// L1：配额淘汰按创建顺序，普通短 TTL 请求不会被长会话挤掉。
func TestQuotaEvictsByCreationOrder(t *testing.T) {
	env := newTestHub(t)
	var execs atomic.Int32
	firstExec := make(chan string, 1)
	lsInternal := make(chan string, 1)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "exec":
			if execs.Add(1) == 1 {
				firstExec <- m.ID
			}
		case "ls":
			lsInternal <- m.ID
		}
	})
	ctrl := connectCtrl(t, env)
	for i := 0; i < hubMaxRoutesPerPeer; i++ {
		ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: fmt.Sprintf("e-%d", i), Cmd: "sleep"})
	}
	ctrl.send(&wa.Msg{T: "ls", Agent: "node1", ID: "req-keep", Path: "."})
	ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: "e-extra", Cmd: "sleep"})
	waitUntil(t, 10*time.Second, func() bool { return execs.Load() == hubMaxRoutesPerPeer+1 && len(lsInternal) == 1 })
	firstID := <-firstExec
	lsID := <-lsInternal

	// 淘汰的是最早创建的 exec 路由，而不是 TTL 更短的 ls 请求
	agent.send(&wa.Msg{T: "ls", ID: lsID, Agent: "node1", OK: true})
	if m := ctrl.nextNonAgents(3 * time.Second); m == nil || m.T != "ls" || m.ID != "req-keep" {
		t.Fatalf("new req route was evicted before old stream routes: %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "req-keep") })
	// e-0 最老，已被淘汰，其回包应被丢弃
	agent.send(&wa.Msg{T: "exit", ID: firstID, Agent: "node1"})
	ctrl.expectQuiet(150 * time.Millisecond)
	if n := routeCountForPeers(env); n > hubMaxRoutesPerPeer {
		t.Fatalf("route count %d exceeds cap", n)
	}
}

// M3：终态消息释放流路由。
func TestExecTerminalReleasesRoute(t *testing.T) {
	env := newTestHub(t)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			send(&wa.Msg{T: "out", ID: m.ID, Agent: "node1", D: "ok"})
			send(&wa.Msg{T: "exit", ID: m.ID, Agent: "node1", Code: 0})
		}
	})
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: "e-1", Cmd: "x"})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "out" || m.ID != "e-1" {
		t.Fatalf("missing out: %+v", m)
	}
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "exit" || m.ID != "e-1" {
		t.Fatalf("missing exit: %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "e-1") && routeCountForPeers(env) == 0 })
}

// 单个长连接超过 4096 个未终结流式请求时淘汰最旧路由而不是永久拒绝新请求。
func TestStreamQuotaEvictsOldest(t *testing.T) {
	env := newTestHub(t)
	var execs atomic.Int32
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "exec":
			execs.Add(1)
		case "ls":
			send(&wa.Msg{T: "ls", ID: m.ID, Agent: "node1", OK: true})
		}
	})
	ctrl := connectCtrl(t, env)
	const total = hubMaxRoutesPerPeer + 150
	for i := 0; i < total; i++ {
		ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: fmt.Sprintf("e-%d", i), Cmd: "sleep"})
	}
	ctrl.send(&wa.Msg{T: "ls", Agent: "node1", ID: "q-ok", Path: "."})

	m := ctrl.nextNonAgents(10 * time.Second)
	if m == nil || m.T != "ls" || m.ID != "q-ok" {
		t.Fatalf("long-lived controller got %+v instead of ls reply", m)
	}
	if got := execs.Load(); got != total {
		t.Fatalf("agent received %d/%d execs", got, total)
	}
	if n := routeCountForPeers(env); n > hubMaxRoutesPerPeer {
		t.Fatalf("route count %d exceeds per-peer cap %d", n, hubMaxRoutesPerPeer)
	}
}

// M4/M2：超长 ID / Agent 被拒绝；超长或无法绑定的 rconn Path 不转发给控制端，并通知节点关闭子连接。
func TestRouteLengthLimits(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
		if m.T == "pf" && m.Cmd == "rlisten" {
			send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "rconn", Path: strings.Repeat("z", hubMaxChildIDLen+10)})
		}
	})
	ctrl := connectCtrl(t, env)
	longID := strings.Repeat("x", hubMaxIDLen+1)
	ctrl.send(&wa.Msg{T: "ls", Agent: "node1", ID: longID, Path: "."})
	em := ctrl.nextType("err", 2*time.Second)
	if em == nil || em.ID != longID || !strings.Contains(em.Msg, "too long") {
		t.Fatalf("expected too-long err, got %+v", em)
	}
	select {
	case m := <-agentGot:
		t.Fatalf("oversized request was forwarded to agent: %+v", m)
	case <-time.After(150 * time.Millisecond):
	}
	if routeCountForPeers(env) != 0 {
		t.Fatalf("oversized request created route entries")
	}

	// 超长 Path 的 rconn 不绑定、不转发给控制端，节点收到 pfend rst 关闭子连接
	longPath := strings.Repeat("z", hubMaxChildIDLen+10)
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-1", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := <-agentGot; m.T != "pf" || m.Cmd != "rlisten" {
		t.Fatalf("expected rlisten forwarded, got %+v", m)
	}
	select {
	case m := <-agentGot:
		if m.T != "pfend" || m.Cmd != "rst" || m.ID != longPath {
			t.Fatalf("expected pfend rst for rejected child, got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive pfend rst for oversized child")
	}
	ctrl.expectQuiet(150 * time.Millisecond)
	if n := childRouteCount(env); n != 0 {
		t.Fatalf("oversized child Path created %d child route(s)", n)
	}
	if !hasRoute(env, "node1", "listen-1") {
		t.Fatal("existing listen route was affected")
	}

	// 超长 Agent ID 同样被拒绝
	longAgent := strings.Repeat("a", hubMaxAgentLen+5)
	longGot := make(chan *wa.Msg, 4)
	connectAgent(t, env, longAgent, func(m *wa.Msg, send func(*wa.Msg)) {
		select {
		case longGot <- m:
		default:
		}
	})
	ctrl.send(&wa.Msg{T: "ls", Agent: longAgent, ID: "ok-1", Path: "."})
	if em := ctrl.nextType("err", 2*time.Second); em == nil || !strings.Contains(em.Msg, "too long") {
		t.Fatalf("oversized agent id expected too-long err, got %+v", em)
	}
	select {
	case m := <-longGot:
		t.Fatalf("request with oversized agent id was forwarded: %+v", m)
	case <-time.After(150 * time.Millisecond):
	}
}

// 节点回 err / pf open 失败时释放对应会话路由。
func TestFailedStartReleasesRoutes(t *testing.T) {
	env := newTestHub(t)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "shell_start":
			send(&wa.Msg{T: "err", ID: m.ID, Agent: "node1", Msg: "shell failed"})
		case "pf":
			if m.Cmd == "dial" || m.Cmd == "rlisten" {
				send(&wa.Msg{T: "pf", ID: m.ID, Agent: "node1", Cmd: "open", OK: false, Msg: "no route"})
			}
		case "vnc":
			if m.Cmd == "start" {
				send(&wa.Msg{T: "err", ID: m.ID, Agent: "node1", Msg: "no desktop"})
			}
		}
	})
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-fail"})
	if m := ctrl.nextType("err", 2*time.Second); m == nil || m.ID != "sh-fail" {
		t.Fatalf("expected shell err, got %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "sh-fail") })

	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "pf-fail", Cmd: "dial", Path: "127.0.0.1:1"})
	if m := ctrl.nextType("pf", 2*time.Second); m == nil || m.OK || m.Cmd != "open" {
		t.Fatalf("expected pf open failure, got %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "pf-fail") })

	ctrl.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "vnc-fail", Cmd: "start"})
	if m := ctrl.nextType("err", 2*time.Second); m == nil || m.ID != "vnc-fail" {
		t.Fatalf("expected vnc err, got %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "vnc-fail") })
}

// 同控制端复用 clientID 做不同类型操作被拒；pf rlisten 不能把非 PF 路由标记为反向监听。
func TestRlistenReuseNonPFRouteRejected(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
	})
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "x"})
	select {
	case m := <-agentGot:
		if m.T != "shell_start" {
			t.Fatalf("expected shell_start, got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive shell_start")
	}
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "x", Cmd: "rlisten", Path: "127.0.0.1:0"})
	if m := ctrl.nextType("err", 2*time.Second); m == nil || m.ID != "x" || !strings.Contains(m.Msg, "already in use") {
		t.Fatalf("rlisten on non-PF route expected conflict err, got %+v", m)
	}
	select {
	case m := <-agentGot:
		t.Fatalf("conflicting rlisten was forwarded to agent: %+v", m)
	case <-time.After(150 * time.Millisecond):
	}
	if !hasRoute(env, "node1", "x") {
		t.Fatal("original shell route was disturbed")
	}
}

// 同一控制端发起新的 VNC start 会释放旧的 VNC 路由，旧会话 ID 的 stop 不再到达节点，
// 旧版无 ID vin 始终解析到当前唯一会话。
func TestVncStartReleasesPeerOldSession(t *testing.T) {
	env := newTestHub(t)
	startCh := make(chan string, 4)
	vinCh := make(chan string, 4)
	stopCh := make(chan string, 4)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch {
		case m.T == "vnc" && m.Cmd == "start":
			startCh <- m.ID
		case m.T == "vnc" && m.Cmd == "stop":
			stopCh <- m.ID
		case m.T == "vin":
			vinCh <- m.ID
		}
	})
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "v1", Cmd: "start"})
	v1Internal := awaitString(t, startCh, "vnc start v1")
	waitUntil(t, 2*time.Second, func() bool { return hasRoute(env, "node1", "v1") })
	ctrl.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "v2", Cmd: "start"})
	v2Internal := awaitString(t, startCh, "vnc start v2")
	if v1Internal == v2Internal {
		t.Fatal("distinct vnc starts must get distinct internal ids")
	}
	waitUntil(t, 2*time.Second, func() bool { return hasRoute(env, "node1", "v2") && !hasRoute(env, "node1", "v1") })

	// 旧 viewer 的 stop 被 hub 拒绝，不会误停新会话
	ctrl.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "v1", Cmd: "stop"})
	if m := ctrl.nextType("err", 2*time.Second); m == nil || m.ID != "v1" {
		t.Fatalf("stale vnc stop expected err, got %+v", m)
	}
	select {
	case id := <-stopCh:
		t.Fatalf("stale vnc stop reached agent: %q", id)
	case <-time.After(150 * time.Millisecond):
	}

	// 旧版无 ID vin 仍能唯一解析到新会话
	ctrl.send(&wa.Msg{T: "vin", Agent: "node1", D: "{}"})
	select {
	case id := <-vinCh:
		if id != v2Internal {
			t.Fatalf("legacy vin resolved to %q, want current session %q", id, v2Internal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("legacy vin was not delivered")
	}
	// 当前会话的 stop 正常送达
	ctrl.send(&wa.Msg{T: "vnc", Agent: "node1", ID: "v2", Cmd: "stop"})
	select {
	case id := <-stopCh:
		if id != v2Internal {
			t.Fatalf("current vnc stop id %q, want %q", id, v2Internal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("current vnc stop was not delivered")
	}
}

// rconn 的 rconn owner.send 失败（属主连接已关闭）时：删除已绑定的子路由并向节点发 rst；
// 空 Path 的 rconn 也向节点发送 reset。
func TestPFRconnOwnerSendFailureCleansChild(t *testing.T) {
	env := newTestHub(t)
	ag := &peer{id: "node1", role: "agent", out: make(chan []byte, 8), done: make(chan struct{})}
	dead := &peer{keyLabel: "dead", role: "ctrl", out: make(chan []byte, 8), done: make(chan struct{})}
	dead.closed.Store(true)
	env.h.mu.Lock()
	env.h.ensureRoutesLocked()
	parent := env.h.addRouteLocked(dead, "node1", "listen-x", kindPF, true)
	parentInternal := parent.internalID
	env.h.mu.Unlock()

	env.h.handlePFRconn(ag, &wa.Msg{T: "pf", Cmd: "rconn", ID: parentInternal, Path: "child-1"})
	if n := childRouteCount(env); n != 0 {
		t.Fatalf("failed rconn delivery left %d child route(s)", n)
	}
	expectReset := func(wantID string) {
		t.Helper()
		select {
		case b := <-ag.out:
			m, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reset: %v", err)
			}
			if m.T != "pfend" || m.Cmd != "rst" || m.ID != wantID {
				t.Fatalf("expected pfend rst id=%q, got %+v", wantID, m)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("agent did not receive pfend rst id=%q", wantID)
		}
	}
	expectReset("child-1")

	env.h.handlePFRconn(ag, &wa.Msg{T: "pf", Cmd: "rconn", ID: parentInternal, Path: ""})
	expectReset("")
}

func awaitString(t *testing.T, ch <-chan string, what string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}
}

// ctrl-ro 必须按 fail-closed 白名单拦截所有变更/隧道/看屏消息，且完全不转发给节点；
// 只读请求（ls、clip get）仍正常转发。
func TestReadOnlyControllerDeniedMutatingMessages(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 32)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
	})
	ro := connectCtrlRO(t, env)
	blocked := []*wa.Msg{
		{T: "exec", Cmd: "whoami"},
		{T: "exec_async", Cmd: "whoami"},
		{T: "shell_start"},
		{T: "sin", D: "whoami"},
		{T: "shell_stop"},
		{T: "put", Path: "x"},
		{T: "tarput"},
		{T: "fchunk", D: "AA=="},
		{T: "fend"},
		{T: "pf", Cmd: "dial", Path: "127.0.0.1:445"},
		{T: "pf", Cmd: "rlisten", Path: "127.0.0.1:0"},
		{T: "pf", Cmd: "rstop"},
		{T: "pf", Cmd: "ack"},
		{T: "pfdata", D: "AA=="},
		{T: "pfend", Cmd: "rst"},
		{T: "vnc", Cmd: "start"},
		{T: "vnc", Cmd: "stop"},
		{T: "vnc", Cmd: "refresh"},
		{T: "vin", D: "{}"},
		{T: "screenshot"},
		{T: "kill"},
		{T: "job_kill"},
		{T: "clip", D: "set", Cmd: "evil"}, // D 才是操作类型，Cmd 是文本
		{T: "clip", D: "set"},
		{T: "p2p", Cmd: "init", Msg: "put"},
		{T: "p2p", Cmd: "file", Msg: "put"},
		{T: "update_stage"},
		{T: "update_apply"},
		{T: "elevate"},
		{T: "bye"},
		{T: "addkey", Msg: "label"},
		{T: "revoke", Msg: "label"},
		{T: "unknown-future-type", Cmd: "anything"},
	}
	for i, base := range blocked {
		m := *base
		m.Agent = "node1"
		m.ID = fmt.Sprintf("ro-%d-%s", i, base.T)
		ro.send(&m)
		got := ro.nextType("err", 2*time.Second)
		if got == nil || got.ID != m.ID || !strings.Contains(got.Msg, "read-only") {
			t.Fatalf("ctrl-ro %s %q expected read-only err, got %+v", m.T, m.Cmd, got)
		}
	}
	select {
	case m := <-agentGot:
		t.Fatalf("ctrl-ro mutating message was forwarded to agent: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}

	// 允许的只读操作仍应转发给节点
	ro.send(&wa.Msg{T: "ls", Agent: "node1", ID: "ro-ls", Path: "."})
	ro.send(&wa.Msg{T: "clip", Agent: "node1", ID: "ro-clip", D: "get"})
	gotTypes := map[string]*wa.Msg{}
	for len(gotTypes) < 2 {
		select {
		case m := <-agentGot:
			gotTypes[m.T] = m
		case <-time.After(2 * time.Second):
			t.Fatalf("allowed read-only messages were not forwarded: got %v", gotTypes)
		}
	}
	if gotTypes["clip"] == nil || gotTypes["clip"].D != "get" {
		t.Fatalf("clip get not forwarded correctly: %+v", gotTypes["clip"])
	}
	if m := gotTypes["ls"]; m == nil || m.Path != "." {
		t.Fatalf("ls not forwarded correctly: %+v", m)
	}
}

// 父 PF 路由被显式 rstop 或控制端断线级联删除时，hub 必须通知节点关闭已接受的子连接。
func TestPFCascadeRemovesNotifyAgent(t *testing.T) {
	env := newTestHub(t)
	events := make(chan string, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "pf":
			switch m.Cmd {
			case "rlisten":
				// Path 用监听 ID，便于断言；节点回发子连接 rconn
				send(&wa.Msg{T: "pf", Agent: "node1", ID: m.ID, Cmd: "rconn", Path: "child-" + m.Path})
			case "rstop":
				events <- "rstop:" + m.ID
			}
		case "pfend":
			if m.Cmd == "rst" {
				events <- "rst:" + m.ID
			}
		}
	})
	waitTwo := func(what, wantPrefix, wantChild string) {
		t.Helper()
		seen := map[string]bool{}
		for i := 0; i < 2; i++ {
			select {
			case ev := <-events:
				seen[ev] = true
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: timed out, got %v", what, seen)
			}
		}
		if !seen[wantChild] {
			t.Fatalf("%s: missing %s, got %v", what, wantChild, seen)
		}
		foundRstop := false
		for ev := range seen {
			if strings.HasPrefix(ev, "rstop:") && len(ev) > len("rstop:") {
				foundRstop = true
			}
		}
		if !foundRstop {
			t.Fatalf("%s: missing parent %s notification, got %v", what, wantPrefix, seen)
		}
		select {
		case ev := <-events:
			t.Fatalf("%s: unexpected extra notification %q", what, ev)
		case <-time.After(100 * time.Millisecond):
		}
	}
	ctrl := connectCtrl(t, env)

	// 场景 1：显式 pf rstop 级联删除父路由及其已登记子连接
	// （rstop 已由控制端转发给节点，不再重复入队；子连接必须收到复位）
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-a", Cmd: "rlisten", Path: "a"})
	waitUntil(t, 2*time.Second, func() bool { return childRouteCount(env) == 1 })
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-a", Cmd: "rstop"})
	waitTwo("rstop cascade", "rstop", "rst:child-a")
	waitUntil(t, 2*time.Second, func() bool {
		return childRouteCount(env) == 0 && !hasRoute(env, "node1", "listen-a")
	})

	// 场景 2：控制端断开级联删除其 pf 路由，监听与子连接都必须通知节点关闭
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-b", Cmd: "rlisten", Path: "b"})
	waitUntil(t, 2*time.Second, func() bool { return childRouteCount(env) == 1 })
	_ = ctrl.conn.Close()
	waitTwo("disconnect cascade", "rstop", "rst:child-b")
	waitUntil(t, 2*time.Second, func() bool { return childRouteCount(env) == 0 })
}

// 父反向监听路由因 TTL 过期被 sweep 隐式清理时，也会通知节点停止监听并复位子连接。
func TestPFListenTTLExpiryNotifiesAgent(t *testing.T) {
	var clock atomic.Int64
	base := time.Now()
	clock.Store(base.UnixNano())
	env := newTestHubWithClock(t, func() time.Time { return time.Unix(0, clock.Load()) })
	events := make(chan string, 8)
	listenSeen := make(chan string, 1)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "pf":
			switch m.Cmd {
			case "rlisten":
				listenSeen <- m.ID
				send(&wa.Msg{T: "pf", Agent: "node1", ID: m.ID, Cmd: "rconn", Path: "child-ttl"})
			case "rstop":
				events <- "rstop:" + m.ID
			}
		case "pfend":
			if m.Cmd == "rst" {
				events <- "rst:" + m.ID
			}
		}
	})
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "pf", Agent: "node1", ID: "listen-ttl", Cmd: "rlisten", Path: "ttl"})
	internal := awaitString(t, listenSeen, "rlisten internal id")
	waitUntil(t, 2*time.Second, func() bool { return childRouteCount(env) == 1 })

	clock.Store(base.Add(hubStreamTTL + time.Minute).UnixNano())
	env.h.sweepRoutes()

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case ev := <-events:
			seen[ev] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("TTL expiry: timed out, got %v", seen)
		}
	}
	if !seen["rstop:"+internal] || !seen["rst:child-ttl"] {
		t.Fatalf("TTL expiry notifications = %v, want rstop:%s and rst:child-ttl", seen, internal)
	}
	waitUntil(t, 2*time.Second, func() bool {
		return childRouteCount(env) == 0 && !hasRoute(env, "node1", "listen-ttl")
	})
}

// 大规模级联（父监听 + 2600 子连接）必须分批发送通知，不能一次性打满节点 out 队列
// 触发慢消费者断开节点；所有通知最终都能送达。
func TestPFNotifyBatchDoesNotDisconnectAgent(t *testing.T) {
	env := newTestHub(t)
	const nChildren = 2600
	ag := &peer{id: "node1", role: "agent", out: make(chan []byte, 2048), done: make(chan struct{})}
	cp := &peer{role: "ctrl", out: make(chan []byte, 8), done: make(chan struct{})}
	env.h.mu.Lock()
	env.h.ensureRoutesLocked()
	env.h.agents["node1"] = ag
	parent := env.h.addRouteLocked(cp, "node1", "listen-bulk", kindPF, true)
	for i := 0; i < nChildren; i++ {
		if _, err := env.h.bindChildRouteLocked(parent, fmt.Sprintf("child-%04d", i)); err != nil {
			env.h.mu.Unlock()
			t.Fatalf("bind child %d: %v", i, err)
		}
	}
	env.h.mu.Unlock()

	got := make(chan int, 1)
	go func() {
		count := 0
		deadline := time.After(8 * time.Second)
		for count < nChildren+1 {
			select {
			case <-ag.out:
				count++
			case <-deadline:
				got <- count
				return
			}
		}
		got <- count
	}()
	env.h.drop(cp)
	select {
	case n := <-got:
		if n != nChildren+1 {
			t.Fatalf("received %d pf notifications, want %d", n, nChildren+1)
		}
	case <-time.After(9 * time.Second):
		t.Fatal("timed out waiting for pf notification batch drain")
	}
	if ag.closed.Load() {
		t.Fatal("bulk pf cascade notifications triggered slow-consumer close on agent")
	}
	waitUntil(t, 2*time.Second, func() bool { return !env.h.hasPfResets.Load() })
}

// forwardCtrlMsg 发送失败时不能留下复用路由的副作用：
// 已复用的 ls 路由不能被悄悄升级为 pf/rlisten，旧的 VNC 路由也不能在新 start 失败时被删掉。
func TestForwardSendFailureKeepsReusedRouteSideEffects(t *testing.T) {
	env := newTestHub(t)
	connectCtrl(t, env)
	env.h.mu.Lock()
	var cp *peer
	for p := range env.h.ctrls {
		cp = p
	}
	env.h.mu.Unlock()
	if cp == nil {
		t.Fatal("no ctrl peer")
	}

	// 1) 复用 kindReq 路由发 pf rlisten：发送失败后保持 kindReq 且 pfListen=false
	ag := &peer{id: "node1", role: "agent", out: make(chan []byte, 8), done: make(chan struct{})}
	env.h.mu.Lock()
	env.h.agents["node1"] = ag
	env.h.mu.Unlock()
	if err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "ls", Agent: "node1", ID: "r1", Path: "."}); err != nil {
		t.Fatalf("ls forward: %v", err)
	}
	ag.closed.Store(true)
	if err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "pf", Agent: "node1", ID: "r1", Cmd: "rlisten", Path: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "agent send failed") {
		t.Fatalf("expected send failure, got %v", err)
	}
	env.h.mu.Lock()
	internal := env.h.clientIndex[routeKey{agent: "node1", id: "r1"}]
	e := env.h.routes[routeKey{agent: "node1", id: internal}]
	var kind routeKind
	var pfListen bool
	if e != nil {
		kind, pfListen = e.kind, e.pfListen
	}
	env.h.mu.Unlock()
	if e == nil || kind != kindReq || pfListen {
		t.Fatalf("failed rlisten mutated reused route: kind=%v pfListen=%v", kind, pfListen)
	}

	// 2) 已有 VNC v1 时新 start v2 发送失败：v1 必须保留，v2 不残留
	ag2 := &peer{id: "node2", role: "agent", out: make(chan []byte, 8), done: make(chan struct{})}
	env.h.mu.Lock()
	env.h.agents["node2"] = ag2
	env.h.mu.Unlock()
	if err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "vnc", Agent: "node2", ID: "v1", Cmd: "start"}); err != nil {
		t.Fatalf("vnc v1 forward: %v", err)
	}
	ag2.closed.Store(true)
	if err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "vnc", Agent: "node2", ID: "v2", Cmd: "start"}); err == nil || !strings.Contains(err.Error(), "agent send failed") {
		t.Fatalf("expected vnc v2 send failure, got %v", err)
	}
	if !hasRoute(env, "node2", "v1") || hasRoute(env, "node2", "v2") {
		t.Fatalf("failed vnc start dropped old route or kept new: v1=%v v2=%v", hasRoute(env, "node2", "v1"), hasRoute(env, "node2", "v2"))
	}
}

// 复用 kindReq 路由升级为 pf rlisten 必须在投递前生效：节点在发送方返回前就回
// pf open 失败时，finishAgentMsg 必须按 kindPF 立即释放路由，不能留下幽灵监听路由。
func TestReusedRouteUpgradeVisibleBeforeFastFailureReply(t *testing.T) {
	env := newTestHub(t)
	connectCtrl(t, env)
	env.h.mu.Lock()
	var cp *peer
	for p := range env.h.ctrls {
		cp = p
	}
	ag := &peer{id: "node1", role: "agent", out: make(chan []byte, 8), done: make(chan struct{})}
	env.h.agents["node1"] = ag
	env.h.mu.Unlock()
	if cp == nil {
		t.Fatal("no ctrl peer")
	}
	if err := env.h.forwardCtrlMsg(cp, &wa.Msg{T: "ls", Agent: "node1", ID: "r1", Path: "."}); err != nil {
		t.Fatalf("ls forward: %v", err)
	}
	env.h.mu.Lock()
	c, err := env.h.claimLocked(cp, &wa.Msg{T: "pf", Agent: "node1", ID: "r1", Cmd: "rlisten", Path: "127.0.0.1:0"}, "r1")
	if err != nil || c == nil {
		env.h.mu.Unlock()
		t.Fatalf("claim rlisten: %v", err)
	}
	kind, pfListen := c.entry.kind, c.entry.pfListen
	wid := c.entry.wireID()
	env.h.mu.Unlock()
	if kind != kindPF || !pfListen {
		t.Fatalf("upgraded route not visible before send: kind=%v pfListen=%v", kind, pfListen)
	}
	// 节点在发送方任何后续提交之前就回了失败
	env.h.finishAgentMsg(c.entry, &wa.Msg{T: "pf", ID: wid, Cmd: "open", OK: false, Msg: "listen fail"})
	if hasRoute(env, "node1", "r1") {
		t.Fatal("fast pf open failure on reused route left a ghost route behind")
	}
}

// L1：节点端发送 shell_exit 只能释放 kindShell 路由，不能删除 exec/pf/vnc 等其他路由。
func TestShellExitCannotReleaseOtherKindRoutes(t *testing.T) {
	env := newTestHub(t)
	execSeen := make(chan string, 1)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			execSeen <- m.ID
		}
	})
	ctrl := connectCtrl(t, env)

	ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: "e-1", Cmd: "x"})
	var internal string
	select {
	case internal = <-execSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive exec")
	}
	waitUntil(t, 2*time.Second, func() bool { return hasRoute(env, "node1", "e-1") })

	agent.send(&wa.Msg{T: "shell_exit", ID: internal, Agent: "node1"})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "shell_exit" || m.ID != "e-1" {
		t.Fatalf("ctrl did not receive shell_exit: %+v", m)
	}
	if !hasRoute(env, "node1", "e-1") {
		t.Fatal("shell_exit released an exec route")
	}
	agent.send(&wa.Msg{T: "exit", ID: internal, Agent: "node1", Code: 0})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "exit" || m.ID != "e-1" {
		t.Fatalf("exec route was broken after spoofed shell_exit: %+v", m)
	}
	waitUntil(t, 2*time.Second, func() bool { return !hasRoute(env, "node1", "e-1") })
}

// 重复 clientID：旧路由仍存活时另一控制端复用被拒；同步等待 A 的请求到达节点。
func TestDuplicateRequestIDRejected(t *testing.T) {
	env := newTestHub(t)
	var agentGot atomic.Int32
	seen := make(chan string, 1)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			agentGot.Add(1)
			select {
			case seen <- m.ID:
			default:
			}
			send(&wa.Msg{T: "out", ID: m.ID, Agent: "node1", D: m.D})
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "exec", Agent: "node1", ID: "dup-1", Cmd: "x", D: "from-A"})
	select {
	case id := <-seen:
		if id == "" || id == "dup-1" {
			t.Fatalf("agent saw unisolated id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive ctrlA request")
	}
	ctrlB.send(&wa.Msg{T: "exec", Agent: "node1", ID: "dup-1", Cmd: "x", D: "from-B"})

	em := ctrlB.nextType("err", 2*time.Second)
	if em == nil || em.ID != "dup-1" {
		t.Fatalf("ctrlB expected duplicate-id err, got %+v", em)
	}
	ma := ctrlA.nextNonAgents(2 * time.Second)
	if ma == nil || ma.T != "out" || ma.ID != "dup-1" || ma.D != "from-A" {
		t.Fatalf("ctrlA expected its own reply, got %+v", ma)
	}
	ctrlB.expectQuiet(150 * time.Millisecond)
	if n := agentGot.Load(); n != 1 {
		t.Fatalf("duplicate request must not reach agent; agent got %d execs", n)
	}
}

func TestCtrlDisconnectDropsRoutes(t *testing.T) {
	env := newTestHub(t)
	seen := make(chan string, 1)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "shell_start" {
			seen <- m.ID
		}
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-a"})
	var internal string
	select {
	case internal = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive shell_start")
	}
	_ = ctrlA.conn.Close()
	waitUntil(t, 2*time.Second, func() bool { return routeCountForPeers(env) == 0 && !hasRoute(env, "node1", "sh-a") })

	agent.send(&wa.Msg{T: "sout", ID: internal, Agent: "node1", D: "leak?"})
	ctrlB.expectQuiet(150 * time.Millisecond)
	assertCtrlAlive(t, ctrlB)
}

// 慢消费者（不读数据的控制端）队列打满后被断开并清理路由，其他控制端不受影响。
func TestSlowConsumerDisconnectedRoutesCleaned(t *testing.T) {
	env := newTestHub(t)
	payload := strings.Repeat("x", 4096)
	const flood = 5000
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "exec":
			for i := 0; i < flood; i++ {
				send(&wa.Msg{T: "out", ID: m.ID, Agent: "node1", D: payload})
			}
		case "ls":
			send(&wa.Msg{T: "ls", ID: m.ID, Agent: "node1", OK: true})
		}
	})
	ctrlB := connectCtrl(t, env)
	ctrlA := dialClientMode(t, env.srv.URL, "ctrl", env.ctrlKey, false)
	ctrlA.send(&wa.Msg{T: "ctrl"})
	waitUntil(t, 2*time.Second, func() bool {
		env.h.mu.Lock()
		defer env.h.mu.Unlock()
		return len(env.h.ctrls) == 2
	})
	ctrlA.send(&wa.Msg{T: "exec", Agent: "node1", ID: "slow-1", Cmd: "x"})
	waitUntil(t, 10*time.Second, func() bool {
		env.h.mu.Lock()
		nCtrl := len(env.h.ctrls)
		env.h.mu.Unlock()
		return nCtrl == 1 && !hasRoute(env, "node1", "slow-1")
	})
	ctrlB.send(&wa.Msg{T: "ls", Agent: "node1", ID: "b-ok", Path: "."})
	if m := ctrlB.nextNonAgents(5 * time.Second); m == nil || m.T != "ls" || m.ID != "b-ok" {
		t.Fatalf("ctrlB affected by ctrlA slow-consumer disconnect: %+v", m)
	}
	assertCtrlAlive(t, ctrlB)
}

// 双控制端并发接收分块大文件流，消息交错但零串流、零断线。
func TestConcurrentLargeTransfersNoCrosstalk(t *testing.T) {
	env := newTestHub(t)
	const chunks = 256
	payload := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("D", 4096)))
	var pending atomic.Int32
	startAll := make(chan struct{})
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T != "get" {
			return
		}
		id := m.ID
		if pending.Add(1) == 2 {
			close(startAll)
		}
		go func() {
			send(&wa.Msg{T: "fbegin", ID: id, Agent: "node1", Size: chunks * 4096, OK: true})
			<-startAll
			for i := 0; i < chunks; i++ {
				if i%2 == 0 {
					time.Sleep(time.Millisecond)
				}
				send(&wa.Msg{T: "fchunk", ID: id, Agent: "node1", D: payload})
			}
			send(&wa.Msg{T: "fend", ID: id, Agent: "node1", OK: true, Size: chunks * 4096})
		}()
	})
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	go ctrlA.send(&wa.Msg{T: "get", Agent: "node1", ID: "get-a", Path: "a.bin"})
	ctrlB.send(&wa.Msg{T: "get", Agent: "node1", ID: "get-b", Path: "b.bin"})

	for name, c := range map[string]struct {
		cl *wsClient
		id string
	}{"A": {ctrlA, "get-a"}, "B": {ctrlB, "get-b"}} {
		cnt := 0
		for cnt < chunks+2 {
			m := c.cl.nextNonAgents(10 * time.Second)
			if m == nil {
				t.Fatalf("ctrl%s stream stalled at %d/%d messages", name, cnt, chunks+2)
			}
			if m.ID != c.id {
				t.Fatalf("ctrl%s received foreign message %q id=%q", name, m.T, m.ID)
			}
			cnt++
		}
		c.cl.expectQuiet(150 * time.Millisecond)
	}
	assertCtrlAlive(t, ctrlA)
	assertCtrlAlive(t, ctrlB)
}

// 时钟注入必须在 server 启动前完成；请求/流 TTL 与 sweep 清理。
func TestRouteTTLAndSweep(t *testing.T) {
	var clock atomic.Int64
	base := time.Now()
	clock.Store(base.UnixNano())
	env := newTestHubWithClock(t, func() time.Time { return time.Unix(0, clock.Load()) })

	reqSeen := make(chan string, 1)
	shSeen := make(chan string, 1)
	agent := connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		switch m.T {
		case "elevate":
			reqSeen <- m.ID
		case "shell_start":
			shSeen <- m.ID
			send(&wa.Msg{T: "sout", ID: m.ID, Agent: "node1", D: "ok"})
		}
	})
	ctrlA := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "elevate", Agent: "node1", ID: "r1"})
	var reqInternal string
	select {
	case reqInternal = <-reqSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive elevate")
	}
	ctrlA.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-1"})
	var shInternal string
	select {
	case shInternal = <-shSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive shell_start")
	}
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "sout" || m.ID != "sh-1" {
		t.Fatalf("no sout reply: %+v", m)
	}

	env.h.mu.Lock()
	nRoutes := len(env.h.routes)
	nClient := len(env.h.clientIndex)
	env.h.mu.Unlock()
	if nRoutes != 2 || nClient != 2 {
		t.Fatalf("expected 2 routes + 2 client index entries, got %d + %d", nRoutes, nClient)
	}

	// 超过普通请求 TTL：请求路由失效，节点迟到回包被丢弃；流路由仍存活
	clock.Store(base.Add(hubReqTTL + time.Second).UnixNano())
	agent.send(&wa.Msg{T: "msg", ID: reqInternal, Agent: "node1", Msg: "late"})
	ctrlA.expectQuiet(150 * time.Millisecond)
	agent.send(&wa.Msg{T: "sout", ID: shInternal, Agent: "node1", D: "still"})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "sout" || m.ID != "sh-1" || m.D != "still" {
		t.Fatalf("stream route expired too early: %+v", m)
	}

	// 超过流 TTL 后 sweep 清空全部路由与索引，计数回到 0
	clock.Store(base.Add(hubReqTTL + hubStreamTTL + time.Minute).UnixNano())
	env.h.sweepRoutes()
	env.h.mu.Lock()
	nRoutes, nClient, nChildIdx, nChildren, total := len(env.h.routes), len(env.h.clientIndex), len(env.h.childAgentIndex), len(env.h.children), 0
	for _, n := range env.h.routeCount {
		total += n
	}
	env.h.mu.Unlock()
	if nRoutes != 0 || nClient != 0 || nChildIdx != 0 || nChildren != 0 || total != 0 {
		t.Fatalf("routes not swept: routes=%d client=%d childIdx=%d children=%d count=%d", nRoutes, nClient, nChildIdx, nChildren, total)
	}
}

func TestAgentsListStillBroadcast(t *testing.T) {
	env := newTestHub(t)
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)
	connectAgent(t, env, "node1", nil)
	for name, c := range map[string]*wsClient{"A": ctrlA, "B": ctrlB} {
		m := c.nextType("agents", 2*time.Second)
		if m == nil || len(m.List) == 0 || m.List[0].ID != "node1" {
			t.Fatalf("ctrl%s did not receive agents broadcast: %+v", name, m)
		}
	}
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}
