package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	wa "github.com/carbon-wolf/lykos/common"
)

const (
	exitOK      = 0
	exitFailed  = 1
	exitUsage   = 2
	exitTimeout = 3
	exitNoAgent = 4
	exitDenied  = 5
)

const jsonSchemaVersion = "lyko.v1"

// console 是 REPL 的输出目标（raw 模式下由行编辑器接管，支持重绘）；一次性命令用 os.Stdout。
var console io.Writer = os.Stdout

var (
	errConnClosed = errors.New("connection closed")
	errTimeout    = errors.New("timeout")
)

type routeEnt struct {
	ch   chan wa.Msg
	refs int
	last time.Time
}

type ctl struct {
	conn          *websocket.Conn
	enc           *wa.Session
	mu            sync.Mutex
	msgCh         chan wa.Msg
	agCh          chan wa.Msg
	doneCh        chan struct{}
	doneOnce      sync.Once
	routeMu       sync.Mutex
	routes        map[string]*routeEnt
	agMu          sync.Mutex
	agents        []wa.AgentInfo
	cur           string
	paths         map[string]string
	files         map[string]*os.File
	seq           int64
	tag           string
	localP2PCands []wa.P2PCand
	linkPool      *fastPool
	poolOnce      sync.Once
}

func (c *ctl) send(m *wa.Msg) {
	b := wa.EncodeMsg(m)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.enc != nil {
		b = c.enc.Seal(b)
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = c.conn.WriteMessage(websocket.BinaryMessage, b)
}

func (c *ctl) nextID(prefix string) string {
	n := atomic.AddInt64(&c.seq, 1)
	return fmt.Sprintf("%s-%s-%d", prefix, c.tag, n)
}

func dial(urls, ips []string, user, pass, tokKey string) (*ctl, error) {
	mk := func(ip string) *websocket.Dialer {
		d := &websocket.Dialer{
			HandshakeTimeout: 12 * time.Second,
			TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		}
		if ip != "" {
			d.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = "443"
				}
				nd := &net.Dialer{Timeout: 8 * time.Second}
				return nd.DialContext(ctx, network, net.JoinHostPort(ip, port))
			}
		}
		return d
	}
	priv, pub, kerr := wa.GenerateKeyPair()
	if kerr != nil {
		return nil, kerr
	}
	hdr := func() http.Header {
		h := http.Header{}
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		if tokKey != "" {
			h.Set("X-CT-Token", wa.MakeToken(tokKey))
		}
		h.Set("X-CT-Role", "ctrl")
		h.Set("X-CT-Pub", base64.StdEncoding.EncodeToString(pub))
		return h
	}
	var conn *websocket.Conn
	var lastErr error
	for _, u := range urls {
		for _, ip := range ips {
			if cc, _, err := mk(ip).Dial(u, hdr()); err == nil {
				conn = cc
				break
			} else {
				lastErr = err
			}
		}
		if conn != nil {
			break
		}
		if cc, _, err := mk("").Dial(u, hdr()); err == nil {
			conn = cc
			break
		} else {
			lastErr = err
		}
	}
	if conn == nil {
		if lastErr == nil {
			lastErr = errors.New("no endpoint")
		}
		return nil, lastErr
	}
	var tagB [2]byte
	_, _ = rand.Read(tagB[:])
	c := &ctl{
		conn:   conn,
		msgCh:  make(chan wa.Msg, 4096),
		agCh:   make(chan wa.Msg, 128),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		paths:  map[string]string{},
		files:  map[string]*os.File{},
		tag:    hex.EncodeToString(tagB[:]),
	}
	// 信封密钥交换：读服务端 32 字节公钥帧（必须在启动读循环之前）。
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	mt, spub, err := conn.ReadMessage()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if mt != websocket.BinaryMessage || len(spub) != 32 {
		_ = conn.Close()
		return nil, errors.New("bad envelope handshake")
	}
	sess, serr := wa.NewSession(priv, spub, pub, false)
	if serr != nil {
		_ = conn.Close()
		return nil, serr
	}
	c.enc = sess
	// 心跳：每 25s ping，读超时 75s；pong 或任意数据帧都会续期。
	_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	})
	// 写锁被大 fchunk 短暂占用时 Pong/Ping 可能等锁超时：不主动杀连接，交给 75s 读超时判定真断连。
	conn.SetPingHandler(func(appData string) error {
		_ = conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second))
		return nil
	})
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for range t.C {
			_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(8*time.Second))
		}
	}()
	go func() {
		defer func() {
			c.doneOnce.Do(func() { close(c.doneCh) })
			close(c.msgCh)
		}()
		c.startRouteJanitor()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				if os.Getenv("AGCTL_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "[ctl ws read err] %v\n", err)
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
			data, oerr := sess.Open(data)
			if oerr != nil {
				if os.Getenv("AGCTL_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "[ctl sess open err] %v\n", oerr)
				}
				return
			}
			if m, derr := wa.DecodeMsg(data); derr == nil {
				c.routeMsg(*m)
			}
		}
	}()
	c.send(&wa.Msg{T: "ctrl"})
	return c, nil
}

// awaitAgents 请求并等待最新的 agent 列表（静默，不打印任何消息）。
func (c *ctl) routeMsg(m wa.Msg) {
	if m.T == "agents" {
		c.agMu.Lock()
		c.agents = m.List
		c.agMu.Unlock()
		select {
		case c.agCh <- m:
		default:
		}
		select {
		case c.msgCh <- m:
		default:
		}
		return
	}
	if m.ID != "" {
		c.routeMu.Lock()
		e := c.routes[m.ID]
		if e == nil {
			e = &routeEnt{ch: make(chan wa.Msg, 1024)}
			c.routes[m.ID] = e
		}
		e.last = time.Now()
		ch := e.ch
		noRefs := e.refs == 0
		c.routeMu.Unlock()

		// 有订阅者：投给专属信箱；同时短暂无订阅窗口（send 后才 subscribe）也已在本信箱缓存
		if !noRefs {
			select {
			case ch <- m:
				return
			case <-c.doneCh:
				return
			case <-time.After(5 * time.Second):
				return
			}
		}
		// 无订阅者（如 REPL 交互 exec/shell）：缓存到信箱供可能到来的 waitMsg 使用，并同步一份给 c.msgCh
		select {
		case ch <- m:
		default:
		}
		select {
		case c.msgCh <- m:
		default:
		}
		return
	}
	select {
	case c.msgCh <- m:
	default:
	}
}

func (c *ctl) startRouteJanitor() {
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-c.doneCh:
				return
			case now := <-t.C:
				c.routeMu.Lock()
				for id, e := range c.routes {
					if e.refs == 0 && now.Sub(e.last) > 30*time.Second {
						delete(c.routes, id)
					}
				}
				c.routeMu.Unlock()
			}
		}
	}()
}

func (c *ctl) subscribe(id string) chan wa.Msg {
	if id == "" {
		return c.msgCh
	}
	c.routeMu.Lock()
	e := c.routes[id]
	if e == nil {
		e = &routeEnt{ch: make(chan wa.Msg, 1024)}
		c.routes[id] = e
	}
	e.refs++
	e.last = time.Now()
	ch := e.ch
	c.routeMu.Unlock()
	return ch
}

func (c *ctl) unsubscribe(id string) {
	if id == "" {
		return
	}
	c.routeMu.Lock()
	if e := c.routes[id]; e != nil {
		e.refs--
		e.last = time.Now()
		if e.refs < 0 {
			e.refs = 0
		}
	}
	c.routeMu.Unlock()
}

func (c *ctl) awaitAgents(timeout time.Duration) []wa.AgentInfo {
	c.send(&wa.Msg{T: "list"})
	dl := time.After(timeout)
	for {
		select {
		case m := <-c.agCh:
			if m.T == "agents" {
				c.agMu.Lock()
				c.agents = m.List
				res := m.List
				c.agMu.Unlock()
				return res
			}
		case <-c.doneCh:
			return c.agentSnapshot()
		case <-dl:
			return c.agentSnapshot()
		}
	}
}

func (c *ctl) agentSnapshot() []wa.AgentInfo {
	c.agMu.Lock()
	defer c.agMu.Unlock()
	return append([]wa.AgentInfo(nil), c.agents...)
}

func (c *ctl) ids() string {
	if len(c.agents) == 0 {
		return "none"
	}
	out := make([]string, 0, len(c.agents))
	for _, a := range c.agents {
		out = append(out, a.ID)
	}
	return strings.Join(out, ", ")
}

// pickAgent 决定本次操作的目标 agent：显式指定优先，否则在仅有一台在线时自动选择。
func (c *ctl) pickAgent(want string) (string, error) {
	list := c.agentSnapshot()
	c.agents = list
	if want != "" {
		for _, a := range list {
			if a.ID == want {
				return a.ID, nil
			}
		}
		return "", fmt.Errorf("agent %q not online (online: %s)", want, c.ids())
	}
	if len(list) == 1 {
		return list[0].ID, nil
	}
	if len(list) == 0 {
		return "", errors.New("no agent online")
	}
	return "", fmt.Errorf("multiple agents online (%s); specify -a <id>", c.ids())
}

func (c *ctl) agentByID(id string) *wa.AgentInfo {
	list := c.agentSnapshot()
	for i := range list {
		if list[i].ID == id {
			a := list[i]
			return &a
		}
	}
	return nil
}

func errCode(err error) int {
	switch {
	case errors.Is(err, errTimeout):
		return exitTimeout
	case errors.Is(err, errConnClosed):
		return exitNoAgent
	default:
		return exitFailed
	}
}

// waitMsg 等待某个请求 ID 的指定类型消息，其它消息忽略；返回首个命中的消息。
func (c *ctl) waitMsg(agentID, id string, types []string, timeout time.Duration) (*wa.Msg, error) {
	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	ch := c.msgCh
	if id != "" {
		ch = c.subscribe(id)
		defer c.unsubscribe(id)
	}
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return nil, errConnClosed
			}
			if m.T == "agents" {
				continue
			}
			if id != "" && m.ID != id {
				continue
			}
			if agentID != "" && m.Agent != "" && m.Agent != agentID {
				continue
			}
			for _, t := range types {
				if m.T == t {
					mm := m
					return &mm, nil
				}
			}
		case <-c.doneCh:
			return nil, errConnClosed
		case <-dl:
			return nil, errTimeout
		}
	}
}

// ---------- 输出 ----------

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// marshalWithSchema serializes v as compact JSON and injects "schema":"lyko.v1"
// into top-level JSON objects for stable machine-readable output.
func marshalWithSchema(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) >= 2 && b[0] == '{' && !strings.Contains(string(b), `"schema":`) {
		prefix := `{"schema":"` + jsonSchemaVersion + `"`
		if b[1] == '}' {
			return []byte(prefix + "}"), nil
		}
		out := make([]byte, 0, len(prefix)+1+len(b)-1)
		out = append(out, prefix...)
		out = append(out, ',')
		out = append(out, b[1:]...)
		return out, nil
	}
	return b, nil
}

func emit(v any) {
	b, err := marshalWithSchema(v)
	if err != nil {
		fmt.Println(`{"schema":"lyko.v1","ok":false,"errorCode":"failed","error":"marshal output failed"}`)
		return
	}
	fmt.Println(string(b))
}

type errOut struct {
	OK        bool          `json:"ok"`
	Agent     string        `json:"agent,omitempty"`
	ErrorCode string        `json:"errorCode,omitempty"`
	Error     string        `json:"error"`
	Gate      *gateDecision `json:"gate,omitempty"`
}

func exitCodeToErrCode(code int) string {
	switch code {
	case exitUsage:
		return "usage"
	case exitTimeout:
		return "timeout"
	case exitNoAgent:
		return "offline"
	case exitDenied:
		return "denied"
	default:
		return "failed"
	}
}

func failOut(jsonOut bool, code int, msg, agent string) {
	failOutGate(jsonOut, code, exitCodeToErrCode(code), msg, agent, nil)
}

func failOutGate(jsonOut bool, code int, errCode, msg, agent string, gate *gateDecision) {
	if jsonOut {
		emit(errOut{OK: false, Agent: agent, ErrorCode: errCode, Error: msg, Gate: gate})
	} else {
		fmt.Fprintln(os.Stderr, "error: "+msg)
	}
	os.Exit(code)
}

type listOut struct {
	OK     bool     `json:"ok"`
	Count  int      `json:"count"`
	Agents []jAgent `json:"agents"`
}

func printAgentsTable(list []wa.AgentInfo) {
	if len(list) == 0 {
		fmt.Println("(no agent online)")
		return
	}
	fmt.Printf("%-18s %-10s %-5s %-9s %-5s %-8s %-7s %-6s %s\n", "ID", "USER", "ELEV", "INTEGRITY", "ADM", "TYPE", "ARCH", "VER", "HOST")
	for _, a := range list {
		fmt.Printf("%-18s %-10s %-5v %-9s %-5v %-8s %-7s %-6s %s\n", a.ID, a.User, a.Elevated, a.Integrity, a.AdminGroup, a.ElevationType, a.Arch, a.Ver, a.Host)
	}
}
