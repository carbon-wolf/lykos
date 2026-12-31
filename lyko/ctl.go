package main

import (
	"bytes"
	"context"
	"crypto/rand"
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

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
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
	conn        *websocket.Conn
	mu          sync.Mutex    // 保护 conn 指针与 writeBroken，禁止跨网络写持有
	writeOnce   sync.Once     // 懒初始化 writeGate（ctl 也可能是测试直接构造的字面量）
	writeGate   chan struct{} // 连接级单令牌写权（容量 1）；见 operation.go writeTracked
	writeBroken bool          // 写失败/写超时后连接已损坏：拒绝该代所有新写入（受 mu 保护）
	// writeAcquireCheck 仅测试注入：取得写权之后、复检预算/上下文/连接之前调用，
	// 用于确定性地覆盖“取得写权后取消/过期”。生产为 nil。
	writeAcquireCheck func()
	budgetClk         budgetClock // 预算时钟；nil 表示系统时钟，测试可注入假时钟
	msgCh             chan wa.Msg
	agCh              chan wa.Msg
	doneCh            chan struct{}
	doneOnce          sync.Once
	routeMu           sync.Mutex
	routes            map[string]*routeEnt
	requests          map[string]*request // 已迁移请求的活动订阅（受 routeMu 保护）
	droppedFrames     atomic.Int64        // 被跟踪请求丢弃/拒收的帧计数（迟到/来源或类型不符/满队列）
	subMaxMsgs        int                 // 测试可覆盖的订阅队列条数上限（0=默认）
	subMaxBytes       int                 // 测试可覆盖的订阅队列字节上限（0=默认）
	agMu              sync.Mutex
	agents            []wa.AgentInfo
	nodeEpoch         map[string]uint64
	nodeSequence      uint64
	targetMu          sync.RWMutex // protects cur/targetEpoch; background approvals use the epoch
	cur               string
	targetEpoch       atomic.Uint64 // increments on every real target change (use/ensureAgent/startup)
	paths             map[string]string
	files             map[string]*os.File
	seq               int64
	tag               string
	localP2PCands     []wa.P2PCand
	linkPool          *fastPool
	poolOnce          sync.Once
}

// currentAgent reads the interactive target under targetMu. Background work
// must not read the mutable c.cur directly: approval validation compares
// targetEpoch instead, while display/main-goroutine code uses this accessor.
func (c *ctl) currentAgent() string {
	if c == nil {
		return ""
	}
	c.targetMu.RLock()
	defer c.targetMu.RUnlock()
	return c.cur
}

// setCurrentAgent changes the interactive target under targetMu and advances
// targetEpoch only when the target actually changes. Switching away and back
// therefore still invalidates approvals created against the earlier target.
func (c *ctl) setCurrentAgent(id string) {
	if c == nil {
		return
	}
	c.targetMu.Lock()
	if c.cur != id {
		c.cur = id
		c.targetEpoch.Add(1)
	}
	c.targetMu.Unlock()
}

// targetEpochValue is the lock-free epoch read used by background approval
// validation; it never touches c.cur.
func (c *ctl) targetEpochValue() uint64 {
	if c == nil {
		return 0
	}
	return c.targetEpoch.Load()
}

func (c *ctl) nextID(prefix string) string {
	n := atomic.AddInt64(&c.seq, 1)
	return fmt.Sprintf("%s-%s-%d", prefix, c.tag, n)
}

func dial(urls, ips []string, user, pass, tokKey, caFile string, insecure bool) (*ctl, error) {
	for _, u := range urls {
		if err := wa.ValidateHubURL(u, insecure); err != nil {
			return nil, err
		}
	}
	tlsCfg, terr := wa.ClientTLSConfig(caFile, insecure)
	if terr != nil {
		return nil, terr
	}
	mk := func(ip string) *websocket.Dialer {
		d := &websocket.Dialer{
			HandshakeTimeout: 12 * time.Second,
			TLSClientConfig:  tlsCfg,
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
	hdr := func() http.Header {
		h := http.Header{}
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		if tokKey != "" {
			h.Set("X-CT-Token", wa.MakeToken(tokKey))
		}
		h.Set("X-CT-Role", "ctrl")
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
	// 心跳：每 25s ping，读超时 75s；pong 或任意数据帧都会续期。
	_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	})
	// 写锁被大 fchunk 短暂占用时 Pong/Ping 可能等锁超时：不主动杀连接，交给 75s 读超时判定真断连。
	conn.SetPingHandler(func(appData string) error {
		if err := conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second)); err != nil {
			c.markConnBroken(conn)
			return err
		}
		return nil
	})
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-c.doneCh:
				// The read loop (or a failed control write) ended this connection
				// generation: stop the heartbeat goroutine instead of keeping a
				// half-open TCP connection alive with ping writes (B2 audit L3).
				return
			case <-t.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(8*time.Second)); err != nil {
					c.markConnBroken(conn)
					return
				}
			}
		}
	}()
	go func() {
		defer func() {
			c.doneOnce.Do(func() { close(c.doneCh) })
			// Close the underlying socket when the read loop exits (read error,
			// 75s read timeout, close frame or broken generation) so no half-open
			// connection or blocked writer outlives the ctl generation (B2 audit L3).
			// markConnBroken already closes it; Close is idempotent.
			_ = conn.Close()
			close(c.msgCh)
		}()
		c.startRouteJanitor()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				if os.Getenv("AGCTL_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "[ctl ws read err] %s\n", RedactForOutput(err.Error()))
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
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
		c.setAgents(m.List)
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
		// 已迁移请求：只投递给发送前登记的同一订阅对象；ID/允许类型/来源由
		// request.deliver 核对，agents 一类广播永远不会进入请求终态判定。
		c.routeMu.Lock()
		var req *request
		if c.requests != nil {
			req = c.requests[m.ID]
		}
		c.routeMu.Unlock()
		if req != nil {
			if !req.deliver(m) {
				c.noteDroppedFrame()
			}
			return
		}
		if isTrackedRequestID(m.ID) {
			// 已迁移请求的迟到/无订阅帧：只计数丢弃，不惰性创建路由、不复活
			// 订阅、不镜像进 REPL msgCh（请求 ID 永不复用）。
			c.noteDroppedFrame()
			return
		}
		// Legacy compatibility path for not-yet-migrated sessions (shell/pf/vnc/
		// watch/p2p and pre-B3 callers): keep the lazy 1024-slot mailbox and the
		// msgCh mirror so existing session handlers continue to work.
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
				return c.agentSnapshot()
			}
		case <-c.doneCh:
			return c.agentSnapshot()
		case <-dl:
			return c.agentSnapshot()
		}
	}
}

func (c *ctl) setAgents(list []wa.AgentInfo) {
	c.agMu.Lock()
	// Preserve an epoch only while the same observed session stays online.
	old := make(map[string]int64, len(c.agents))
	for _, a := range c.agents {
		old[a.ID] = a.Since
	}
	next := make(map[string]uint64, len(list))
	for _, a := range list {
		epoch := c.nodeEpoch[a.ID]
		if epoch == 0 || old[a.ID] != a.Since {
			c.nodeSequence++
			epoch = c.nodeSequence
		}
		next[a.ID] = epoch
	}
	c.nodeEpoch = next
	c.agents = list
	c.agMu.Unlock()
}

func (c *ctl) observedEpoch(id string) uint64 {
	c.agMu.Lock()
	defer c.agMu.Unlock()
	return c.nodeEpoch[id]
}

func (c *ctl) agentSnapshot() []wa.AgentInfo {
	c.agMu.Lock()
	defer c.agMu.Unlock()
	return append([]wa.AgentInfo(nil), c.agents...)
}

func (c *ctl) ids() string {
	list := c.agentSnapshot()
	if len(list) == 0 {
		return "none"
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, a.ID)
	}
	return strings.Join(out, ", ")
}

// pickAgent 决定本次操作的目标 agent：显式指定优先，否则在仅有一台在线时自动选择。
func (c *ctl) pickAgent(want string) (string, error) {
	list := c.agentSnapshot()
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

// waitMsgUntil 是兼容旧测试/旧调用形状的等待助手。B3 起生产调用方都改为在
// 发送前 nextRequestID + openRequest 登记订阅，再使用 request.next/wait；这里
// 非空 id 会临时登记一个订阅（允许 types + err），等待首个允许类型消息后释放。
// 零值/过期预算直接返回 errTimeout，不登记也不等待。
// id=="" 保留旧 msgCh 等待形状（不属于请求订阅路径）。
func (c *ctl) waitMsgUntil(agentID, id string, types []string, b waitBudget) (*wa.Msg, error) {
	if !b.valid() || b.expired() {
		return nil, errTimeout
	}
	if id != "" {
		sub, err := c.openRequest(id, agentID, types...)
		if err != nil {
			return nil, err
		}
		defer sub.release()
		return sub.wait(b)
	}
	var dl <-chan time.Time
	if b.kind == budgetDeadline {
		timer := b.clock().After(b.remaining())
		defer timer.Stop()
		dl = timer.C()
	}
	for {
		if b.expired() {
			return nil, errTimeout
		}
		select {
		case m, ok := <-c.msgCh:
			if !ok {
				return nil, errConnClosed
			}
			if m.T == "agents" {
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

// RedactForOutput returns a display-only copy of s with shared credential
// patterns masked. It is used for stderr errors, gate prompts, and error JSON;
// callers must never evaluate or send the returned string.
func RedactForOutput(s string) string {
	return wa.RedactSecretPatterns(s)
}

// RedactGateForOutput returns a display-safe copy of a gate decision. The input
// decision is not modified, so evaluation, confirmation, and audit keep using
// the original command text.
func RedactGateForOutput(dec gateDecision) gateDecision {
	dec.Tier = RedactForOutput(dec.Tier)
	dec.Rule = RedactForOutput(dec.Rule)
	dec.Reason = RedactForOutput(dec.Reason)
	dec.Action = RedactForOutput(dec.Action)
	dec.Cmd = RedactForOutput(dec.Cmd)
	return dec
}

// redactOutputJSON masks credential-bearing display fields in an encoded output
// object: gate.cmd/gate.reason (preflight and rejection JSON) plus error/errors
// fields (error JSON, including nested results). It deliberately leaves ordinary
// success fields such as command, message, stdout and target untouched to keep
// the lyko.v1 contract stable, and returns b untouched when nothing changes,
// preserving numeric formatting and field order for ordinary results.
func redactOutputJSON(b []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return b
	}
	redacted, changed := redactOutputJSONValue(root)
	if !changed {
		return b
	}
	out, err := json.Marshal(redacted)
	if err != nil {
		return b
	}
	// Keep the lyko.v1 envelope's "schema" field first, matching
	// marshalWithSchema, even after a map round-trip reorders other keys.
	if m, ok := redacted.(map[string]any); ok {
		if schema, ok := m["schema"].(string); ok {
			delete(m, "schema")
			rest, rerr := json.Marshal(m)
			if rerr == nil && len(rest) >= 2 && rest[0] == '{' {
				qb, _ := json.Marshal(schema)
				prefix := `{"schema":` + string(qb)
				if rest[1] == '}' {
					return []byte(prefix + "}")
				}
				res := make([]byte, 0, len(prefix)+1+len(rest)-1)
				res = append(res, prefix...)
				res = append(res, ',')
				res = append(res, rest[1:]...)
				return res
			}
		}
	}
	return out
}

func redactOutputJSONValue(v any) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		changed := false
		// Preflight/rejection JSON carries gate.cmd and gate.reason; those are
		// display-only copies inside the gate object.
		if rawGate, ok := t["gate"]; ok {
			if gm, ok := rawGate.(map[string]any); ok {
				for _, k := range []string{"cmd", "reason"} {
					if s, ok := gm[k].(string); ok {
						if safe := RedactForOutput(s); safe != s {
							gm[k] = safe
							changed = true
						}
					}
				}
			}
		}
		// Error/errors fields are redacted even when nested (e.g. watch result),
		// but normal success DTOs leave them empty/omitted.
		for _, key := range []string{"error", "errors"} {
			raw, ok := t[key]
			if !ok {
				continue
			}
			switch sv := raw.(type) {
			case string:
				if safe := RedactForOutput(sv); safe != sv {
					t[key] = safe
					changed = true
				}
			case []any:
				for i, item := range sv {
					if s, ok := item.(string); ok {
						if safe := RedactForOutput(s); safe != s {
							sv[i] = safe
							changed = true
						}
					}
				}
			}
		}
		for k, val := range t {
			if nv, ch := redactOutputJSONValue(val); ch {
				t[k] = nv
				changed = true
			}
		}
		return t, changed
	case []any:
		changed := false
		for i, item := range t {
			if nv, ch := redactOutputJSONValue(item); ch {
				t[i] = nv
				changed = true
			}
		}
		return t, changed
	default:
		return v, false
	}
}

func emit(v any) {
	b, err := marshalWithSchema(v)
	if err != nil {
		fmt.Println(`{"schema":"lyko.v1","ok":false,"errorCode":"failed","error":"marshal output failed"}`)
		return
	}
	b = redactOutputJSON(b)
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
	safeMsg := RedactForOutput(msg)
	safeAgent := RedactForOutput(agent)
	var safeGate *gateDecision
	if gate != nil {
		g := RedactGateForOutput(*gate)
		safeGate = &g
	}
	if jsonOut {
		emit(errOut{OK: false, Agent: safeAgent, ErrorCode: errCode, Error: safeMsg, Gate: safeGate})
	} else {
		fmt.Fprintln(os.Stderr, "error: "+safeMsg)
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
