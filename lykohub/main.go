package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	wa "github.com/carbon-wolf/lykos/common"
)

var upgrader = websocket.Upgrader{
	CheckOrigin:     func(r *http.Request) bool { return true },
	ReadBufferSize:  1 << 16,
	WriteBufferSize: 1 << 16,
}

// ---------- 控制端来源白名单 ----------

type cidrList []*net.IPNet

func loadAllow(path string) cidrList {
	var out cidrList
	if path == "" {
		return out
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, n, err := net.ParseCIDR(line); err == nil {
			out = append(out, n)
			continue
		}
		if ip := net.ParseIP(line); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func (l cidrList) contains(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range l {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// ---------- 路由 ----------

type peer struct {
	conn      *websocket.Conn
	enc       *wa.Session
	role      string
	keyLabel  string
	readOnly  bool
	clientIP  string
	id        string
	info      wa.AgentInfo
	out       chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newPeer(c *websocket.Conn) *peer {
	p := &peer{conn: c, out: make(chan []byte, 2048), done: make(chan struct{})}
	go p.writeLoop()
	return p
}

func (p *peer) writeLoop() {
	defer p.close()
	for {
		select {
		case <-p.done:
			return
		case b := <-p.out:
			if p.enc != nil {
				b = p.enc.Seal(b)
			}
			_ = p.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if err := p.conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
				return
			}
		}
	}
}

func (p *peer) close() {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.conn.Close()
	})
}

// send 非阻塞入队：慢消费者队列打满时只断开该慢连接，绝不阻塞 agent 读循环或其它连接。
func (p *peer) send(m *wa.Msg) error {
	b := wa.EncodeMsg(m) // 未加密入队，由本 peer 唯一 writeLoop 按序 Seal 后写出
	select {
	case <-p.done:
		return errors.New("peer closed")
	case p.out <- b:
		return nil
	default:
		log.Printf("peer %s (%s) output queue full, closing slow consumer", p.id, p.role)
		p.close()
		return errors.New("slow consumer")
	}
}

// recv 读一帧业务消息（若启用信封则先解密）。解码失败返回 (nil, nil) 让调用方跳过。
func (p *peer) recv(c *websocket.Conn) (*wa.Msg, error) {
	_, data, err := c.ReadMessage()
	if err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(75 * time.Second))
	if p.enc != nil {
		if data, err = p.enc.Open(data); err != nil {
			return nil, err
		}
	}
	m, derr := wa.DecodeMsg(data)
	if derr != nil {
		return nil, nil
	}
	return m, nil
}

type hub struct {
	mu     sync.Mutex
	agents map[string]*peer
	ctrls  map[*peer]bool
	auth   *tokenChecker
	allow  cidrList
	audit  *hubAuditLogger
}

// realClientIP resolves the client IP from reverse proxy headers or RemoteAddr.
func realClientIP(r *http.Request) string {
	clean := func(v string) (string, bool) {
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSpace(v)
		if ip := net.ParseIP(v); ip != nil {
			return ip.String(), true
		}
		return "", false
	}
	for _, h := range []string{"X-Real-IP", "X-Forwarded-For"} {
		if v := r.Header.Get(h); v != "" {
			if ip, ok := clean(v); ok {
				return ip
			}
		}
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

// ctrlMsgMutating reports whether a controller message mutates remote state or credentials.
func ctrlMsgMutating(m *wa.Msg) bool {
	switch m.T {
	case "exec", "exec_async", "shell_start", "sin",
		"put", "tarput", "fchunk", "fend", "chtimes",
		"update_stage", "update_apply", "elevate", "bye", "vin",
		"addkey", "revoke":
		return true
	case "clip":
		return m.Cmd == "set"
	case "p2p":
		return m.Msg == "put"
	default:
		return false
	}
}

func auditSummaryForMsg(m *wa.Msg) string {
	switch m.T {
	case "exec", "exec_async":
		return m.Cmd
	case "get", "put", "ls", "stat", "tar", "tarput":
		return m.Path
	case "pf":
		return m.Cmd + " " + m.Path
	case "addkey", "revoke":
		return m.Msg
	default:
		return m.Cmd
	}
}

func shouldAuditCtrlMsg(t string) bool {
	switch t {
	case "exec", "exec_async", "kill", "job_kill", "shell_start", "shell_stop",
		"get", "put", "tar", "tarput", "pf", "vnc",
		"elevate", "update_stage", "update_apply", "bye",
		"addkey", "revoke", "clip":
		return true
	default:
		return false
	}
}

// addAgent 注册 agent。若 base 已被占用（比如同一个 exe 跑了两份，默认 id 都是主机名），
// 不再踢掉旧连接（那会让两份实例互相抢占、永远在线），而是给新连接分配 base-2 / base-3。
func (h *hub) addAgent(p *peer, base string, info wa.AgentInfo) string {
	h.mu.Lock()
	id := base
	for i := 2; ; i++ {
		if _, ok := h.agents[id]; !ok {
			break
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}
	p.id = id
	info.ID = id
	p.info = info
	h.agents[id] = p
	h.mu.Unlock()
	h.broadcastAgents()
	return id
}

func (h *hub) getAgent(id string) *peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.agents[id]
}

func (h *hub) addCtrl(p *peer) {
	h.mu.Lock()
	h.ctrls[p] = true
	h.mu.Unlock()
}

func (h *hub) drop(p *peer) {
	h.mu.Lock()
	changed := false
	if p.role == "agent" {
		if cur, ok := h.agents[p.id]; ok && cur == p {
			delete(h.agents, p.id)
			changed = true
		}
	} else if p.role == "ctrl" {
		if h.ctrls[p] {
			delete(h.ctrls, p)
		}
	}
	h.mu.Unlock()
	if changed {
		h.broadcastAgents()
	}
}

func (h *hub) agentList() []wa.AgentInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]wa.AgentInfo, 0, len(h.agents))
	for _, p := range h.agents {
		out = append(out, p.info)
	}
	return out
}

func (h *hub) broadcastAgents() {
	m := &wa.Msg{T: "agents", List: h.agentList()}
	h.broadcast(m)
}

func (h *hub) broadcast(m *wa.Msg) {
	h.mu.Lock()
	cp := make([]*peer, 0, len(h.ctrls))
	for p := range h.ctrls {
		cp = append(cp, p)
	}
	h.mu.Unlock()
	for _, p := range cp {
		_ = p.send(m)
	}
}

// keepalive 服务端心跳：每 30s 发 ping；read deadline 由 pong 处理函数和
// 正常读取刷新，75s 内没任何动静就断开。
func keepalive(c *websocket.Conn) func() {
	_ = c.SetReadDeadline(time.Now().Add(75 * time.Second))
	c.SetPongHandler(func(string) error {
		return c.SetReadDeadline(time.Now().Add(75 * time.Second))
	})
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := c.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
					_ = c.Close()
					return
				}
			case <-done:
				return
			}
		}
	}()
	return func() { close(done) }
}

func (h *hub) ws(w http.ResponseWriter, r *http.Request) {
	clientIP := r.Header.Get("X-Real-IP")
	if clientIP == "" {
		clientIP, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	reqRole := r.Header.Get("X-CT-Role")
	if reqRole != "ctrl" {
		reqRole = "agent"
	}
	// 控制端角色才套来源白名单；agent 来自任意内网/公网都可能，不限制。
	if reqRole == "ctrl" && len(h.allow) > 0 && !h.allow.contains(clientIP) {
		http.Error(w, "forbidden", http.StatusForbidden)
		log.Printf("reject ctrl from %s (not in allowlist)", clientIP)
		h.audit.Log(hubAuditEntry{Event: "auth_reject", Role: reqRole, ClientIP: clientIP, Reason: "not in allowlist"})
		return
	}
	keyEnt, ok := h.auth.verifyEntry(r.Header.Get("X-CT-Token"), reqRole, time.Now())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		log.Printf("reject %s from %s: bad token or role", reqRole, clientIP)
		h.audit.Log(hubAuditEntry{Event: "auth_reject", Role: reqRole, ClientIP: clientIP, Reason: "bad token or role"})
		return
	}

	// 应用层信封：客户端在握手头里带临时 X25519 公钥（base64）
	var clientPub []byte
	if sPub := r.Header.Get("X-CT-Pub"); sPub != "" {
		if b, err := base64.StdEncoding.DecodeString(sPub); err == nil && len(b) == 32 {
			clientPub = b
		}
	}

	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p := newPeer(c)
	p.keyLabel = keyEnt.label
	p.readOnly = keyEnt.role == "ctrl-ro"
	p.clientIP = clientIP
	stopKA := keepalive(c)
	defer func() {
		stopKA()
		if p.role == "agent" && p.id != "" {
			h.audit.Log(hubAuditEntry{Event: "agent_offline", Role: "agent", Actor: p.keyLabel, ClientIP: p.clientIP, Agent: p.id})
		} else if p.role == "ctrl" {
			h.audit.Log(hubAuditEntry{Event: "ctrl_disconnect", Role: keyEnt.role, Actor: p.keyLabel, ClientIP: p.clientIP})
		}
		h.drop(p)
		p.close()
	}()

	if len(clientPub) == 32 {
		priv, serverPub, kerr := wa.GenerateKeyPair()
		if kerr != nil {
			return
		}
		sess, serr := wa.NewSession(priv, serverPub, clientPub, true)
		if serr != nil {
			return
		}
		p.enc = sess
		_ = c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := c.WriteMessage(websocket.BinaryMessage, serverPub); err != nil {
			return
		}
	}

	first, err := p.recv(c)
	if err != nil || first == nil {
		return
	}

	switch first.T {
	case "hello":
		if reqRole != "agent" {
			return // 控制端凭据不能伪装成 agent 上线（反之亦然）
		}
		p.role = "agent"
		base := first.ID
		if base == "" {
			base = first.Host
		}
		info := wa.AgentInfo{
			Host: first.Host, User: first.User, Arch: first.Arch, Ver: first.Ver,
			Elevated: first.OK, Integrity: first.Integrity, AdminGroup: first.AdminGroup,
			ElevationType: first.ElevType, Since: time.Now().Unix(),
		}
		id := h.addAgent(p, base, info)
		if id != base {
			log.Printf("agent id %q already online; registered this connection as %q", base, id)
		}
		h.audit.Log(hubAuditEntry{Event: "agent_online", Role: "agent", Actor: p.keyLabel, ClientIP: p.clientIP, Agent: id, Summary: info.User + "@" + info.Host})
		_ = p.send(&wa.Msg{T: "hello_ack", ID: id, OK: true})
		for {
			m, err := p.recv(c)
			if err != nil {
				return
			}
			if m == nil {
				continue
			}
			m.Agent = p.id
			h.broadcast(m)
		}
	case "ctrl":
		if reqRole != "ctrl" {
			return
		}
		p.role = "ctrl"
		h.addCtrl(p)
		h.audit.Log(hubAuditEntry{Event: "ctrl_connect", Role: keyEnt.role, Actor: p.keyLabel, ClientIP: p.clientIP})
		_ = p.send(&wa.Msg{T: "agents", List: h.agentList()})
		for {
			m, err := p.recv(c)
			if err != nil {
				return
			}
			if m == nil {
				continue
			}
			if p.readOnly && ctrlMsgMutating(m) {
				h.audit.Log(hubAuditEntry{
					Event: "cmd_denied_ro", Role: "ctrl-ro", Actor: p.keyLabel,
					ClientIP: p.clientIP, Agent: m.Agent, Action: m.T, ReqID: m.ID,
					Summary: auditSummaryForMsg(m), Reason: "read-only controller key",
				})
				_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: "denied: read-only controller key"})
				continue
			}
			if shouldAuditCtrlMsg(m.T) {
				h.audit.Log(hubAuditEntry{
					Event: "cmd_dispatch", Role: keyEnt.role, Actor: p.keyLabel,
					ClientIP: p.clientIP, Agent: m.Agent, Action: m.T, ReqID: m.ID,
					Summary: auditSummaryForMsg(m),
				})
			}
			switch m.T {
			case "list":
				_ = p.send(&wa.Msg{T: "agents", List: h.agentList()})
			case "keys":
				b, _ := json.Marshal(h.auth.listKeys())
				_ = p.send(&wa.Msg{T: "keys", ID: m.ID, D: string(b), OK: true})
			case "addkey":
				// m.D 可指定自定义 hex key（留空则随机生成）；m.Msg 是吊销标签。
				// 返回 D=完整 hex key，Msg=实际使用的标签。
				keyHex, label, aerr := h.auth.addKey(m.D, "agent", m.Msg)
				if aerr != nil {
					_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: aerr.Error()})
					continue
				}
				log.Printf("agent key added (label=%q)", label)
				_ = p.send(&wa.Msg{T: "addkey", ID: m.ID, D: keyHex, Msg: label, OK: true})
			case "revoke":
				removed, rerr := h.auth.revoke(m.Msg)
				b, _ := json.Marshal(h.auth.listKeys())
				if rerr != nil {
					_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: rerr.Error()})
					continue
				}
				resp := &wa.Msg{T: "keys", ID: m.ID, D: string(b), OK: true, Code: removed}
				_ = p.send(resp)
			case "ctrl":
				// ignore
			default:
				if m.Agent == "" {
					continue
				}
				tgt := h.getAgent(m.Agent)
				if tgt == nil {
					_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: "agent offline"})
					continue
				}
				_ = tgt.send(m)
			}
		}
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8082", "listen address")
	authHex := flag.String("auth", "", "comma separated hex HMAC key(s) for ctrl role (empty disables static key)")
	keysFile := flag.String("keysfile", "/etc/lykohub/keys", "per-target key registry: '<hexkey> <role> <label>' per line")
	stunAddr := flag.String("stun", "", "STUN/UDP relay listen addr, e.g. 0.0.0.0:3478 (empty disables)")
	allowFile := flag.String("allowfile", "/etc/lykohub/ctrl-allow", "CIDR list limiting ctrl role; missing/empty = allow all")
	auditLog := flag.String("audit", os.Getenv("LYKOHUB_AUDIT_LOG"), "JSONL audit log path (empty or 'off' disables)")
	flag.Parse()

	h := &hub{
		agents: map[string]*peer{},
		ctrls:  map[*peer]bool{},
		audit:  newHubAuditLogger(*auditLog),
	}
	tc := &tokenChecker{file: *keysFile, seen: map[string]int64{}}
	for _, hx := range strings.Split(*authHex, ",") {
		hx = strings.TrimSpace(hx)
		if hx == "" {
			continue
		}
		e, ok := parseKeyLine(hx, true)
		if !ok {
			log.Fatalf("bad -auth key %q", hx[:min(8, len(hx))])
		}
		tc.static = append(tc.static, e)
	}
	h.auth = tc
	if *stunAddr != "" {
		startSTUN(*stunAddr)
	}
	log.Printf("auth keys loaded: %d static(ctrl), %d from %s", len(tc.static), len(tc.fileEntries()), *keysFile)
	h.allow = loadAllow(*allowFile)
	log.Printf("lykohub listening on %s (token=%v, ctrl-allow=%d entries, audit=%v)", *addr, h.auth != nil, len(h.allow), h.audit != nil)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.ws(w, r)
	})
	log.Fatal(http.ListenAndServe(*addr, nil))
}
