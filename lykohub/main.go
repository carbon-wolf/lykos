package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin:     func(r *http.Request) bool { return true },
	ReadBufferSize:  1 << 16,
	WriteBufferSize: 1 << 16,
}

// ---------- 路由 ----------

type peer struct {
	managed     bool
	work        map[string]*registryWork // node connection only, guarded by hub.mu
	jobs        map[string]string        // job ID -> subject
	completed   []string
	writeFence  sync.RWMutex
	lease       *accessLease
	ownerHub    *hub
	guarded     chan guardedFrame
	getCancel   bool // negotiated during hello, immutable after registration
	conn        *websocket.Conn
	role        string
	keyLabel    string
	readOnly    bool
	clientIP    string
	id          string
	info        wa.AgentInfo
	out         chan []byte
	queuedBytes atomic.Int64
	done        chan struct{}
	closed      atomic.Bool
	closeOnce   sync.Once
}

func makePeer(c *websocket.Conn) *peer {
	return &peer{conn: c, out: make(chan []byte, 2048), done: make(chan struct{})}
}
func newPeer(c *websocket.Conn) *peer {
	p := makePeer(c)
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
			p.queuedBytes.Add(-int64(len(b)))
			_ = p.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if err := p.conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
				return
			}
		}
	}
}

func (p *peer) close() {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.done)
		if p.conn != nil {
			_ = p.conn.Close()
		}
	})
}

// send 非阻塞入队：慢消费者队列打满时只断开该慢连接，绝不阻塞 agent 读循环或其它连接。
func (p *peer) send(m *wa.Msg) error {
	if p.closed.Load() {
		return errors.New("peer closed")
	}
	return p.enqueue(wa.EncodeMsg(m))
}

const maxPeerQueuedBytes = 32 << 20

// Encoded snapshots are immutable and may be shared by many peers. Charge
// every recipient for its own backlog, regardless of the frame count.
func (p *peer) enqueue(b []byte) error { return p.enqueueFrom(nil, b) }
func (p *peer) enqueueFrom(source *peer, b []byte) error {
	if !p.live() || source != nil && !source.live() {
		return errors.New("peer closed")
	}
	size := int64(len(b))
	if p.queuedBytes.Add(size) <= maxPeerQueuedBytes {
		if p.guarded != nil {
			select {
			case p.guarded <- guardedFrame{data: b, source: source}:
				return nil
			default:
			}
		} else {
			select {
			case <-p.done:
				p.queuedBytes.Add(-size)
				return errors.New("peer closed")
			case p.out <- b:
				return nil
			default:
			}
		}
	}
	p.queuedBytes.Add(-size)
	log.Printf("peer %s (%s) output queue full, closing slow consumer", p.id, p.role)
	p.close()
	return errors.New("slow consumer")
}

// recv 读一帧业务消息。解码失败返回 (nil, nil) 让调用方跳过。
func (p *peer) recv(c *websocket.Conn) (*wa.Msg, error) {
	_, data, err := c.ReadMessage()
	if err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(75 * time.Second))
	m, derr := wa.DecodeMsg(data)
	if derr != nil {
		return nil, nil
	}
	return m, nil
}

const (
	// 普通请求/应答路由的闲置 TTL：命中一次双向流量即续期。
	hubReqTTL = 2 * time.Minute
	// 长生命周期会话（shell/pf/vnc/p2p/exec/文件传输）路由的闲置 TTL。
	hubStreamTTL = 2 * time.Hour

	// pf 通知（rstop/rst）批量上限：一次 flush 最多入队这么多条，避免级联清理数千子连接时
	// 瞬间打满节点 out 队列触发慢消费者断开；剩余批次由定时器（或后续 flush）继续发送。
	pfNotifyBatchSize  = 256
	pfNotifyRetryDelay = 20 * time.Millisecond
	// 单个控制端最多持有的路由条数，防止恶意/异常客户端耗尽内存；达到上限时淘汰最旧条目。
	hubMaxRoutesPerPeer = 4096
	hubMaxAgentLen      = 256
	hubMaxIDLen         = 128
	hubMaxChildIDLen    = 256
)

var (
	errRouteConflict = errors.New("request id already in use by another controller")
	errRouteLimit    = errors.New("too many active requests for this controller")
	errRouteTooLong  = errors.New("request id or agent id too long")
	errNoSession     = errors.New("no active session for request id")
)

// routeEntry 表示一次由 hub 分配内部操作 ID 的请求 / 会话 / pf 子连接。
// 控制端只在其请求中使用 clientID，节点只看到 hub 内部 ID（子连接节点侧看到自己生成的
// agentChild，控制端侧看到 hub 令牌 token=internalID）；hub 在回包时恢复 clientID。
// 内部 ID 永不复用，因此路由释放后旧操作迟到的回包不会命中复用同名 clientID 的新路由。
type routeEntry struct {
	jobID       string
	execPeer    *peer // strict mode only, original node for best-effort cleanup
	operation   string
	getPeer     *peer // only live, cancellable WSS file reads
	key         routeKey
	internalID  string
	clientID    string
	agentID     string
	peer        *peer
	kind        routeKind
	stream      streamClass // kindStream 的方向/成帧子类型
	uploadEnded bool        // 上传流已转发控制端 fend，仍在等待节点终态
	pfListen    bool
	shellPeer   *peer  // original node connection, never a replacement with the same ID
	parent      string // kindChild：父路由 internalID
	agentChild  string // kindChild：节点侧子连接 ID
	seq         uint64
	created     time.Time
	expires     time.Time
}

// wireID 返回转发给节点时应使用的消息 ID。
func (e *routeEntry) wireID() string {
	if e.kind == kindChild {
		return e.agentChild
	}
	return e.internalID
}

// routeKey 以 (agent, ID) 定位路由相关索引：
// routes 用内部 ID；clientIndex 用控制端 clientID；childAgentIndex 用节点侧子连接 ID。
type routeKey struct {
	agent string
	id    string
}

type routeKind uint8

const (
	kindReq routeKind = iota + 1
	kindStream
	kindShell
	kindPF
	kindVNC
	kindP2P
	kindChild
)

type hub struct {
	// Serialize membership changes with snapshot publication. Never wait for
	// this mutex with the route lock held. Socket writes remain asynchronous.
	agentPublish       sync.Mutex
	mu                 sync.Mutex
	agents             map[string]*peer
	ctrls              map[*peer]bool
	routes             map[routeKey]*routeEntry
	clientIndex        map[routeKey]string
	childAgentIndex    map[routeKey]string
	children           map[string]map[string]struct{}
	routeCount         map[*peer]int
	auth               *tokenChecker
	access             accessPolicy
	audit              *hubAuditLogger
	now                func() time.Time // 可注入时钟，便于单测 TTL
	routeSeq           uint64
	dropLogAt          time.Time
	dropCount          int
	pfResets           []pendingPfReset
	hasPfResets        atomic.Bool
	pfFlushScheduled   atomic.Bool
	disableShell       bool
	relaySecret        []byte
	maxAgents          int
	maxCtrls           int
	connAgents         int
	connCtrls          int
	connectionsDrained chan struct{}
	shuttingDown       atomic.Bool
	openConns          map[*websocket.Conn]struct{}
}

// pendingPfReset 是待发送给节点的 清理通知（pf 复位 / 父监听 rstop / shell_stop），
// 锁外发送，避免在路由锁内编码/入队。
type pendingPfReset struct {
	agent *peer
	msg   *wa.Msg
}

// queuePFNotifyLocked 在持锁时把一条发给节点的清理通知入队（调用方需持有 h.mu）。
func (h *hub) queuePFNotifyLocked(e *routeEntry, msg *wa.Msg) {
	if e == nil || msg == nil {
		return
	}
	ap := h.agents[e.agentID]
	if ap == nil {
		return
	}
	h.pfResets = append(h.pfResets, pendingPfReset{agent: ap, msg: msg})
	h.hasPfResets.Store(true)
}

// flushPfResets 把已释放的路由清理通知分批发给对应节点（每次最多 pfNotifyBatchSize 条）。
// 无待发项时只读一个原子标志，不抢全局路由锁（热路径 fchunk 等不增加锁开销）。
func (h *hub) flushPfResets() {
	if !h.hasPfResets.Load() {
		return
	}
	h.mu.Lock()
	n := len(h.pfResets)
	if n == 0 {
		h.hasPfResets.Store(false)
		h.mu.Unlock()
		return
	}
	if n > pfNotifyBatchSize {
		n = pfNotifyBatchSize
	}
	batch := make([]pendingPfReset, n)
	copy(batch, h.pfResets[:n])
	h.pfResets = h.pfResets[n:]
	more := len(h.pfResets) > 0
	if more {
		h.pfResets = append([]pendingPfReset(nil), h.pfResets...)
	} else {
		h.pfResets = nil
		h.hasPfResets.Store(false)
	}
	h.mu.Unlock()
	for _, r := range batch {
		if r.agent != nil && r.msg != nil {
			_ = r.agent.send(r.msg)
		}
	}
	if more {
		h.schedulePfFlush()
	}
}

func (h *hub) schedulePfFlush() {
	if h.pfFlushScheduled.CompareAndSwap(false, true) {
		time.AfterFunc(pfNotifyRetryDelay, func() {
			h.pfFlushScheduled.Store(false)
			h.flushPfResets()
		})
	}
}

func (h *hub) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *hub) ensureRoutesLocked() {
	if h.routes == nil {
		h.routes = map[routeKey]*routeEntry{}
	}
	if h.clientIndex == nil {
		h.clientIndex = map[routeKey]string{}
	}
	if h.childAgentIndex == nil {
		h.childAgentIndex = map[routeKey]string{}
	}
	if h.children == nil {
		h.children = map[string]map[string]struct{}{}
	}
	if h.routeCount == nil {
		h.routeCount = map[*peer]int{}
	}
}

func routeTTL(k routeKind) time.Duration {
	if k == kindReq {
		return hubReqTTL
	}
	return hubStreamTTL
}

func (h *hub) nextSeqLocked() uint64 {
	h.routeSeq++
	return h.routeSeq
}

func (h *hub) newInternalIDLocked(prefix string) string {
	seq := h.nextSeqLocked()
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	return fmt.Sprintf("%s%d%s", prefix, seq, hex.EncodeToString(rb[:]))
}

// ctrlRouteKind 返回控制端消息对应的路由类型及是否属于长生命周期会话。
func ctrlRouteKind(m *wa.Msg) (routeKind, bool) {
	switch m.T {
	case "shell_start", "sin", "shell_stop":
		return kindShell, true
	case "pf", "pfdata", "pfend":
		return kindPF, true
	case "vnc", "vin":
		return kindVNC, true
	case "p2p":
		return kindP2P, true
	case "exec", "get", "put", "tar", "tarput", "screenshot", "update_stage", "update_apply":
		return kindStream, true
	default:
		return kindReq, false
	}
}

// continuationKind 返回会话内后续消息必须命中的路由类型：
// 这些消息必须命中已登记、属于自己且类型匹配的活动路由，不能凭猜测的 ID 新建归属。
func continuationKind(m *wa.Msg) (routeKind, bool) {
	switch m.T {
	case "sin", "shell_stop":
		return kindShell, true
	case "vin":
		return kindVNC, true
	case "vnc":
		if m.Cmd == "stop" || m.Cmd == "refresh" {
			return kindVNC, true
		}
	case "pfdata", "pfend":
		return kindPF, true
	case "pf":
		if m.Cmd == "ack" || m.Cmd == "rstop" {
			return kindPF, true
		}
	case "p2p":
		switch m.Cmd {
		case "confirm", "cand", "relay", "file", "stop":
			return kindP2P, true
		}
	case "kill":
		return kindStream, true
	case "fchunk", "fend":
		return kindStream, true
	}
	return 0, false
}

// isChildScopedCtrlMsg 表示控制端按 pf 子连接 ID 发送的消息。
func isChildScopedCtrlMsg(m *wa.Msg) bool {
	return m.T == "pfdata" || m.T == "pfend" || (m.T == "pf" && m.Cmd == "ack")
}

// isChildScopedMsg 表示按 pf 子连接 ID 收发的消息（节点侧额外回发 open）。
func isChildScopedMsg(m *wa.Msg) bool {
	return isChildScopedCtrlMsg(m) || (m.T == "pf" && m.Cmd == "open")
}

func (h *hub) addRouteLocked(p *peer, agentID, clientID string, kind routeKind, pfListen bool) *routeEntry {
	now := h.clock()
	id := h.newInternalIDLocked("h")
	e := &routeEntry{
		key:        routeKey{agent: agentID, id: id},
		internalID: id,
		clientID:   clientID,
		agentID:    agentID,
		peer:       p,
		kind:       kind,
		pfListen:   pfListen,
		seq:        h.nextSeqLocked(),
		created:    now,
		expires:    now.Add(routeTTL(kind)),
	}
	h.routes[e.key] = e
	h.clientIndex[routeKey{agent: agentID, id: clientID}] = id
	h.routeCount[p]++
	return e
}

// removeRouteLocked 删除路由并级联清理其 pf 子连接，同步维护所有索引与计数。
func (h *hub) removeRouteLocked(key routeKey) {
	e, ok := h.routes[key]
	if !ok {
		return
	}
	// 反向监听父路由被隐式移除（TTL/配额淘汰/控制端断线/子连接异常）时，同样通知节点
	// 关闭监听 socket（显式 pf rstop 已转发给节点，finishCtrlMsgLocked 会先清掉 pfListen
	// 以避免重复通知）。
	if e.execPeer != nil && h.agents[e.agentID] == e.execPeer {
		h.queuePFNotifyLocked(e, &wa.Msg{T: "kill", ID: e.wireID()})
		e.execPeer = nil
	}
	if e.getPeer != nil && h.agents[e.agentID] == e.getPeer {
		h.queuePFNotifyLocked(e, &wa.Msg{T: wa.GetCancel, ID: e.wireID()})
		e.getPeer = nil
	}
	if e.kind == kindShell && e.shellPeer != nil && h.agents[e.agentID] == e.shellPeer {
		h.queuePFNotifyLocked(e, &wa.Msg{T: "shell_stop", ID: e.wireID()})
		e.shellPeer = nil
	}
	if e.kind == kindPF && e.pfListen {
		h.queuePFNotifyLocked(e, &wa.Msg{T: "pf", ID: e.wireID(), Cmd: "rstop"})
	}
	if kids := h.children[e.internalID]; len(kids) > 0 {
		childKeys := make([]routeKey, 0, len(kids))
		for cid := range kids {
			childKeys = append(childKeys, routeKey{agent: e.agentID, id: cid})
		}
		for _, ck := range childKeys {
			h.removeRouteLocked(ck)
		}
		delete(h.children, e.internalID)
	}
	delete(h.routes, key)
	if e.kind == kindChild {
		// 子连接路由被删除（父路由 rstop/TTL/淘汰/断线级联或子路由过期）时，
		// 通知节点关闭对应子连接，避免节点侧 TCP/goroutine 滞留。
		if e.agentChild != "" {
			h.queuePFNotifyLocked(e, &wa.Msg{T: "pfend", ID: e.agentChild, Cmd: "rst"})
		}
		ik := routeKey{agent: e.agentID, id: e.agentChild}
		if cur := h.childAgentIndex[ik]; cur == e.internalID {
			delete(h.childAgentIndex, ik)
		}
		if e.parent != "" {
			if kids := h.children[e.parent]; kids != nil {
				delete(kids, e.internalID)
				if len(kids) == 0 {
					delete(h.children, e.parent)
				}
			}
		}
	} else {
		ck := routeKey{agent: e.agentID, id: e.clientID}
		if cur := h.clientIndex[ck]; cur == e.internalID {
			delete(h.clientIndex, ck)
		}
	}
	if n := h.routeCount[e.peer] - 1; n > 0 {
		h.routeCount[e.peer] = n
	} else {
		delete(h.routeCount, e.peer)
	}
}

func (h *hub) touchRouteLocked(e *routeEntry, now time.Time) {
	e.expires = now.Add(routeTTL(e.kind))
	if e.parent != "" {
		if pe := h.routes[routeKey{agent: e.agentID, id: e.parent}]; pe != nil {
			pe.expires = now.Add(routeTTL(pe.kind))
		}
	}
}

// makeRoomLocked 保证 p 的路由数低于上限：超限时按创建顺序（seq）淘汰该控制端最早创建的路由；
// keepParent 非空时跳过该父路由及其子连接（避免新建子连接时把父路由自己淘汰）。
func (h *hub) makeRoomLocked(p *peer, keepParent string) bool {
	for h.routeCount[p] >= hubMaxRoutesPerPeer {
		var oldest *routeEntry
		for _, e := range h.routes {
			if e.peer != p {
				continue
			}
			if keepParent != "" && (e.internalID == keepParent || e.parent == keepParent) {
				continue
			}
			if oldest == nil || e.seq < oldest.seq {
				oldest = e
			}
		}
		if oldest == nil {
			return false
		}
		h.removeRouteLocked(oldest.key)
	}
	return true
}

// resolveVinClientIDLocked 为不带 ID 的旧版 VNC 输入寻找发起方自己名下的唯一活动 VNC 会话。
func (h *hub) resolveVinClientIDLocked(p *peer, agentID string) (string, error) {
	now := h.clock()
	var found string
	seen := 0
	var expired []routeKey
	for _, e := range h.routes {
		if e.agentID != agentID || e.kind != kindVNC || e.peer != p {
			continue
		}
		if !now.Before(e.expires) {
			expired = append(expired, e.key)
			continue
		}
		seen++
		found = e.clientID
	}
	for _, k := range expired {
		h.removeRouteLocked(k)
	}
	if seen != 1 {
		return "", errNoSession
	}
	return found, nil
}

// routeClaim 是 claimLocked 的结果。复用既有路由的类型升级/ pfListen 标记在投递前生效
// （节点快速回包能按升级后的类型正确判定终态），同时记录旧值以便发送失败时回滚；
// 新 vnc start 释放旧 VNC 路由的破坏性副作用仍延迟到发送成功后执行。
type routeClaim struct {
	entry         *routeEntry
	created       bool
	reused        bool
	prevKind      routeKind
	prevStream    streamClass
	prevEnded     bool
	prevPfListen  bool
	prevExpires   time.Time
	prevShellPeer *peer
	dropOldVNC    bool
}

// claimLocked 由 hub 为控制端请求分配/复用内部操作 ID（调用方需持有 h.mu）。
func (h *hub) claimLocked(p *peer, m *wa.Msg, clientID string) (*routeClaim, error) {
	expectedKind, needKind := continuationKind(m)
	if clientID == "" {
		if m.T == "vin" || needKind || isChildScopedMsg(m) {
			return nil, errNoSession
		}
		return nil, nil
	}
	now := h.clock()
	kind, stream := ctrlRouteKind(m)
	if isChildScopedCtrlMsg(m) {
		// 控制端使用 hub 下发的子连接令牌（即 child route 的 internalID）
		if e := h.routes[routeKey{agent: m.Agent, id: clientID}]; e != nil && e.kind == kindChild {
			if !now.Before(e.expires) {
				h.removeRouteLocked(e.key)
				return nil, errNoSession
			}
			if e.peer != p {
				return nil, errRouteConflict
			}
			// 子连接路由类型为 kindChild，承载 pf 后续消息（expectedKind == kindPF）
			if needKind && expectedKind != kindPF {
				return nil, errNoSession
			}
			h.touchRouteLocked(e, now)
			return &routeClaim{entry: e}, nil
		}
	}
	if internalID, ok := h.clientIndex[routeKey{agent: m.Agent, id: clientID}]; ok {
		if p.lease != nil {
			return nil, errRouteConflict
		}
		e := h.routes[routeKey{agent: m.Agent, id: internalID}]
		if e != nil && now.Before(e.expires) {
			if e.peer != p {
				return nil, errRouteConflict
			}
			c := &routeClaim{
				entry: e, reused: true,
				prevKind: e.kind, prevStream: e.stream, prevEnded: e.uploadEnded,
				prevPfListen: e.pfListen, prevExpires: e.expires, prevShellPeer: e.shellPeer,
			}
			if needKind {
				if e.kind != expectedKind {
					return nil, errNoSession
				}
				if expectedKind == kindStream && isUploadFollowup(m.T) {
					// F1：上传后续帧只能命中仍在等待节点终态的同一上传流，且尚未结束。
					if e.stream != streamUpload || e.uploadEnded {
						return nil, errNoSession
					}
					if m.T == "fend" {
						e.uploadEnded = true
					}
				}
			} else {
				// 非后续消息复用既有 clientID：仅允许同类操作，或请求路由升级为流式路由。
				// kindStream 还必须方向/成帧子类型一致，禁止 get 与 put 等反向混用。
				if e.kind != kind && !(stream && e.kind == kindReq) {
					return nil, errRouteConflict
				}
				if stream && e.kind == kindReq {
					e.kind = kind
					e.stream = ctrlStreamClass(m.T)
				} else if stream && e.kind == kindStream {
					if e.stream != ctrlStreamClass(m.T) || (e.stream == streamUpload && e.uploadEnded) {
						return nil, errRouteConflict
					}
				}
			}
			if m.T == "pf" && m.Cmd == "rlisten" && e.kind == kindPF {
				e.pfListen = true
			}
			if m.T == "vnc" && m.Cmd == "start" {
				c.dropOldVNC = true
			}
			h.touchRouteLocked(e, now)
			return c, nil
		}
		if e != nil {
			h.removeRouteLocked(e.key)
		} else {
			delete(h.clientIndex, routeKey{agent: m.Agent, id: clientID})
		}
	}
	if m.T == "vin" || needKind || isChildScopedMsg(m) {
		return nil, errNoSession
	}
	if !h.makeRoomLocked(p, "") {
		return nil, errRouteLimit
	}
	e := h.addRouteLocked(p, m.Agent, clientID, kind, m.T == "pf" && m.Cmd == "rlisten")
	if kind == kindStream {
		e.stream = ctrlStreamClass(m.T)
	}
	c := &routeClaim{entry: e, created: true}
	if m.T == "vnc" && m.Cmd == "start" {
		c.dropOldVNC = true
	}
	return c, nil
}

// dropPeerVNCRoutesLocked 在同一控制端对同一节点发起新 VNC start 时释放旧 VNC 路由
// （lykod 为单会话，新 start 会顶替旧会话），同时保证旧版无 ID vin 仍能唯一解析到当前会话。
func (h *hub) dropPeerVNCRoutesLocked(p *peer, agentID, keepClientID string) {
	var keys []routeKey
	for k, e := range h.routes {
		if e.peer == p && e.agentID == agentID && e.kind == kindVNC && e.clientID != keepClientID {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		h.removeRouteLocked(k)
	}
}

// lookupAgentRouteLocked 按节点回包携带的 ID 找到路由；命中时顺延 TTL。
func (h *hub) lookupAgentRouteLocked(agentID string, m *wa.Msg) *routeEntry {
	if agentID == "" || m == nil || m.ID == "" {
		return nil
	}
	now := h.clock()
	if isChildScopedMsg(m) {
		if id, ok := h.childAgentIndex[routeKey{agent: agentID, id: m.ID}]; ok {
			if e := h.routes[routeKey{agent: agentID, id: id}]; e != nil {
				if now.Before(e.expires) {
					h.touchRouteLocked(e, now)
					return e
				}
				h.removeRouteLocked(e.key)
			} else {
				delete(h.childAgentIndex, routeKey{agent: agentID, id: m.ID})
			}
		}
	}
	if e := h.routes[routeKey{agent: agentID, id: m.ID}]; e != nil {
		if now.Before(e.expires) {
			h.touchRouteLocked(e, now)
			return e
		}
		h.removeRouteLocked(e.key)
	}
	return nil
}

// bindChildRouteLocked 为 pf 反向监听子连接登记 hub 内部令牌（调用方持有 h.mu）。
// 失败时返回错误，调用方必须不向控制端转发 rconn，并通知节点关闭子连接。
func (h *hub) bindChildRouteLocked(parent *routeEntry, agentChildID string) (*routeEntry, error) {
	if parent == nil || parent.kind != kindPF || !parent.pfListen {
		return nil, errNoSession
	}
	if agentChildID == "" || len(agentChildID) > hubMaxChildIDLen {
		return nil, errRouteTooLong
	}
	now := h.clock()
	if !now.Before(parent.expires) {
		h.removeRouteLocked(parent.key)
		return nil, errNoSession
	}
	ik := routeKey{agent: parent.agentID, id: agentChildID}
	if id, ok := h.childAgentIndex[ik]; ok {
		if old := h.routes[routeKey{agent: parent.agentID, id: id}]; old != nil && now.Before(old.expires) {
			return nil, errRouteConflict
		}
		h.removeRouteLocked(routeKey{agent: parent.agentID, id: id})
	}
	if !h.makeRoomLocked(parent.peer, parent.internalID) {
		return nil, errRouteLimit
	}
	if h.routes[parent.key] != parent {
		return nil, errNoSession
	}
	id := h.newInternalIDLocked("pfc")
	e := &routeEntry{
		key:        routeKey{agent: parent.agentID, id: id},
		internalID: id,
		clientID:   id, // 控制端看到的子连接令牌
		agentID:    parent.agentID,
		peer:       parent.peer,
		kind:       kindChild,
		parent:     parent.internalID,
		agentChild: agentChildID,
		seq:        h.nextSeqLocked(),
		created:    now,
		expires:    now.Add(hubStreamTTL),
	}
	h.routes[e.key] = e
	h.childAgentIndex[ik] = id
	if h.children[parent.internalID] == nil {
		h.children[parent.internalID] = map[string]struct{}{}
	}
	h.children[parent.internalID][id] = struct{}{}
	h.routeCount[parent.peer]++
	h.touchRouteLocked(parent, now)
	return e, nil
}

// finishCtrlMsgLocked 在控制端消息转发后释放明确终态的路由（调用方持有 h.mu）。
func (h *hub) finishCtrlMsgLocked(e *routeEntry, m *wa.Msg) {
	if e == nil || h.routes[e.key] != e {
		return
	}
	remove := false
	switch m.T {
	case "shell_stop":
		e.shellPeer = nil // already delivered
		remove = e.kind == kindShell
	case "vnc":
		remove = m.Cmd == "stop" && e.kind == kindVNC
	case "p2p":
		remove = m.Cmd == "stop" && e.kind == kindP2P
	case "pf":
		remove = m.Cmd == "rstop" && e.kind == kindPF
	case "pfend":
		remove = (m.Cmd == "eof" || m.Cmd == "rst") && (e.kind == kindChild || e.kind == kindPF)
	}
	if remove {
		// 显式 pf rstop 已转发给节点，父路由删除时不再重复入队 rstop（子连接仍需复位）。
		if e.kind == kindPF && m.T == "pf" && m.Cmd == "rstop" {
			e.pfListen = false
		}
		h.removeRouteLocked(e.key)
	}
}

// finishAgentMsg 在节点回包投递后按该条路由释放终态；旧操作的迟到终态帧只能命中旧路由，
// 不会删除复用同名 clientID 的新路由。
func (h *hub) finishAgentMsg(e *routeEntry, m *wa.Msg) {
	if e == nil {
		return
	}
	h.mu.Lock()
	if h.routes[e.key] != e {
		h.mu.Unlock()
		return
	}
	remove := false
	switch m.T {
	case "shell_exit":
		e.shellPeer = nil // terminal receipt
		remove = e.kind == kindShell
	case "exit":
		e.execPeer = nil
		// 上传/下载流等待的是 fend/err 终态，不能被 exit 提前释放。
		remove = e.kind == kindStream && e.stream == streamExec
	case "fend":
		e.getPeer = nil
		remove = e.kind == kindStream && (e.stream == streamUpload || e.stream == streamDownload)
	case "msg":
		remove = m.Msg == "ok" && (e.kind == kindReq || (e.kind == kindStream && e.stream == streamExec))
	case "ls", "stat", "jobs", "job", "job_data", "sysinfo", "clip", "pong":
		remove = e.kind == kindReq
	case "p2p":
		remove = m.Cmd == "diag" && (e.kind == kindP2P || e.kind == kindReq)
	case "pf":
		remove = m.Cmd == "open" && !m.OK && (e.kind == kindPF || e.kind == kindChild)
	case "pfend":
		remove = (m.Cmd == "eof" || m.Cmd == "rst") && (e.kind == kindChild || e.kind == kindPF)
	case "err":
		e.execPeer = nil
		e.getPeer = nil
		remove = true // err 已投递给属主本人，任何类型路由都可回收
	}
	if remove {
		h.removeRouteLocked(e.key)
	}
	h.mu.Unlock()
	h.flushPfResets()
}

// forwardCtrlMsg 在同一把锁内完成节点在线确认、路由登记/复用与内部 ID 改写；
// 消息编码与入队放在锁外（避免已认证控制端用大字段编码阻塞全局锁），
// 发送失败时回滚本次新建路由，且不提交复用路由的升级/PF 标记/旧 VNC 释放等副作用。
func (h *hub) forwardCtrlMsg(p *peer, m *wa.Msg) error {
	err := h.forwardCtrlMsgInner(p, m)
	h.flushPfResets()
	return err
}

func (h *hub) forwardCtrlMsgInner(p *peer, m *wa.Msg) error {
	if m.T == wa.GetCancel || m.T == wa.RegistryDone || m.T == "hello_ack" {
		return errors.New("hub-only cleanup message")
	}
	if m.Agent == "" {
		return nil
	}
	if len(m.Agent) > hubMaxAgentLen || len(m.ID) > hubMaxIDLen {
		return errRouteTooLong
	}
	h.mu.Lock()
	h.ensureRoutesLocked()
	tgt := h.agents[m.Agent]
	if p.lease != nil && (!p.live() || !p.lease.allowsMessage(m) || !tgt.live() || !tgt.canDispatch(p, m)) {
		h.mu.Unlock()
		return errors.New(registryDenied)
	}
	if tgt == nil {
		h.mu.Unlock()
		return errors.New("agent offline")
	}
	clientID := m.ID
	if m.T == "vin" && clientID == "" {
		id, err := h.resolveVinClientIDLocked(p, m.Agent)
		if err != nil {
			h.mu.Unlock()
			return err
		}
		clientID = id
	}
	c, err := h.claimLocked(p, m, clientID)
	if err != nil {
		h.mu.Unlock()
		return err
	}
	if c == nil {
		h.mu.Unlock()
		return tgt.send(m)
	}
	e := c.entry
	out := *m
	out.ID = e.wireID()
	entryKey := e.key
	if p.lease != nil {
		e.operation = m.T
		h.mu.Unlock()
		return h.dispatchStrict(p, tgt, e, &out)
	}
	if m.T == "get" && tgt.getCancel {
		e.getPeer = tgt
	}
	if m.T == "shell_start" {
		e.shellPeer = tgt
	}
	h.mu.Unlock()

	var relayTicketCtrl string
	if m.T == "p2p" && m.Cmd == "relay" {
		t1, t2, terr := h.issueRelayTickets(m.D, h.clock())
		if terr != nil {
			return terr
		}
		relayTicketCtrl = t1
		out.State = t2
	}

	serr := tgt.sendFrom(p, &out)
	if serr != nil {
		h.mu.Lock()
		if h.routes[entryKey] == e {
			if c.created {
				e.execPeer = nil
				e.getPeer = nil
				e.shellPeer = nil // start was not enqueued
				h.removeRouteLocked(entryKey)
			} else if c.reused {
				e.kind = c.prevKind
				e.stream = c.prevStream
				e.uploadEnded = c.prevEnded
				e.pfListen = c.prevPfListen
				e.expires = c.prevExpires
				e.shellPeer = c.prevShellPeer
			}
		}
		h.mu.Unlock()
		return fmt.Errorf("agent send failed: %v", serr)
	}
	if relayTicketCtrl != "" {
		// 经控制面 p2p 信令把 side=1 票据发回控制端；绑定当前会话 ID。
		if terr := p.send(&wa.Msg{T: "p2p", Agent: m.Agent, ID: m.ID, Cmd: "relay_ticket", D: relayTicketCtrl, E: m.E}); terr != nil {
			return fmt.Errorf("%w: %v", errRelayTicketSend, terr)
		}
	}
	if c.dropOldVNC {
		h.mu.Lock()
		h.dropPeerVNCRoutesLocked(p, m.Agent, e.clientID)
		h.mu.Unlock()
	}
	h.finishCtrlMsg(e, m)
	return nil
}

// finishCtrlMsg 释放控制端消息对应的终态路由。
func (h *hub) finishCtrlMsg(e *routeEntry, m *wa.Msg) {
	h.mu.Lock()
	h.finishCtrlMsgLocked(e, m)
	h.mu.Unlock()
	h.flushPfResets()
}

// handlePFRconn 只在成功绑定子连接（父路由为有效反向监听）后向控制端转发 rconn，
// 并把 Path 替换为 hub 令牌；失败时通知节点关闭未绑定的子连接。
func (h *hub) handlePFRconn(p *peer, m *wa.Msg) {
	h.handlePFRconnInner(p, m)
	h.flushPfResets()
}

func (h *hub) handlePFRconnInner(p *peer, m *wa.Msg) {
	agentChild := m.Path
	if agentChild == "" {
		// 畸形 rconn 无可关闭的子连接 ID，仍按统一契约通知并丢弃
		h.noteDropped(p.id, m.T, m.ID)
		_ = p.send(&wa.Msg{T: "pfend", ID: "", Cmd: "rst"})
		return
	}
	h.mu.Lock()
	h.ensureRoutesLocked()
	parent := h.routes[routeKey{agent: p.id, id: m.ID}]
	if parent != nil && !h.clock().Before(parent.expires) {
		h.removeRouteLocked(parent.key)
		parent = nil
	}
	var child *routeEntry
	var berr error
	if parent == nil {
		berr = errNoSession
	} else {
		h.touchRouteLocked(parent, h.clock())
		child, berr = h.bindChildRouteLocked(parent, agentChild)
	}
	if berr != nil {
		h.mu.Unlock()
		log.Printf("reject pf rconn from agent %s (parent=%q child=%q): %v", p.id, m.ID, agentChild, berr)
		_ = p.send(&wa.Msg{T: "pfend", ID: agentChild, Cmd: "rst"})
		return
	}
	out := *m
	out.Agent = p.id
	out.ID = parent.clientID
	out.Path = child.clientID
	owner := parent.peer
	childKey := child.key
	h.mu.Unlock()

	if serr := owner.send(&out); serr != nil {
		log.Printf("route agent %s pf rconn to ctrl %q failed: %v", p.id, owner.keyLabel, serr)
		h.mu.Lock()
		if h.routes[childKey] == child {
			h.removeRouteLocked(childKey)
		}
		h.mu.Unlock()
		// 子路由删除已入队待发复位；若节点尚未登记在 h.agents（仅见于合成测试），直接补发
		if ap := h.getAgent(p.id); ap == nil {
			_ = p.send(&wa.Msg{T: "pfend", ID: agentChild, Cmd: "rst"})
		}
	}
}

// sweepRoutes 清理已过期的路由（删除父路由会级联清理子连接）。
func (h *hub) sweepRoutes() {
	now := h.clock()
	h.mu.Lock()
	var expired []routeKey
	for k, e := range h.routes {
		if !now.Before(e.expires) {
			expired = append(expired, k)
		}
	}
	for _, k := range expired {
		h.removeRouteLocked(k)
	}
	h.mu.Unlock()
	h.flushPfResets()
}

func (h *hub) dropPeerRoutesLocked(p *peer) {
	var keys []routeKey
	for k, e := range h.routes {
		if e.peer == p {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		h.removeRouteLocked(k)
	}
	delete(h.routeCount, p)
}

// dropAgentRoutesLocked 在节点断开时清理该节点的全部在途路由，避免重连后的同名节点复用旧归属。
func (h *hub) dropAgentRoutesLocked(agentID string) {
	var keys []routeKey
	for k, e := range h.routes {
		if e.agentID == agentID {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		h.removeRouteLocked(k)
	}
}

// routeJanitor 定期清理过期路由；stop 为 nil 时持续运行。
func (h *hub) routeJanitor(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			h.sweepRoutes()
		}
	}
}

// noteDropped 记录无归属可路由的 agent 消息（节流，避免大量刷日志）。
func (h *hub) noteDropped(agentID, typ, id string) {
	now := h.clock()
	h.mu.Lock()
	first := h.dropLogAt.IsZero()
	n := h.dropCount
	if first || now.Sub(h.dropLogAt) >= 5*time.Second {
		h.dropLogAt = now
		h.dropCount = 0
		h.mu.Unlock()
		if first {
			log.Printf("dropped unrouted agent message: agent=%s type=%s id=%s", agentID, typ, id)
		} else {
			log.Printf("dropped %d unrouted agent message(s) in the last 5s; latest agent=%s type=%s id=%s", n+1, agentID, typ, id)
		}
		return
	}
	h.dropCount++
	h.mu.Unlock()
}

// addAgent 注册 agent。若 base 已被占用（比如同一个 exe 跑了两份，默认 id 都是主机名），
// 不再踢掉旧连接（那会让两份实例互相抢占、永远在线），而是给新连接分配 base-2 / base-3。
func (h *hub) addAgent(p *peer, base string, info wa.AgentInfo) string {
	h.agentPublish.Lock()
	defer h.agentPublish.Unlock()
	h.mu.Lock()
	id := base
	if p.lease != nil && (!p.live() || base != p.lease.subject || h.agents[base] != nil) {
		h.mu.Unlock()
		return ""
	}
	for i := 2; ; i++ {
		if _, ok := h.agents[id]; !ok {
			break
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}
	p.id = id
	info.ID = id
	p.info = info
	if p.managed {
		// Negotiate the generation before publishing the node to any controller.
		if err := p.send(&wa.Msg{T: "hello_ack", ID: id, OK: true, State: wa.RegistryWork}); err != nil {
			h.mu.Unlock()
			return ""
		}
	}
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
	if p.lease == nil || p.live() {
		h.ctrls[p] = true
	}
	h.mu.Unlock()
}

func (h *hub) drop(p *peer) {
	if p.role == "agent" {
		h.agentPublish.Lock()
		defer h.agentPublish.Unlock()
	}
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
	h.ensureRoutesLocked()
	h.dropPeerRoutesLocked(p)
	if p.role == "agent" && p.id != "" {
		h.dropAgentRoutesLocked(p.id)
	}
	h.mu.Unlock()
	h.flushPfResets()
	if changed {
		h.broadcastAgents()
	}
}

func (h *hub) agentList() []wa.AgentInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]wa.AgentInfo, 0, len(h.agents))
	for _, p := range h.agents {
		if p.lease == nil || p.live() {
			out = append(out, p.info)
		}
	}
	return out
}

func (h *hub) sendAgentSnapshot(p *peer) {
	h.agentPublish.Lock()
	defer h.agentPublish.Unlock()
	_ = p.send(&wa.Msg{T: "agents", List: p.visibleAgents(h.agentList())})
}

// Caller holds agentPublish. Encode once outside the routing mutex.
func (h *hub) broadcastAgents() {
	h.mu.Lock()
	cp := make([]*peer, 0, len(h.ctrls))
	for p := range h.ctrls {
		cp = append(cp, p)
	}
	h.mu.Unlock()
	if len(cp) == 0 {
		return
	}
	list := h.agentList()
	var b []byte
	for _, p := range cp {
		if p.lease != nil {
			_ = p.send(&wa.Msg{T: "agents", List: p.visibleAgents(list)})
			continue
		}
		if b == nil {
			b = wa.EncodeMsg(&wa.Msg{T: "agents", List: list})
		}
		_ = p.enqueue(b)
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
	// 来源只按实际 TCP 对端判定；X-Real-IP/X-Forwarded-For 未经受信代理核实，
	// 不参与白名单判定、审计或日志（见 access.go）。
	clientIP, ipErr := peerClientIP(r.RemoteAddr)
	var reg *registry
	if h.auth != nil {
		reg = h.auth.reg
	}
	reqRole := r.Header.Get("X-CT-Role")
	if reg != nil && reqRole != "ctrl" && reqRole != "agent" {
		h.rejectAuth(w, http.StatusUnauthorized, "", clientIP, "unauthorized", "bad role")
		return
	}
	if reqRole != "ctrl" {
		reqRole = "agent"
	}
	// 控制端角色才套来源白名单；agent 来自任意内网/公网都可能，不限制。
	if reqRole == "ctrl" && !h.allowCtrlSource(w, reqRole, clientIP, ipErr) {
		return
	}
	keyEnt, ok := h.auth.verifyEntry(r.Header.Get("X-CT-Token"), reqRole, time.Now())
	if !ok {
		h.rejectAuth(w, http.StatusUnauthorized, reqRole, clientIP, "unauthorized", "bad token or role")
		return
	}
	if !h.acquireConn(w, reqRole, clientIP) {
		return
	}
	defer h.releaseConn(reqRole)

	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if !h.trackConn(c) {
		_ = c.Close()
		return
	}
	defer h.untrackConn(c)
	c.SetReadLimit(wa.MaxWSMessage) // 单帧上限 2MB，防止认证后的超大消息打爆内存
	p := makePeer(c)
	if reg != nil {
		if !reg.attach(h, p, keyEnt) {
			p.close()
			return
		}
		defer reg.detach(p)
		go p.writeGuarded()
	} else {
		go p.writeLoop()
	}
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
		p.close()
		h.drop(p)
	}()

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
		p.getCancel = first.State == wa.GetCancelCapability
		p.managed = reg != nil && first.Msg == wa.RegistryWork
		base := first.ID
		if reg != nil && base != p.lease.subject {
			return
		}
		if base == "" {
			base = first.Host
		}
		info := wa.AgentInfo{
			Host: first.Host, User: first.User, Arch: first.Arch, Ver: first.Ver,
			Elevated: first.OK, Integrity: first.Integrity, AdminGroup: first.AdminGroup,
			ElevationType: first.ElevType, Since: time.Now().Unix(),
		}
		id := h.addAgent(p, base, info)
		if reg != nil && id == "" {
			return
		}
		if id != base {
			log.Printf("agent id %q already online; registered this connection as %q", base, id)
		}
		h.audit.Log(hubAuditEntry{Event: "agent_online", Role: "agent", Actor: p.keyLabel, ClientIP: p.clientIP, Agent: id, Summary: info.User + "@" + info.Host})
		if !p.managed {
			_ = p.send(&wa.Msg{T: "hello_ack", ID: id, OK: true})
		}
		for {
			m, err := p.recv(c)
			if err != nil {
				return
			}
			if m == nil {
				continue
			}
			m.Agent = p.id
			if reg != nil && (!p.live() || m.T == "pf") {
				continue
			}
			if p.managed && m.T == wa.RegistryDone {
				h.workDone(p, m)
				continue
			}
			if m.T == "pf" && m.Cmd == "rconn" {
				h.handlePFRconn(p, m)
				continue
			}
			h.mu.Lock()
			entry := h.lookupAgentRouteLocked(p.id, m)
			if reg != nil && entry != nil && (h.agents[p.id] != p || !entry.peer.live() || !entry.peer.lease.allows(p.id, entry.operation) || !allowedReply(entry.operation, m.T) || !p.jobReply(entry, m)) {
				entry = nil
			}
			h.mu.Unlock()
			if entry == nil {
				h.flushPfResets()
				h.noteDropped(p.id, m.T, m.ID)
				continue
			}
			wire := m.ID
			m.ID = entry.clientID
			serr := entry.peer.sendFrom(p, m)
			h.finishAgentMsg(entry, m)
			if serr != nil {
				log.Printf("route agent %s msg %s id %q to ctrl %q failed: %v", p.id, m.T, entry.clientID, entry.peer.keyLabel, serr)
			}
			_ = wire
		}
	case "ctrl":
		if reqRole != "ctrl" {
			return
		}
		p.role = "ctrl"
		h.addCtrl(p)
		h.audit.Log(hubAuditEntry{Event: "ctrl_connect", Role: keyEnt.role, Actor: p.keyLabel, ClientIP: p.clientIP})
		h.sendAgentSnapshot(p)
		for {
			m, err := p.recv(c)
			if err != nil {
				return
			}
			if m == nil {
				continue
			}
			if reg != nil {
				reg.refresh()
				if !p.live() {
					return
				}
				switch m.T {
				case "list", "ctrl":
				case "kill":
					if !h.cancelOwned(p, m) {
						h.denyRegistry(p, m)
					}
					continue
				case "keys", "revoke":
					reg.manage(h, p, m)
					continue
				default:
					if !p.lease.allowsMessage(m) {
						h.denyRegistry(p, m)
						continue
					}
				}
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
			if h.disableShell && isShellMessageType(m.T) {
				h.audit.Log(hubAuditEntry{
					Event: "cmd_denied_shell", Role: keyEnt.role, Actor: p.keyLabel,
					ClientIP: p.clientIP, Agent: m.Agent, Action: m.T, ReqID: m.ID,
					Summary: auditSummaryForMsg(m), Reason: "interactive shell is disabled on this hub",
				})
				_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: "denied: interactive shell is disabled on this hub"})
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
				h.sendAgentSnapshot(p)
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
				if ferr := h.forwardCtrlMsg(p, m); ferr != nil {
					msg := ferr.Error()
					if errors.Is(ferr, errRelayTicketSend) {
						h.auditRelayTicketFailure(keyEnt.role, p, m, msg)
						continue
					}
					if msg != "agent offline" {
						h.audit.Log(hubAuditEntry{
							Event: "route_reject", Role: keyEnt.role, Actor: p.keyLabel,
							ClientIP: p.clientIP, Agent: m.Agent, Action: m.T, ReqID: m.ID,
							Summary: auditSummaryForMsg(m), Reason: msg,
						})
					}
					_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: msg})
					continue
				}
			}
		}
	}
}

func main() {
	registryOpts := registryOptions(flag.CommandLine)
	addr := flag.String("addr", "127.0.0.1:8082", "listen address")
	authHex := flag.String("auth", "", "comma separated hex HMAC key(s) for ctrl role (empty disables static key)")
	keysFile := flag.String("keysfile", "/etc/lykohub/keys", "per-target key registry: '<hexkey> <role> <label>' per line")
	stunAddr := flag.String("stun", "", "STUN/UDP relay listen addr, e.g. 0.0.0.0:3478 (empty disables)")
	allowFile := flag.String("allowfile", "/etc/lykohub/ctrl-allow", "CIDR list limiting ctrl role by actual TCP peer (unset default missing = allow all; explicitly set file must be readable with valid rules)")
	auditLog := flag.String("audit", os.Getenv("LYKOHUB_AUDIT_LOG"), "JSONL audit log path (empty or 'off' disables)")
	tlsCert := flag.String("tls-cert", "", "TLS certificate PEM file (minimum TLS 1.3)")
	tlsKey := flag.String("tls-key", "", "TLS private key PEM file")
	tlsSelfSign := flag.Bool("tls-selfsign", false, "serve TLS with a self-signed CA + server certificate (no -tls-cert/-tls-key needed)")
	tlsSelfSignOut := flag.String("tls-selfsign-out", "", "with -tls-selfsign: persist the certificate PEM here (private key stored at <path>.key); reused on restart. Empty = ephemeral in-memory certificate")
	tlsHosts := flag.String("tls-host", "", "comma separated extra hostnames/IPs for the -tls-selfsign certificate")
	allowPlaintext := flag.Bool("allow-plaintext", false, "explicitly allow serving plaintext ws:// on a non-loopback address (not recommended)")
	disableShell := flag.Bool("disable-shell", false, "globally deny interactive shell messages (shell_start/sin/shell_stop)")
	relaySecretFlag := flag.String("relay-secret", os.Getenv("LYKOHUB_RELAY_SECRET"), "hex secret (>=16 bytes) for signing UDP relay JOIN tickets; empty = random per start")
	maxAgentsFlag := flag.Int("max-agents", defaultMaxAgents, "max concurrent agent connections (0 = unlimited)")
	maxCtrlsFlag := flag.Int("max-ctrls", defaultMaxCtrls, "max concurrent controller connections (0 = unlimited)")
	flag.Parse()
	if *maxAgentsFlag < 0 || *maxCtrlsFlag < 0 {
		log.Fatal("max-agents and max-ctrls must be >= 0")
	}
	allowExplicit, legacyExplicit := false, false
	flag.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "registry") && registryOpts.path == "" {
			log.Fatal("explicit registry flag requires -registry path")
		}
		if f.Name == "keysfile" || f.Name == "auth" {
			legacyExplicit = true
		}
		if f.Name == "allowfile" {
			allowExplicit = true
		}
	})

	if err := registryOpts.validate(legacyExplicit, *auditLog); err != nil {
		log.Fatal(err)
	}
	if registryOpts.op != "" {
		if err := registryOpts.run(os.Stdout, newHubAuditLogger(*auditLog)); err != nil {
			log.Fatal(err)
		}
		return
	}
	relaySecret, rserr := loadRelaySecret(*relaySecretFlag)
	if rserr != nil {
		log.Fatalf("relay-secret: %v", rserr)
	}

	h := &hub{
		agents:          map[string]*peer{},
		ctrls:           map[*peer]bool{},
		routes:          map[routeKey]*routeEntry{},
		clientIndex:     map[routeKey]string{},
		childAgentIndex: map[routeKey]string{},
		children:        map[string]map[string]struct{}{},
		routeCount:      map[*peer]int{},
		audit:           newHubAuditLogger(*auditLog),
		disableShell:    *disableShell,
		relaySecret:     relaySecret,
		maxAgents:       *maxAgentsFlag,
		maxCtrls:        *maxCtrlsFlag,
	}
	go h.routeJanitor(nil)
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
	if registryOpts.path != "" {
		reg, err := openRegistry(registryOpts.path, registryOpts.key)
		if err != nil {
			log.Fatal(err)
		}
		tc = &tokenChecker{reg: reg}
		stop := make(chan struct{})
		defer close(stop)
		go reg.watch(stop)
	}
	h.auth = tc
	var accessErr error
	h.access, accessErr = resolveAccessPolicy(*allowFile, allowExplicit)
	if accessErr != nil {
		log.Fatalf("ctrl-allowfile: %v", accessErr)
	}
	if h.access.warning != "" {
		log.Printf("WARNING: ctrl-allowfile: %s", h.access.warning)
	}
	if h.access.invalidLines > 0 {
		log.Printf("WARNING: ctrl-allowfile %s: ignored %d invalid line(s)", h.access.path, h.access.invalidLines)
	}
	stopRelay := func() {}
	if *stunAddr != "" {
		stopRelay = startSTUN(*stunAddr, relaySecret)
	}
	if tc.reg == nil {
		log.Printf("auth keys loaded: %d static(ctrl), %d from %s", len(tc.static), len(tc.readFileEntriesFresh()), *keysFile)
	} else {
		log.Print("strict registry enabled; legacy keys disabled")
	}
	if *tlsSelfSign && (*tlsCert != "" || *tlsKey != "") {
		log.Fatal("-tls-selfsign cannot be combined with -tls-cert/-tls-key")
	}
	listening := func() {
		log.Printf("lykohub listening on %s (token=%v, ctrl-allow=%d entries, ctrl-allow-enabled=%v, audit=%v)", *addr, h.auth != nil, len(h.access.entries), h.access.configured, h.audit != nil)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.ws(w, r)
	})
	mux.HandleFunc("/healthz", h.healthz)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	switch {
	case *tlsSelfSign:
		hosts := selfSignHosts(*addr, *tlsHosts)
		var (
			cert     tls.Certificate
			fp       string
			loaded   bool
			serr     error
			certPath = strings.TrimSpace(*tlsSelfSignOut)
		)
		if certPath != "" {
			cert, _, fp, loaded, serr = wa.LoadOrCreateSelfSigned(certPath, certPath+".key", hosts)
			if serr != nil {
				log.Fatalf("tls-selfsign: %v", serr)
			}
			if loaded {
				log.Printf("TLS self-signed certificate loaded from %s (key %s.key, sha256 %s)", certPath, certPath, fp)
			} else {
				log.Printf("TLS self-signed certificate created: %s (key %s.key, sha256 %s)", certPath, certPath, fp)
			}
			log.Printf("clients must connect with wss:// and --ca-cert %s", certPath)
		} else {
			cert, _, fp, serr = wa.GenerateSelfSignedCert(hosts)
			if serr != nil {
				log.Fatalf("tls-selfsign: %v", serr)
			}
			log.Printf("TLS ephemeral self-signed certificate sha256 %s; pass -tls-selfsign-out <cert.pem> to persist one for --ca-cert", fp)
		}
		srv.TLSConfig = wa.ServerTLSConfig()
		srv.TLSConfig.Certificates = []tls.Certificate{cert}
		listening()
		runServer(srv, h, true, "", "", stopRelay)
	case *tlsCert != "" || *tlsKey != "":
		if *tlsCert == "" || *tlsKey == "" {
			log.Fatal("both -tls-cert and -tls-key are required")
		}
		srv.TLSConfig = wa.ServerTLSConfig()
		listening()
		runServer(srv, h, true, *tlsCert, *tlsKey, stopRelay)
	default:
		if !addrIsLoopback(*addr) && !*allowPlaintext {
			log.Fatal("refusing to serve plaintext ws:// on a non-loopback address: configure -tls-cert/-tls-key or -tls-selfsign (or explicitly pass -allow-plaintext)")
		}
		log.Printf("WARNING: serving plaintext ws:// WITHOUT TLS (loopback or -allow-plaintext). Use -tls-cert/-tls-key or -tls-selfsign. " +
			"If a reverse proxy handles TLS, it must use L4 TCP passthrough, not TLS termination.")
		listening()
		runServer(srv, h, false, "", "", stopRelay)
	}
}
