package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// N1.1 B3：显式请求订阅生命周期（先登记，再发送，直到终态才释放）。
//
// 迁移后的请求（exec/job/WSS get/put/tar/单应答命令/REPL exec 等）在发送前
// 通过 ctl.nextRequestID + ctl.openRequest 登记唯一订阅；routeMsg 只把匹配该
// 请求 ID、允许类型与来源的帧投递给登记对象。释放后同一 ID 的迟到帧只计数
// 丢弃：不惰性创建路由、不复活订阅、不镜像进 REPL msgCh。
//
// Stream consumers use the same limits via streamInbox. No late frame creates a mailbox.

const (
	// trackedRequestPrefix 标记已迁移请求的本地 ID 前缀：newRequestID 生成形如
	// "rq-e-<tag>-<seq>" 的 ID（hub 限制 128 字节，实际长度约 16–24）。
	trackedRequestPrefix = "rq-"

	// subscription 默认队列上限：按消息数与近似字节数双重有界。单个 WSS fchunk
	// 最大约 1.37 MiB（base64），8 MiB 字节上限足以容纳大块下载且保持有界。
	defaultSubMaxMsgs  = 1024
	defaultSubMaxBytes = 32 << 20
)

var (
	errDuplicateRequest = errors.New("request id already active")
	errRequestReleased  = errors.New("request already released")
	errSubscriptionFull = errors.New("request response queue full")
)

func isTrackedRequestID(id string) bool {
	return strings.HasPrefix(id, trackedRequestPrefix)
}

// nextRequestID returns a new locally identifiable request ID. It is allocated
// before sending, so the subscription can be registered first.
func (c *ctl) nextRequestID(kind string) string {
	return trackedRequestPrefix + c.nextID(kind)
}

// request is one registered request subscription. It has a single consumer
// (next/wait/tryRecv are not safe for concurrent consumers) while delivery is
// serialized by c.mu-free routeMsg calls and guarded by request.mu.
type request struct {
	c        *ctl
	id       string
	agent    string
	allowed  map[string]struct{} // empty/nil means any non-"agents" type
	maxMsgs  int
	maxBytes int

	mu              sync.Mutex
	queue           []wa.Msg
	bytes           int
	failure         error
	released        bool
	pendingChildren map[string]*request // reverse listener only, protected by c.routeMu
	changed         chan struct{}       // broadcast: closed/replaced on every state change
}

// waMsgSize is a bounded, deterministic approximation of a frame's footprint
// for the subscription byte budget (strings + slice lengths + fixed overhead).
func waMsgSize(m wa.Msg) int {
	n := 64
	n += len(m.T) + len(m.ID) + len(m.Agent) + len(m.Cmd) + len(m.Path) + len(m.D) + len(m.E)
	n += len(m.Msg) + len(m.Host) + len(m.User) + len(m.Arch) + len(m.Ver) + len(m.State)
	n += len(m.SHA256) + len(m.Integrity) + len(m.ElevType) + len(m.Job)
	for _, j := range m.Jobs {
		n += len(j.Job) + len(j.State) + len(j.Cmd) + 32
	}
	for _, e := range m.Entries {
		n += len(e.Name) + 32
	}
	for _, a := range m.List {
		n += len(a.ID) + len(a.User) + len(a.Host) + len(a.Arch) + len(a.Ver) + 64
	}
	return n
}

func (r *request) broadcastLocked() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// deliver validates and enqueues one routed frame. It returns false when the
// frame was not queued (wrong ID/source/type, released request, already failed,
// or queue overflow). On overflow the request fails explicitly so a waiter can
// never process earlier partial data and report success.
func (r *request) deliver(m wa.Msg) bool {
	if m.ID != r.id || m.T == "agents" {
		return false
	}
	if r.agent != "" && m.Agent != "" && m.Agent != r.agent {
		return false
	}
	if len(r.allowed) > 0 {
		if _, ok := r.allowed[m.T]; !ok {
			return false
		}
	}
	size := waMsgSize(m)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released || r.failure != nil {
		return false
	}
	if len(r.queue) >= r.maxMsgs || r.bytes+size > r.maxBytes {
		r.failure = fmt.Errorf("%w for request %s (queued %d msgs / %d bytes; limits %d/%d)",
			errSubscriptionFull, r.id, len(r.queue), r.bytes, r.maxMsgs, r.maxBytes)
		r.queue = nil
		r.bytes = 0
		r.broadcastLocked()
		return false
	}
	r.queue = append(r.queue, m)
	r.bytes += size
	r.broadcastLocked()
	return true
}

// changedChan returns the current broadcast channel so select-based consumers
// (for example the REPL exec loop that also waits on timeout/interrupt events)
// can wake on delivery without blocking in next().
func (r *request) changedChan() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.changed
}

// tryRecv drains one queued frame without blocking, or reports a sticky
// failure/release. A failed subscription always fails first, discarding any
// partially queued data, so lost frames can never be reported as success.
func (r *request) tryRecv() (*wa.Msg, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failure != nil {
		return nil, false, r.failure
	}
	if r.released {
		return nil, false, errRequestReleased
	}
	if len(r.queue) == 0 {
		return nil, false, nil
	}
	m := r.popLocked()
	return &m, true, nil
}

// popLocked releases reference fields before slicing. The queue may keep
// the backing array alive long after these bytes leave the logical budget.
func (r *request) popLocked() wa.Msg {
	m := r.queue[0]
	r.queue[0] = wa.Msg{}
	r.queue = r.queue[1:]
	r.bytes -= waMsgSize(m)
	r.broadcastLocked()
	return m
}

// next waits for the next accepted frame of this request until budget expires,
// the request fails/is released, or the connection generation closes. Frames
// already queued when the connection closes are delivered first.
func (r *request) next(b waitBudget) (*wa.Msg, error) {
	if !b.valid() {
		return nil, errBudgetExpired
	}
	var timer budgetTimer
	var dl <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		r.mu.Lock()
		if r.failure != nil {
			err := r.failure
			r.mu.Unlock()
			return nil, err
		}
		if r.released {
			r.mu.Unlock()
			return nil, errRequestReleased
		}
		if len(r.queue) > 0 {
			m := r.popLocked()
			r.mu.Unlock()
			return &m, nil
		}
		changed := r.changed
		r.mu.Unlock()
		if b.expired() {
			return nil, errTimeout
		}
		if r.c.doneClosed() {
			return nil, errConnClosed
		}
		if timer == nil && b.kind == budgetDeadline {
			timer = b.clock().After(b.remaining())
			dl = timer.C()
		}
		select {
		case <-changed:
		case <-r.c.doneCh:
			// Loop: drain queued frames first, then report the disconnect.
		case <-dl:
			return nil, errTimeout
		}
	}
}

// wait returns the next frame whose type is in types (any allowed type when
// types is empty). Non-matching frames are consumed and ignored, mirroring the
// old waitMsgUntil type filter for multi-phase protocols (fack -> fend).
func (r *request) wait(b waitBudget, types ...string) (*wa.Msg, error) {
	for {
		m, err := r.next(b)
		if err != nil {
			return nil, err
		}
		if len(types) == 0 {
			return m, nil
		}
		for _, t := range types {
			if m.T == t {
				return m, nil
			}
		}
	}
}

// release marks the request released and removes the same subscription object
// from the ctl registry while holding routeMu (same lock order as openRequest
// adoption: routeMu -> request.mu). Marking released before the map entry is
// removed closes the old window where routeMsg could look up the request, have
// it unlinked, enqueue a frame that release then silently cleared without
// counting it as dropped. Now any deliver after release observes released and
// is counted by routeMsg as a dropped frame. It is idempotent and never closes
// the queue or any channel that routeMsg may still deliver to.
func (r *request) release() {
	if r == nil {
		return
	}
	r.c.routeMu.Lock()
	r.mu.Lock()
	if !r.released {
		r.released = true
		r.queue = nil
		r.bytes = 0
		r.broadcastLocked()
	}
	r.mu.Unlock()
	children := r.pendingChildren
	r.pendingChildren = nil
	if cur := r.c.requests[r.id]; cur == r {
		delete(r.c.requests, r.id)
	}
	r.c.routeMu.Unlock()
	for _, child := range children {
		child.release()
	}
}

// openRequest registers a request subscription before its first frame is sent.
// Duplicate active IDs (tracked or legacy-active) are rejected. A pre-registered
// legacy routeEnt with refs==0 (tests and pre-B3 ctl literals) is adopted by
// draining its buffered frames and removing the legacy entry, so no frame is
// left in a lazy mailbox.
func (c *ctl) openRequest(id, agentID string, allowed ...string) (*request, error) {
	return c.openRequestWithLimits(id, agentID, 0, 0, allowed...)
}

// openRequestWithLimits registers a tracked request using explicit queue limits
// when provided. Zero limits keep the existing c.subMaxMsgs/c.subMaxBytes test
// overrides and defaults; positive limits are used for session classes such as
// raw shell that need a larger (but still bounded) reorder buffer.
func (c *ctl) openRequestWithLimits(id, agentID string, limitMsgs, limitBytes int, allowed ...string) (*request, error) {
	if id == "" {
		return nil, errors.New("request id is empty")
	}
	if len(id) > 128 {
		return nil, fmt.Errorf("request id too long: %d bytes", len(id))
	}
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	if c.requests == nil {
		c.requests = map[string]*request{}
	}
	if _, exists := c.requests[id]; exists {
		return nil, fmt.Errorf("%w: %s", errDuplicateRequest, id)
	}
	if e := c.routes[id]; e != nil && e.refs > 0 {
		return nil, fmt.Errorf("%w: %s (legacy subscription active)", errDuplicateRequest, id)
	}
	var adopted []wa.Msg
	adopt := func(key string) {
		e := c.routes[key]
		if e == nil || e.refs > 0 {
			return
		}
		delete(c.routes, key)
		if e.ch == nil {
			return
		}
		for {
			select {
			case m := <-e.ch:
				adopted = append(adopted, m)
			default:
				return
			}
		}
	}
	if isTrackedRequestID(id) {
		adopt(strings.TrimPrefix(id, trackedRequestPrefix))
	}
	adopt(id)

	maxMsgs, maxBytes := limitMsgs, limitBytes
	if maxMsgs <= 0 {
		maxMsgs = c.subMaxMsgs
	}
	if maxBytes <= 0 {
		maxBytes = c.subMaxBytes
	}
	if maxMsgs <= 0 {
		maxMsgs = defaultSubMaxMsgs
	}
	if maxBytes <= 0 {
		maxBytes = defaultSubMaxBytes
	}
	req := &request{
		c: c, id: id, agent: agentID,
		maxMsgs: maxMsgs, maxBytes: maxBytes,
		changed: make(chan struct{}),
	}
	if len(allowed) > 0 {
		req.allowed = make(map[string]struct{}, len(allowed)+1)
		for _, t := range allowed {
			if t == "" || t == "agents" {
				continue
			}
			req.allowed[t] = struct{}{}
		}
		// Hub-generated route errors carry type "err"; always accept them so a
		// protocol error is reported instead of silently timing out.
		req.allowed["err"] = struct{}{}
	}
	c.requests[id] = req
	for _, m := range adopted {
		m.ID = id
		if !req.deliver(m) {
			c.noteDroppedFrame()
		}
	}
	return req, nil
}

// activeRequestCount reports the number of active tracked subscriptions.
func (c *ctl) activeRequestCount() int {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	return len(c.requests)
}

func (c *ctl) noteDroppedFrame() {
	c.droppedFrames.Add(1)
}

// droppedFrameCount counts frames rejected for tracked requests: late frames
// for released/unknown tracked IDs, wrong source/type, and overflow drops.
func (c *ctl) droppedFrameCount() int64 {
	return c.droppedFrames.Load()
}

// compile-time assertion that atomic is used (keeps the import explicit).
var _ = atomic.Int64{}
