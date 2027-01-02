package main

import (
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// fastPool caches established UDP direct/UDP-relay links per agent. B6:
//   - ownership is explicit (one linkLease per consumer, release/drop at most once);
//   - lease/adopt validate connection generation, target, agent identity epoch and
//     path policy;
//   - links that may carry residual/late signaling, changed generation/identity,
//     unfinished streams or failed teardown are quarantined and closed, never
//     returned to the pool.
//
// IMPORTANT (N1.5 measurement): Cmd:"file" has no per-operation nonce and the
// node's done/err frames do not echo one. Draining a channel cannot exclude a
// future late frame, so isolation between two business operations on one reused
// link cannot be proven. Production therefore leaves reuse disabled
// (reuseEnabled=false) and closes links after each attempt; the resulting
// handshake/punch cost is the recorded loss for N1.5. The pool still implements
// and tests the guarded lease/adopt/release/drop contract so reuse can be enabled
// only after an isolation proof exists.
const (
	maxLinksPerAgent = 8
	linkIdleTTL      = 55 * time.Second
)

// ctlGeneration identifies one controller connection generation: the exact ctl
// instance plus its websocket conn and doneCh generation.
type ctlGeneration struct {
	ctl    *ctl
	conn   *websocket.Conn
	doneCh chan struct{}
}

func (c *ctl) currentGeneration() ctlGeneration {
	if c == nil {
		return ctlGeneration{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return ctlGeneration{ctl: c, conn: c.conn, doneCh: c.doneCh}
}

// validFor reports whether g is still the live connection generation of c.
func (g ctlGeneration) validFor(c *ctl) bool {
	if c == nil || g.ctl != c {
		return false
	}
	if c.doneClosed() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn == g.conn && c.doneCh == g.doneCh && !c.writeBroken
}

// agentSince returns the hub-advertised online epoch for agentID. When the
// controller has no stable identity observation, ok is false (reuse fails
// closed: a same-named reconnect cannot be distinguished, so it is not reused).
func (c *ctl) agentSince(agentID string) (int64, bool) {
	if c == nil || agentID == "" {
		return 0, false
	}
	c.agMu.Lock()
	defer c.agMu.Unlock()
	for _, a := range c.agents {
		if a.ID == agentID {
			return a.Since, true
		}
	}
	return 0, false
}

type fastLink struct {
	p       *wa.P2P
	agentID string
	id      string
	ch      chan wa.Msg
	inbox   *streamInbox
	mode    string // direct | udp-relay

	// closeFn is an instance seam; when set it replaces stop/unsubscribe/p.Close
	// (used by ownership tests with synthetic links).
	closeFn func()

	// Frozen binding of the link to one controller generation / agent identity.
	gen        ctlGeneration
	agentSince int64
	reusable   bool // isolation proof required; production links are never reusable

	// Guarded by the owning pool.mu (or private for un-pooled links).
	inPool     bool
	busy       bool
	closed     bool
	leaseToken uint64
	lastUse    time.Time
	closeOnce  sync.Once
}

// close releases the subscription/session once. It must only be called after any
// stream worker using the link has exited (B6 ownership order).
func (l *fastLink) close(c *ctl) {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		if l.closeFn != nil {
			l.closeFn()
			return
		}
		if c != nil && l.id != "" {
			_, _ = c.writeTracked(c.deadlineBudget(2*time.Second), &wa.Msg{T: "p2p", Agent: l.agentID, ID: l.id, Cmd: "stop"})
		}
		l.inbox.release()
		if l.p != nil {
			l.p.Close()
		}
	})
}

type fastPool struct {
	c     *ctl
	mu    sync.Mutex
	links map[string][]*fastLink
	stop  chan struct{}
	nowFn func() time.Time
	seq   uint64
	// reuseEnabled is the per-instance opt-in for cross-operation link reuse.
	// Default false (see header): Cmd:"file" has no receipt sequence.
	reuseEnabled bool
}

func (c *ctl) getPool() *fastPool {
	c.poolOnce.Do(func() {
		p := &fastPool{c: c, links: map[string][]*fastLink{}, stop: c.doneCh}
		c.linkPool = p
		go p.janitor()
	})
	return c.linkPool
}

func (p *fastPool) now() time.Time {
	if p != nil && p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *fastPool) janitor() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			p.sweep(now)
		}
	}
}

// sweep quarantines idle links that expired or whose generation/identity/reuse
// eligibility can no longer be proven. Busy links are never reclaimed (a holder
// still owns them); they are dropped only through their lease/owner release.
func (p *fastPool) sweep(now time.Time) {
	if p == nil {
		return
	}
	var expired []*fastLink
	p.mu.Lock()
	for aid, ls := range p.links {
		keep := ls[:0]
		for _, l := range ls {
			if l == nil || l.closed {
				continue
			}
			if l.busy {
				keep = append(keep, l)
				continue
			}
			bad := !l.reusable || !p.reuseEnabled || l.mode == "" || l.agentID == "" ||
				!l.gen.validFor(p.c) || now.Sub(l.lastUse) > linkIdleTTL
			if !bad {
				if since, ok := p.c.agentSince(l.agentID); !ok || since != l.agentSince {
					bad = true
				}
			}
			if bad {
				l.closed = true
				expired = append(expired, l)
				continue
			}
			keep = append(keep, l)
		}
		if len(keep) == 0 {
			delete(p.links, aid)
		} else {
			p.links[aid] = keep
		}
	}
	p.mu.Unlock()
	for _, l := range expired {
		l.close(p.c)
	}
}

// adopt transfers ownership of l (including its subscription/channel) into the
// pool. It returns false only when l is nil or already owned (caller still owns
// and closes). When the link is not safely reusable (production default,
// invalid generation/identity, pool full) the pool consumes ownership and closes
// it exactly once instead of retaining it.
func (p *fastPool) adopt(l *fastLink) bool {
	if p == nil || l == nil {
		return false
	}
	p.mu.Lock()
	if l.inPool || l.closed {
		p.mu.Unlock()
		return false
	}
	keep := p.c != nil && p.reuseEnabled && l.reusable && l.agentID != "" && l.mode != "" &&
		(l.p != nil || l.closeFn != nil) && l.gen.validFor(p.c) && len(l.ch) == 0 &&
		len(p.links[l.agentID]) < maxLinksPerAgent
	if keep {
		if since, ok := p.c.agentSince(l.agentID); !ok || since != l.agentSince {
			keep = false
		}
	}
	if keep {
		l.inPool = true
		l.busy = false
		l.lastUse = p.now()
		p.links[l.agentID] = append(p.links[l.agentID], l)
		p.mu.Unlock()
		return true
	}
	// Pool takes ownership and closes immediately: never leave a non-reusable or
	// stale link reachable by a future lease.
	l.inPool = true
	l.closed = true
	p.mu.Unlock()
	l.close(p.c)
	return true
}

// linkLease represents one exclusive consumer of a pooled link. release/drop may
// be called at most once; stale handles never affect a later lease of the link.
type linkLease struct {
	pool  *fastPool
	link  *fastLink
	token uint64
	mu    sync.Mutex
	done  bool
}

// release returns the lease: healthy=true makes the link eligible to be idle in
// the pool again (only if generation/identity/reuse checks still pass); any
// anomaly drops and closes it. release may be called once per lease.
func (ls *linkLease) release(healthy bool) {
	if ls == nil {
		return
	}
	ls.mu.Lock()
	if ls.done {
		ls.mu.Unlock()
		return
	}
	ls.done = true
	ls.mu.Unlock()
	ls.pool.finishLease(ls, healthy)
}

func (ls *linkLease) drop() { ls.release(false) }

func (p *fastPool) finishLease(ls *linkLease, healthy bool) {
	if p == nil || ls == nil || ls.link == nil {
		return
	}
	l := ls.link
	shouldClose := false
	p.mu.Lock()
	if l.inPool && !l.closed && l.leaseToken == ls.token {
		valid := healthy && p.reuseEnabled && l.reusable && l.mode != "" && l.agentID != "" &&
			(l.p != nil || l.closeFn != nil) && l.gen.validFor(p.c)
		if valid {
			if since, ok := p.c.agentSince(l.agentID); !ok || since != l.agentSince {
				valid = false
			}
		}
		if valid {
			l.busy = false
			l.lastUse = p.now()
			l.leaseToken = 0
		} else {
			l.closed = true
			l.busy = false
			shouldClose = true
			keep := p.links[l.agentID][:0]
			for _, x := range p.links[l.agentID] {
				if x != l && x != nil && !x.closed {
					keep = append(keep, x)
				}
			}
			if len(keep) == 0 {
				delete(p.links, l.agentID)
			} else {
				p.links[l.agentID] = keep
			}
		}
	}
	p.mu.Unlock()
	if shouldClose {
		l.close(p.c)
	}
}

// leaseFor is the guarded lease used for production reuse (once enabled): it
// requires the current connection generation, exact agent ID, the hub-advertised
// agent online epoch, path policy compatibility and a reusable/isolated link.
func (p *fastPool) leaseFor(agentID string, pol pathPolicy, gen ctlGeneration, since int64) *linkLease {
	if p == nil || p.c == nil || !p.reuseEnabled || pol.RelayOnly || agentID == "" {
		return nil
	}
	var expired []*fastLink
	var lease *linkLease
	p.mu.Lock()
	now := p.now()
	for _, l := range p.links[agentID] {
		if l == nil || l.closed || l.busy {
			continue
		}
		if !l.reusable || l.agentID != agentID || l.mode == "" || !l.gen.validFor(p.c) ||
			(l.p == nil && l.closeFn == nil) || len(l.ch) > 0 {
			// Any queued frame (e.g. a late done/err from a previous operation)
			// means isolation cannot be assumed: quarantine instead of handing
			// this link to a new consumer.
			l.closed = true
			expired = append(expired, l)
			continue
		}
		if pol.URelayOnly && l.mode != "udp-relay" {
			continue
		}
		if l.mode != "direct" && l.mode != "udp-relay" {
			l.closed = true
			expired = append(expired, l)
			continue
		}
		curSince, ok := p.c.agentSince(agentID)
		if !ok || l.agentSince != since || curSince != since || l.gen != gen {
			// Generation changed / same-name agent re-online with a new epoch /
			// unknown identity: quarantine instead of handing to a new consumer.
			l.closed = true
			expired = append(expired, l)
			continue
		}
		if now.Sub(l.lastUse) > linkIdleTTL {
			l.closed = true
			expired = append(expired, l)
			continue
		}
		p.seq++
		l.leaseToken = p.seq
		l.busy = true
		l.lastUse = now
		lease = &linkLease{pool: p, link: l, token: p.seq}
		break
	}
	if len(expired) > 0 {
		keep := p.links[agentID][:0]
		for _, l := range p.links[agentID] {
			if l != nil && !l.closed {
				keep = append(keep, l)
			}
		}
		if len(keep) == 0 {
			delete(p.links, agentID)
		} else {
			p.links[agentID] = keep
		}
	}
	p.mu.Unlock()
	for _, l := range expired {
		l.close(p.c)
	}
	return lease
}

// leaseWithPolicy is the legacy test/fixture helper (B1 policy tests construct
// synthetic links without a real ctl/generation). Production p2pRun uses
// leaseFor (gated by reuseEnabled). It never leases a closed/expired link and
// respects --relay/--urelay mode restrictions.
func (p *fastPool) leaseWithPolicy(agentID string, pol pathPolicy) *fastLink {
	if p == nil || pol.RelayOnly {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for _, l := range p.links[agentID] {
		if l == nil || l.closed || l.busy || now.Sub(l.lastUse) > linkIdleTTL {
			continue
		}
		if pol.URelayOnly && l.mode != "udp-relay" {
			continue
		}
		l.busy = true
		l.lastUse = now
		return l
	}
	return nil
}
