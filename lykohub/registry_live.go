package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"reflect"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

func (r *registry) entries(now int64) []keyEntry {
	r.refresh()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blocked {
		return nil
	}
	entries := make([]keyEntry, 0, len(r.data.Credentials))
	for _, c := range r.data.Credentials {
		if !c.live(now) {
			continue
		}
		key, err := hex.DecodeString(c.Secret)
		if err != nil {
			continue
		}
		entries = append(entries, keyEntry{key: key, role: c.Purpose, label: c.ID, revision: r.data.Revision})
	}
	return entries
}

func (r *registry) attach(h *hub, p *peer, k keyEntry) bool {
	r.refresh()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blocked || r.data.Revision != k.revision {
		return false
	}
	l := r.data.lease(k.label, time.Now().Unix())
	if l == nil || l.purpose != k.role {
		return false
	}
	p.lease = l
	p.ownerHub = h
	p.guarded = make(chan guardedFrame, 2048)
	r.sessions[p] = true
	if l.expires != 0 && (r.nextExpiry == 0 || l.expires < r.nextExpiry) {
		r.nextExpiry = l.expires
	}
	return true
}
func (r *registry) detach(p *peer) {
	p.drainWrites()
	r.mu.Lock()
	delete(r.sessions, p)
	r.mu.Unlock()
}

func (p *peer) live() bool {
	return p != nil && !p.closed.Load() && (p.lease == nil || p.lease.expires == 0 || time.Now().Unix() < p.lease.expires)
}

// No hub routing lock is held while waiting for a registry transaction.
// Existing peers are never upgraded in place. Closing a changed lease also
// invalidates its frames already queued on a different, healthy peer.
func (r *registry) reconcileLocked(now int64) {
	r.nextExpiry = 0
	var retired []*peer
	for p := range r.sessions {
		if !r.blocked && p.live() && reflect.DeepEqual(p.lease, r.data.lease(p.lease.id, now)) {
			if exp := p.lease.expires; exp != 0 && (r.nextExpiry == 0 || exp < r.nextExpiry) {
				r.nextExpiry = exp
			}
			continue
		}
		delete(r.sessions, p)
		p.close()
		retired = append(retired, p)
	}
	// Fence all sources first. A late dispatch cannot insert a job
	// behind the scan for an already-revoked owner.
	for p := range r.sessions {
		if p.lease.purpose == "agent" {
			r.reconcileJobsLocked(p, now)
		}
	}
	// Fence every affected peer before waiting on any one slow destination.
	for _, p := range retired {
		p.drainWrites()
		h := p.ownerHub
		h.mu.Lock()
		h.ensureRoutesLocked()
		h.dropPeerRoutesLocked(p)
		if p.lease.purpose == "agent" && h.agents[p.lease.subject] == p {
			h.dropAgentRoutesLocked(p.lease.subject)
		}
		h.mu.Unlock()
		h.flushPfResets()
		h.audit.Log(hubAuditEntry{Event: "registry_disconnect", Actor: p.lease.id, Role: p.lease.purpose, Summary: fmt.Sprintf("revision=%d hubDenied=true nodeCleanup=unknown", r.data.Revision)})
	}
}

// The original owner is checked both at enqueue and at socket dequeue. Bytes
// already accepted by a socket cannot be recalled or counted as node cleanup.
type guardedFrame struct {
	data   []byte
	source *peer
}

func (p *peer) sendFrom(source *peer, m *wa.Msg) error {
	if p.lease == nil {
		return p.send(m)
	}
	return p.enqueueFrom(source, wa.EncodeMsg(m))
}

func (p *peer) writeGuarded() {
	defer p.close()
	for {
		select {
		case <-p.done:
			return
		case frame := <-p.guarded:
			p.queuedBytes.Add(-int64(len(frame.data)))
			if !p.live() {
				return
			}
			if err := p.writeFrame(frame); err != nil {
				return
			}
		}
	}
}

// Only the transport writer owns a read lock. It never waits for the hub
// or registry while holding it. The socket deadline bounds the drain.
func (p *peer) writeFrame(frame guardedFrame) error {
	if src := frame.source; src != nil {
		src.writeFence.RLock()
		if !src.live() {
			src.writeFence.RUnlock()
			if p.managed {
				p.discardWork(frame.data)
			}
			return nil
		}
		defer src.writeFence.RUnlock()
	}
	if err := p.conn.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	return p.conn.WriteMessage(websocket.BinaryMessage, frame.data)
}

func (p *peer) drainWrites() {
	p.writeFence.Lock()
	p.writeFence.Unlock()
}

func (p *peer) visibleAgents(list []wa.AgentInfo) []wa.AgentInfo {
	if p.lease == nil {
		return list
	}
	out := make([]wa.AgentInfo, 0)
	for _, a := range list {
		if p.lease.allows(a.ID, "visible") {
			out = append(out, a)
		}
	}
	return out
}

func (r *registry) watch(stop <-chan struct{}) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			r.refresh()
		case <-stop:
			return
		}
	}
}

func (l *accessLease) manages(c *credential, op string) bool {
	if c == nil {
		return false
	}
	// Controller credentials require an explicitly global admin grant. A
	// scoped admin may only manage agent identities in the same grant.
	if c.Purpose == "ctrl" {
		return l.allows("", op)
	}
	return l.allows(c.Subject, op)
}

func (r *registry) keysLocked(p *peer) string {
	list := []keyInfo{}
	for i := range r.data.Credentials {
		c := &r.data.Credentials[i]
		if c.live(time.Now().Unix()) && p.lease.manages(c, "keys") {
			list = append(list, keyInfo{Label: c.Label, Role: c.Purpose, Prefix: c.ID, Where: c.Subject})
		}
	}
	b, _ := json.Marshal(list)
	return string(b)
}

const registryDenied = "denied: operation unavailable"

func (h *hub) denyRegistry(p *peer, m *wa.Msg) {
	h.audit.Log(hubAuditEntry{Event: "registry_denied", Actor: p.keyLabel, Action: m.T, Agent: m.Agent, ReqID: m.ID, Reason: registryDenied})
	_ = p.send(&wa.Msg{T: "err", ID: m.ID, Msg: registryDenied})
}

func (r *registry) manage(h *hub, p *peer, m *wa.Msg) {
	var reply func()
	r.mu.Lock()
	defer func() {
		r.mu.Unlock()
		if reply != nil {
			reply()
		}
	}()
	if r.blocked || !p.live() || !r.sessions[p] || m.ID == "" {
		h.denyRegistry(p, m)
		return
	}
	if m.T == "keys" {
		permitted := false
		for _, rule := range p.lease.rules {
			if rule.role != wa.RoleAdmin {
				continue
			}
			if p.lease.allows("", "keys") {
				permitted = true
				break
			}
			for id := range rule.nodes {
				if p.lease.allows(id, "keys") {
					permitted = true
					break
				}
			}
		}
		if !permitted {
			h.denyRegistry(p, m)
			return
		}
		h.audit.Log(hubAuditEntry{Event: "registry_list", Actor: p.keyLabel, ReqID: m.ID})
		_ = p.send(&wa.Msg{T: "keys", ID: m.ID, OK: true, D: r.keysLocked(p)})
		return
	}
	target := r.data.find(m.Msg)
	if m.T != "revoke" || !p.lease.manages(target, "revoke") || target.Subject == p.lease.subject {
		h.denyRegistry(p, m)
		return
	}
	var pending []<-chan bool
	removed := 0
	if target.State == "active" {
		d := *r.data
		d.Credentials = append([]credential(nil), r.data.Credentials...)
		d.retire(target.ID, false)
		// Keep this target fenced even if storage fails. No success reply
		// before the protected snapshot is durable and sessions invalidated.
		for other := range r.sessions {
			if other.lease.id == target.ID {
				other.close()
			}
		}
		pending = h.pendingCleanup(target.ID)
		if err := r.save(&d); err != nil {
			r.blocked = true
			log.Printf("registry commit failed; denying access until recovery: %v", err)
			h.audit.Log(hubAuditEntry{Event: "registry_revoke_failed", Actor: p.keyLabel, Agent: target.ID, Reason: "not persisted; hub denied; node cleanup unknown", Summary: fmt.Sprintf("revision=%d", r.data.Revision)})
			r.reconcileLocked(time.Now().Unix())
			return
		}
		removed = 1
	}
	r.reconcileLocked(time.Now().Unix())
	revision, keys := r.data.Revision, r.keysLocked(p)
	reply = func() {
		state := cleanupReceipt(pending)
		cleanup := "unknown"
		if state == wa.RegistryConfirmed {
			cleanup = "confirmed"
		}
		h.audit.Log(hubAuditEntry{Event: "registry_revoke", Actor: p.keyLabel, Agent: target.ID, Role: wa.RoleAdmin, Action: "revoke", ReqID: m.ID, Reason: "admin request", Summary: fmt.Sprintf("revision=%d persisted=true hubDenied=true nodeCleanup=%s removed=%d", revision, cleanup, removed)})
		_ = p.send(&wa.Msg{T: "keys", ID: m.ID, OK: true, Code: removed, D: keys, State: state})
	}
}

func (d *registryData) retire(id string, subject bool) error {
	found := false
	for i := range d.Credentials {
		c := &d.Credentials[i]
		if subject && c.Subject == id {
			c.State, c.Secret = "disabled", ""
			found = true
		} else if !subject && c.ID == id {
			if c.State == "active" {
				c.State, c.Secret = "revoked", ""
			}
			found = true
		}
	}
	if !found {
		return errors.New("unknown full public ID")
	}
	return nil
}

func allowedReply(op, typ string) bool {
	if typ == "err" {
		return true
	}
	switch op {
	case "exec_async", "job_kill":
		return typ == "job"
	case "job_poll":
		return typ == "job_data"
	case "jobs":
		return typ == "jobs"
	case "ping":
		return typ == "pong"
	case "sysinfo", "ls", "stat":
		return typ == op
	case "exec":
		return typ == "out" || typ == "eout" || typ == "kill" || typ == "exit"
	case "get":
		return typ == "fbegin" || typ == "fchunk" || typ == "fend"
	}
	return false
}

// Cancellation may only refer to the issuing connection's active command.
// Never create a new route from a guessed operation ID.
func (h *hub) cancelOwned(p *peer, m *wa.Msg) bool {
	if !p.live() || m.ID == "" || !p.lease.allows(m.Agent, "exec") {
		return false
	}
	h.mu.Lock()
	id := h.clientIndex[routeKey{agent: m.Agent, id: m.ID}]
	e := h.routes[routeKey{agent: m.Agent, id: id}]
	node := h.agents[m.Agent]
	owned := e != nil && e.peer == p && e.operation == "exec" && node.live() && node == e.execPeer && h.clock().Before(e.expires)
	h.mu.Unlock()
	return owned && node.sendFrom(p, &wa.Msg{T: "kill", Agent: m.Agent, ID: id}) == nil
}
