package main

import (
	"errors"
	"fmt"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// All indexes belong to the original node connection. Neither a new
// connection with the same stable ID nor another node can acknowledge work.
type registryWork struct {
	credential, subject, job string
	done                     chan bool
	stopping                 bool
}

func (node *peer) canDispatch(src *peer, m *wa.Msg) bool {
	switch m.T {
	case "job_poll", "job_kill":
		return node.managed && m.Job != "" && node.jobs[m.Job] == src.lease.subject
	case "jobs":
		return node.managed
	case "get":
		if !node.getCancel {
			return false
		}
		fallthrough
	case "exec", "exec_async":
		return node.managed && len(node.work) < 256
	}
	return true
}

// Encode outside the routing lock, then recheck the exact route and node.
// Queue atomically with registration so cleanup cannot overtake a start.
func (h *hub) dispatchStrict(src, node *peer, e *routeEntry, m *wa.Msg) error {
	m.User = src.lease.subject
	if m.T == "exec" || m.T == "exec_async" {
		// Enforce this launch's original deadline on the node even if the
		// connection stalls or a later policy extends the grant.
		m.ModTime = src.lease.expires
		if exp := node.lease.expires; exp != 0 && exp < m.ModTime {
			m.ModTime = exp
		}
	}
	switch m.T {
	case "exec_async":
		m.Job = publicID("j_")
	case "job_poll", "job_kill":
	default:
		m.Job = ""
	}
	raw := wa.EncodeMsg(m)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.routes[e.key] != e {
		return errors.New(registryDenied)
	}
	if h.agents[m.Agent] != node || !node.canDispatch(src, m) || len(raw) > wa.MaxWSMessage {
		h.removeRouteLocked(e.key)
		return errors.New(registryDenied)
	}
	e.jobID = m.Job
	if m.T == "exec_async" {
		if node.jobs == nil {
			node.jobs = map[string]string{}
		}
		node.jobs[m.Job] = m.User
	}
	switch m.T {
	case "get", "exec", "exec_async":
		if node.work == nil {
			node.work = map[string]*registryWork{}
		}
		node.work[m.ID] = &registryWork{credential: src.lease.id, subject: m.User, job: m.Job, done: make(chan bool, 1)}
		if m.T == "get" {
			e.getPeer = node
		} else if m.T == "exec" {
			e.execPeer = node
		}
	}
	if err := node.enqueueFrom(src, raw); err != nil {
		delete(node.work, m.ID)
		if m.T == "exec_async" {
			delete(node.jobs, m.Job)
		}
		e.execPeer, e.getPeer = nil, nil
		h.removeRouteLocked(e.key)
		return errors.New(registryDenied)
	}
	return nil
}

func (node *peer) jobReply(e *routeEntry, m *wa.Msg) bool {
	if m.T == "err" {
		return true
	}
	if e.jobID != "" && (m.Job != e.jobID || node.jobs[m.Job] != e.peer.lease.subject) {
		return false
	}
	if m.T == "jobs" {
		filtered := make([]wa.JobInfo, 0, len(m.Jobs))
		for _, j := range m.Jobs {
			if node.jobs[j.Job] == e.peer.lease.subject {
				filtered = append(filtered, j)
			}
		}
		m.Jobs = filtered
	}
	return true
}

// Only decode on the exceptional path where a queued frame was never
// written. There can be no terminal receipt for this operation.
func (node *peer) discardWork(raw []byte) {
	m, err := wa.DecodeMsg(raw)
	if err != nil || (m.T != "exec" && m.T != "get" && m.T != "exec_async") {
		return
	}
	h := node.ownerHub
	h.mu.Lock()
	defer h.mu.Unlock()
	if w := node.work[m.ID]; w != nil {
		delete(node.work, m.ID)
		delete(node.jobs, w.job)
		w.done <- false
	}
}

func (h *hub) workDone(node *peer, m *wa.Msg) {
	h.mu.Lock()
	work := node.work[m.ID]
	if h.agents[node.id] != node || work == nil || work.job != m.Job {
		h.mu.Unlock()
		return
	}
	delete(node.work, m.ID)
	if work.job != "" {
		node.completed = append(node.completed, work.job)
		if len(node.completed) > 64 {
			delete(node.jobs, node.completed[0])
			node.completed = node.completed[1:]
		}
	}
	h.mu.Unlock()
	h.audit.Log(hubAuditEntry{Event: "registry_cleanup", Actor: work.credential, Agent: node.id, ReqID: m.ID, Summary: fmt.Sprintf("subject=%s job=%s confirmed=%t", work.subject, work.job, m.OK)})
	work.done <- m.OK
}

// Async work outlives the issuing CLI connection, never the issuing
// credential's grant. Recompute even if there is no controller online.
func (r *registry) reconcileJobsLocked(node *peer, now int64) {
	h := node.ownerHub
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, w := range node.work {
		if w.job == "" || w.stopping {
			continue
		}
		l := r.data.lease(w.credential, now)
		if l == nil || l.subject != w.subject || !l.allows(node.id, "exec_async") {
			w.stopping = true
			_ = node.send(&wa.Msg{T: "kill", ID: id})
			continue
		}
		if l.expires > 0 && (r.nextExpiry == 0 || l.expires < r.nextExpiry) {
			r.nextExpiry = l.expires
		}
	}
}

func (h *hub) pendingCleanup(credential string) []<-chan bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	var pending []<-chan bool
	for _, node := range h.agents {
		for _, w := range node.work {
			if w.credential == credential {
				pending = append(pending, w.done)
			}
		}
	}
	return pending
}

func cleanupReceipt(pending []<-chan bool) string {
	if len(pending) == 0 {
		return wa.RegistryRevoked
	}
	timer := time.NewTimer(450 * time.Millisecond)
	defer timer.Stop()
	for _, done := range pending {
		select {
		case ok := <-done:
			if !ok {
				return wa.RegistryRevoked
			}
		case <-timer.C:
			return wa.RegistryRevoked
		}
	}
	return wa.RegistryConfirmed
}
