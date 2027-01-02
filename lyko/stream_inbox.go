package main

import (
	"errors"
	"strings"
	"sync"

	wa "github.com/carbon-wolf/lykos/common"
)

// A single bounded subscription feeds an existing select loop. The adapter
// holds at most one additional frame. The socket reader never waits for it.
type streamInbox struct {
	sub    *request
	frames chan wa.Msg
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
}

func (c *ctl) openStream(id, agent string, types ...string) (*streamInbox, error) {
	sub, err := c.openRequest(id, agent, types...)
	if err != nil {
		return nil, err
	}
	return sub.asStream(), nil
}

func (r *request) asStream() *streamInbox {
	s := &streamInbox{sub: r, frames: make(chan wa.Msg), stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			m, err := r.next(newUnlimitedBudget())
			if err != nil {
				if errors.Is(err, errRequestReleased) || errors.Is(err, errConnClosed) {
					return
				}
				// Never report a local overflow as an authoritative node rejection.
				m = &wa.Msg{T: "err", ID: r.id, Agent: r.agent, Msg: err.Error(), State: localOverflow}
			}
			select {
			case <-s.stop:
				return
			case <-r.c.doneCh:
				return
			case s.frames <- *m:
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

const localOverflow = "local-response-overflow"

func (s *streamInbox) release() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		close(s.stop)
		s.sub.release()
		<-s.done
	})
}

// A reverse child may send data immediately after its announcement. Reserve
// only announced IDs on a live listener, before delivering the announcement.
// Pending children have no goroutine and are released with their listener.
func (r *request) routeFrame(m wa.Msg) bool {
	if m.T != "pf" || m.Cmd != "rconn" {
		return r.deliver(m)
	}
	if !strings.HasPrefix(r.id, trackedRequestPrefix+"rfl-") || !strings.HasPrefix(m.Path, "pfc") || m.Agent != "" && m.Agent != r.agent {
		return false
	}
	c := r.c
	child, err := c.openRequestWithLimits(m.Path, r.agent, 64, 2<<20, "pf", "pfdata", "pfend")
	if err != nil {
		return false
	}
	c.routeMu.Lock()
	if c.requests[r.id] != r || len(r.pendingChildren) >= 64 {
		c.routeMu.Unlock()
		child.release()
		return r.deliver(wa.Msg{T: "err", ID: r.id, Agent: r.agent, Msg: "too many pending connections"})
	}
	if r.pendingChildren == nil {
		r.pendingChildren = make(map[string]*request)
	}
	r.pendingChildren[m.Path] = child
	c.routeMu.Unlock()
	if !r.deliver(m) {
		if orphan := r.takeChild(m.Path); orphan != nil {
			orphan.release()
		}
		return false
	}
	return true
}

func (r *request) takeChild(id string) *request {
	r.c.routeMu.Lock()
	defer r.c.routeMu.Unlock()
	sub := r.pendingChildren[id]
	delete(r.pendingChildren, id)
	return sub
}
