//go:build windows

package main

import (
	"context"
	"io"
	"os"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// Capture the writer generation before the worker starts. A reconnect cannot
// redirect queued bytes, late errors, or an old worker's completion.
type getRun struct {
	managed, closeFailed bool
	owner                *agent
	id                   string
	hi, lo               chan []byte
	done                 <-chan struct{}
	ctx                  context.Context
	cancel               context.CancelFunc
}

func (a *agent) beginGet(id, state string) *getRun {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn == nil || a.wDone == nil || a.gets[id] != nil {
		return nil
	}
	if a.gets == nil {
		a.gets = make(map[string]*getRun)
	}
	r := &getRun{managed: a.managed != nil, owner: a, id: id, hi: a.hiQ, lo: a.loQ, done: a.wDone}
	if raw, ok := strings.CutPrefix(state, wa.GetBudgetPrefix); ok {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return nil
		}
		r.ctx, r.cancel = context.WithTimeout(context.Background(), d)
	} else {
		r.ctx, r.cancel = context.WithCancel(context.Background())
	}
	a.gets[id] = r
	return r
}

func (a *agent) cancelGet(id string) {
	a.mu.Lock()
	run := a.gets[id]
	a.mu.Unlock()
	if run != nil {
		run.cancel()
	}
}

func (r *getRun) release() {
	if r.ctx.Err() == context.DeadlineExceeded {
		// Best effort only: cleanup cannot depend on space in the writer queue.
		select {
		case <-r.done:
		case r.hi <- wa.EncodeMsg(&wa.Msg{T: "err", ID: r.id, Msg: "download timeout"}):
		default:
		}
	}
	r.cancel()
	r.owner.mu.Lock()
	if r.owner.gets[r.id] == r {
		delete(r.owner.gets, r.id)
	}
	r.owner.mu.Unlock()
	if r.managed {
		select {
		case <-r.done:
		case r.hi <- wa.EncodeMsg(&wa.Msg{T: wa.RegistryDone, ID: r.id, OK: !r.closeFailed}):
		}
	}
}

func (r *getRun) stopped() bool {
	select {
	case <-r.done:
		return true
	case <-r.ctx.Done():
		return true
	default:
		return false
	}
}
func (r *getRun) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-r.done:
		return false
	case <-r.ctx.Done():
		return false
	}
}
func (r *getRun) send(m *wa.Msg) bool {
	if r.stopped() {
		return false
	}
	q := r.lo
	if m.T == "err" {
		q = r.hi
	}
	select {
	case q <- wa.EncodeMsg(m):
		return true
	case <-r.done:
		return false
	case <-r.ctx.Done():
		return false
	}
}

// Ensure the prefix hash of a resumed read also observes cancellation.
type getReader struct {
	run *getRun
	src io.Reader
}

func (g getReader) Read(b []byte) (int, error) {
	if g.run.stopped() {
		return 0, context.Canceled
	}
	return g.src.Read(b)
}

func (a *agent) doGet(m *wa.Msg) {
	r := a.beginGet(m.ID, m.State)
	if r == nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "invalid or duplicate download"})
		if a.managed != nil {
			a.send(&wa.Msg{T: wa.RegistryDone, ID: m.ID})
		}
		return
	}
	go func() {
		defer r.release()
		if r.stopped() {
			return
		}
		f, err := os.Open(m.Path)
		if err != nil {
			r.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
			return
		}
		r.serveGet(m.ID, m.Path, m.Offset, m.Rate, f)
	}()
}
