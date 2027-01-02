package main

import (
	wa "github.com/carbon-wolf/lykos/common"
	"strings"
	"testing"
	"time"
)

func r3Ctl() *ctl {
	return &ctl{routes: make(map[string]*routeEnt), msgCh: make(chan wa.Msg, 1), agCh: make(chan wa.Msg, 1), doneCh: make(chan struct{})}
}

func TestFieldR3UnownedFramesDoNotAllocate(t *testing.T) {
	c := r3Ctl()
	for _, id := range []string{"pfc-closed", "rq-vnc-old", "rq-pd-closed", "rq-pp-old", "rq-orphan"} {
		c.routeMsg(wa.Msg{T: "err", ID: id, Msg: "late"})
	}
	if len(c.routes) != 0 || len(c.msgCh) != 0 || c.droppedFrameCount() != 5 {
		t.Fatalf("late frames left %d routes, %d shared messages, %d counted", len(c.routes), len(c.msgCh), c.droppedFrameCount())
	}
}

func TestFieldR3LatestAgentSnapshot(t *testing.T) {
	c := r3Ctl()
	for _, id := range []string{"old", "new"} {
		c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: id}}})
	}
	if got := (<-c.agCh).List[0].ID; got != "new" {
		t.Fatalf("stale agent snapshot %q", got)
	}
}

func TestFieldR3LargeResponsesIsolateSlowConsumer(t *testing.T) {
	for _, kind := range []string{"ls", "out", "eout", "job_data", "vframe", "pfdata", "p2p"} {
		t.Run(kind, func(t *testing.T) {
			c := r3Ctl()
			slow, err := c.openRequestWithLimits(c.nextRequestID("a"), "A", 16, 32<<10, kind)
			if err != nil {
				t.Fatal(err)
			}
			defer slow.release()
			fast, err := c.openRequest(c.nextRequestID("b"), "B", "stat")
			if err != nil {
				t.Fatal(err)
			}
			defer fast.release()
			m := wa.Msg{T: kind, Agent: "A", ID: slow.id, D: strings.Repeat("x", 8192)}
			if kind == "ls" {
				m.D = ""
				m.Entries = []wa.Entry{{Name: strings.Repeat("x", 8192)}}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := 0; i < 2000; i++ {
					c.routeMsg(m)
					if i%100 == 0 {
						c.routeMsg(wa.Msg{T: "stat", Agent: "B", ID: fast.id, Offset: int64(i)})
					}
				}
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("slow consumer blocked routing")
			}
			for i := 0; i < 2000; i += 100 {
				got, ok, err := fast.tryRecv()
				if !ok || err != nil || got.Offset != int64(i) || got.Agent != "B" {
					t.Fatalf("metadata %d lost: %v", i, err)
				}
			}
			if _, _, err := slow.tryRecv(); err == nil || !strings.Contains(err.Error(), "queue full") || c.droppedFrameCount() == 0 {
				t.Fatalf("silent overload: %v", err)
			}
		})
	}
}

func r3Receive(t *testing.T, in *streamInbox) wa.Msg {
	t.Helper()
	select {
	case m := <-in.frames:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("response not delivered")
	}
	return wa.Msg{}
}

func TestFieldR3StreamCleanup(t *testing.T) {
	for _, spec := range []struct{ prefix, kind string }{{"vnc", "vframe"}, {"pfc", "pfdata"}, {"pd", "p2p"}, {"pp", "p2p"}} {
		t.Run(spec.prefix, func(t *testing.T) {
			c := r3Ctl()
			c.subMaxMsgs = 3
			id := c.nextRequestID(spec.prefix)
			s, err := c.openStream(id, "A", spec.kind)
			if err != nil {
				t.Fatal(err)
			}
			defer s.release()
			for _, m := range []wa.Msg{{T: "other", ID: id, Agent: "A"}, {T: spec.kind, ID: id, Agent: "B"}, {T: spec.kind, ID: id, Agent: "A", D: "first"}} {
				c.routeMsg(m)
			}
			if got := r3Receive(t, s); got.D != "first" || got.Agent != "A" {
				t.Fatalf("cross-delivery %+v", got)
			}
			for i := 0; i < 20; i++ {
				c.routeMsg(wa.Msg{T: spec.kind, ID: id, Agent: "A", D: "burst"})
			}
			m := r3Receive(t, s)
			if m.T == spec.kind {
				m = r3Receive(t, s)
			}
			if m.T != "err" || m.State != localOverflow {
				t.Fatalf("missing explicit local failure: %+v", m)
			}
			s.release()
			prev := c.droppedFrameCount()
			c.routeMsg(wa.Msg{T: spec.kind, ID: id, Agent: "A"})
			if c.droppedFrameCount() != prev+1 || c.activeRequestCount() != 0 || len(c.routes) != 0 || len(c.msgCh) != 0 {
				t.Fatal("late response revived stream")
			}
		})
	}
}
func TestFieldR3ChildLifetime(t *testing.T) {
	c := r3Ctl()
	id := c.nextRequestID("rfl")
	s, err := c.openStream(id, "A", "pf")
	if err != nil {
		t.Fatal(err)
	}
	defer s.release()
	announce := func(a, path string) { c.routeMsg(wa.Msg{T: "pf", Cmd: "rconn", ID: id, Agent: a, Path: path}) }
	announce("B", "pfc-unowned")
	if c.activeRequestCount() != 1 {
		t.Fatal("unowned child registered")
	}
	announce("A", "pfc-original")
	c.routeMsg(wa.Msg{T: "pfdata", ID: "pfc-original", Agent: "A", D: "early"})
	m := r3Receive(t, s)
	child := s.sub.takeChild(m.Path)
	if child == nil {
		t.Fatal("missing child")
	}
	defer child.release()
	got, ok, err := child.tryRecv()
	if err != nil || !ok || got.D != "early" {
		t.Fatal("missing early child response")
	}
	child.release()
	announce("A", "pfc-never-read")
	s.release()
	if c.activeRequestCount() != 0 {
		t.Fatal("orphaned pending child")
	}
}

func TestFieldR3BlockedAdapterStops(t *testing.T) {
	c := r3Ctl()
	s, err := c.openStream(c.nextRequestID("vnc"), "A", "vframe")
	if err != nil {
		t.Fatal(err)
	}
	c.routeMsg(wa.Msg{T: "vframe", ID: s.sub.id, D: "paused"})
	close(c.doneCh)
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("reader survived disconnect")
	}
	s.release()
}
