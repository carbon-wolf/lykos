package main

import (
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

type r3SlowSink struct {
	net.Conn
	entered chan struct{}
}

func (s *r3SlowSink) Write(p []byte) (int, error) {
	close(s.entered)
	return s.Conn.Write(p)
}

func TestFieldR3BlockedSinkShutdown(t *testing.T) {
	for _, cause := range []string{"stop", "disconnect"} {
		t.Run(cause, func(t *testing.T) {
			h := newN11TestHub(t)
			c := h.Ctl
			s := newPfSess(c, "A", nil)
			local, peer := net.Pipe()
			defer peer.Close()
			sink := &r3SlowSink{local, make(chan struct{})}
			id := c.nextRequestID("pf")
			inbox, err := c.openStream(id, "A", "pfdata", "pfend")
			if err != nil {
				t.Fatal(err)
			}
			defer inbox.release()
			returned := make(chan struct{})
			go func() { defer close(returned); s.pumpConnWith(id, sink, inbox.frames) }()
			c.routeMsg(wa.Msg{T: "pfdata", Agent: "A", ID: id, D: "eA=="})
			select {
			case <-sink.entered:
			case <-time.After(time.Second):
				t.Fatal("sink not blocked")
			}
			if cause == "stop" {
				s.close()
			} else {
				c.markConnBroken(c.conn)
			}
			select {
			case <-returned:
			case <-time.After(time.Second):
				peer.Close()
				select {
				case <-returned:
				case <-time.After(time.Second):
				}
				t.Fatal("blocked local sink outlived session")
			}
			if _, err := peer.Write([]byte("x")); err == nil {
				t.Fatal("sink still open")
			}
		})
	}
}

func TestFieldR3ViewerShutdown(t *testing.T) {
	for _, cause := range []string{"disconnect", "repl-stop"} {
		t.Run(cause, func(t *testing.T) {
			h := newN11TestHub(t)
			v := &vncViewer{c: h.Ctl, aid: "A", sessID: "rq-view", stop: make(chan struct{}), opts: vncOpts{ViewOnly: true}}
			srv := httptest.NewServer(v.mux(func(string, ...interface{}) {}))
			defer srv.Close()
			v.srv = srv.Config
			peer, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if m := h.Next(t, "refresh"); m.Cmd != "refresh" {
				t.Fatal("unexpected frame")
			}
			if cause == "repl-stop" {
				v.stopOnce.Do(func() { close(v.stop) })
			}
			v.shutdown()
			v.shutdown()
			until := time.Now().Add(time.Second)
			for atomic.LoadInt32(&v.nclients) != 0 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			if atomic.LoadInt32(&v.nclients) != 0 {
				t.Error("upgraded viewer still connected after shutdown")
			}
			if resp, err := srv.Client().Get(srv.URL); err == nil {
				resp.Body.Close()
				t.Error("listener survived shutdown")
			}
		})
	}
}

func TestFieldR3ViewerBacklog(t *testing.T) {
	v := &vncViewer{}
	slow := &wsClient{out: make(chan []byte, 512), stop: make(chan struct{})}
	fast := &wsClient{out: make(chan []byte, 1), stop: make(chan struct{})}
	v.clients.Store(slow, true)
	v.clients.Store(fast, true)
	data := make([]byte, 1<<20)
	for i := 0; i < 33; i++ {
		v.broadcast(data)
		select {
		case <-fast.out:
			fast.queued.Add(-int64(len(data)))
		default:
			t.Fatal("healthy viewer lost a frame")
		}
	}
	select {
	case <-slow.stop:
	default:
		t.Fatal("over-budget viewer was not disconnected")
	}
	if _, ok := v.clients.Load(slow); ok {
		t.Fatal("slow viewer retained")
	}
	if _, ok := v.clients.Load(fast); !ok {
		t.Fatal("fast viewer affected")
	}
}
