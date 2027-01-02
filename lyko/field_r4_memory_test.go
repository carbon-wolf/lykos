package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

func TestFieldR4IdleControllerSnapshots(t *testing.T) {
	// A long-running non-REPL command never drains msgCh. Fence the
	// reader with a stat response after all the snapshots were published.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			_, raw, err := ws.ReadMessage()
			if err != nil {
				return
			}
			m, err := wa.DecodeMsg(raw)
			if err != nil || m.T != "stat" {
				continue
			}
			for i := 1; i <= 160; i++ {
				frame := wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "B", Since: int64(i)}}}
				if ws.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&frame)) != nil {
					return
				}
			}
			if ws.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "stat", ID: m.ID, Agent: "B", OK: true})) != nil {
				return
			}
		}
	}))
	defer srv.Close()
	c, err := dial([]string{"ws" + strings.TrimPrefix(srv.URL, "http")}, nil, "", "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.conn.Close()
	if _, code := c.statPath("B", "metadata", false, 3*time.Second); code != exitOK {
		t.Fatalf("fence failed %d", code)
	}
	if a := c.agentByID("B"); a == nil || a.Since != 160 {
		t.Fatalf("stale snapshot %v", a)
	}
	if n := len(c.agCh); n != 1 {
		t.Errorf("non-watch backlog=%d want 1", n)
	}
	copies := 0
	for len(c.msgCh) > 0 {
		m := <-c.msgCh
		if m.T == "agents" && len(m.List) > 0 {
			copies++
		}
	}
	if copies != 0 {
		t.Errorf("REPL notifications retaining %d historical agent lists", copies)
	}
}

func TestFieldR4PopDropsReferences(t *testing.T) {
	for _, blocking := range []bool{false, true} {
		c := r3Ctl()
		id := c.nextRequestID("g")
		sub, err := c.openRequest(id, "A", "fchunk")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.release()
		for range 2 {
			if !sub.deliver(wa.Msg{T: "fchunk", ID: id, Agent: "A", D: "payload"}) {
				t.Fatal("enqueue failed")
			}
		}
		slot := &sub.queue[0]
		var got *wa.Msg
		if blocking {
			got, err = sub.next(newUnlimitedBudget())
		} else {
			got, _, err = sub.tryRecv()
		}
		if err != nil || got == nil || got.D != "payload" {
			t.Fatal("dequeue lost payload")
		}
		if slot.D != "" {
			t.Errorf("blocking=%t still holds consumed payload", blocking)
		}
	}
}

func TestFieldR4WatchUsesFirstSnapshot(t *testing.T) {
	c := r3Ctl()
	c.agCh = make(chan wa.Msg, 2)
	c.watchSnapshots = true
	for _, id := range []string{"first", "next"} {
		c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: id}}})
	}
	if first := c.awaitAgents(time.Second); len(first) != 1 || first[0].ID != "first" {
		t.Fatalf("initial snapshot skipped: %v", first)
	}
	if after := c.takeSnapshot(<-c.agCh); after[0].ID != "next" || c.watchBytes.Load() != 0 {
		t.Fatal("snapshot order/accounting")
	}
	c.watchBytes.Store(defaultSubMaxBytes)
	c.routeMsg(wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "oversize"}}})
	if c.agentGaps.Load() == 0 || c.watchBytes.Load() != defaultSubMaxBytes {
		t.Fatal("watch byte budget not enforced")
	}
	select {
	case m := <-c.agCh:
		if len(m.List) != 0 {
			t.Fatal("over-budget snapshot was queued")
		}
	default:
		t.Fatal("overflow did not wake watch")
	}
}

// Hold the initial user-facing event at a loopback HTTP sink. Pong is
// a fence: the real reader has processed the entire backlog by then.
func TestFieldR4WatchGapBeforeCountSuccess(t *testing.T) {
	blocked, drained := make(chan struct{}, 1), make(chan struct{})
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocked <- struct{}{}
		select {
		case <-drained:
		case <-time.After(4 * time.Second):
			t.Error("watch fence timeout")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer sink.Close()
	t.Setenv("LYKO_WEBHOOK", sink.URL)
	t.Setenv("AGCTL_WEBHOOK", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		ws.SetPongHandler(func(s string) error {
			if s == "fence" {
				close(drained)
			}
			return nil
		})
		send := func(i int) error {
			m := wa.Msg{T: "agents", List: []wa.AgentInfo{{ID: "B", Since: int64(i)}}}
			return ws.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&m))
		}
		if send(1) != nil {
			return
		}
		select {
		case <-blocked:
		case <-time.After(3 * time.Second):
			return
		}
		for i := 2; i <= 160; i++ {
			if send(i) != nil {
				return
			}
		}
		if ws.WriteControl(websocket.PingMessage, []byte("fence"), time.Now().Add(time.Second)) != nil {
			return
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	opts := options{urls: []string{"ws" + strings.TrimPrefix(srv.URL, "http")}, insecure: true, watchAny: true, watchCount: 1, timeoutSet: true, timeout: 8 * time.Second}
	var code int
	out := captureStdoutForTest(t, func() { code = runWatch(&opts, true) })
	if code != exitFailed || !strings.Contains(out, "watch incomplete: agent snapshot queue overflow") {
		t.Fatalf("watch gap hidden, code=%d output=%s", code, out)
	}
}
