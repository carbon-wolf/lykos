package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// R3 remaining matrix:
//   - a slow consumer on one request must not block the shared connection
//     reader for other requests or control traffic (real WebSocket E2E);
//   - dual-stream large job logs page by offset and report completeness;
//   - exec subscription overflow ends as an explicit, audited, result-unknown
//     failure rather than silent success or silent loss.

// TestFieldR3SlowReaderDoesNotBlockConnectionE2E drives the real dial() read
// loop over a real WebSocket. The server floods one request's subscription far
// beyond its queue limit without the consumer reading, then answers a second
// request on the same connection. The read loop must absorb the whole flood
// (failing the slow subscription explicitly) and still deliver the fast reply.
func TestFieldR3SlowReaderDoesNotBlockConnectionE2E(t *testing.T) {
	up := websocket.Upgrader{}
	srvConn := make(chan *websocket.Conn, 1)
	// The server uses one writer (its read loop): on the first "ls" it floods
	// the slow subscription first, then answers that ls. The client read loop
	// must absorb the whole flood (failing the slow subscription explicitly)
	// and still deliver the fast reply.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		srvConn <- sc
		slowID := ""
		for {
			_, data, err := sc.ReadMessage()
			if err != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			switch m.T {
			case "ctrl", "ctrl_ready":
				// initial control frame
			case "vnc":
				slowID = m.ID
			case "ls":
				if slowID != "" {
					payload := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 4096)))
					for i := 0; i < 1500; i++ {
						fm := wa.Msg{T: "vframe", ID: slowID, Agent: "agent-1", D: payload}
						if werr := sc.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&fm)); werr != nil {
							return
						}
					}
					slowID = ""
				}
				b := wa.EncodeMsg(&wa.Msg{T: "ls", ID: m.ID, Agent: "agent-1", OK: true, Path: m.Path, State: "complete", Entries: []wa.Entry{{Name: "ok.txt"}}})
				_ = sc.WriteMessage(websocket.BinaryMessage, b)
			case "stat":
				// Same connection, another small request: answered after the ls
				// flood, proving the reader kept serving after congestion.
				b := wa.EncodeMsg(&wa.Msg{T: "stat", ID: m.ID, Agent: "agent-1", OK: true, Size: 7})
				_ = sc.WriteMessage(websocket.BinaryMessage, b)
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, err := dial([]string{wsURL}, nil, "", "", "", "", true)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var sc *websocket.Conn
	select {
	case sc = <-srvConn:
	case <-time.After(3 * time.Second):
		t.Fatal("server websocket not established")
	}
	_ = sc

	// Register a slow stream subscription that nobody drains.
	slowID := c.nextRequestID("vnc")
	slow, err := c.openStream(slowID, "agent-1", "vframe")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.release()
	if err := c.send(&wa.Msg{T: "vnc", Agent: "agent-1", ID: slowID, Cmd: "diag"}); err != nil {
		t.Fatal(err)
	} // trigger the server to learn slowID (still one writer)

	// The fast request is dispatched while the flood is in flight; the server
	// answers it only after the flood loop has finished, so success proves the
	// reader drained every congested frame without blocking.
	type lsResult struct {
		res  *lsOut
		code int
	}
	fast := make(chan lsResult, 1)
	go func() {
		res, code := c.listDir("agent-1", ".", false, 10*time.Second)
		fast <- lsResult{res, code}
	}()
	select {
	case got := <-fast:
		if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Count != 1 {
			t.Fatalf("fast request failed while slow stream flooded: code=%d res=%+v", got.code, got.res)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("shared connection reader blocked by slow subscription")
	}

	// The same connection must still serve a second small request after the
	// flood: the read loop stays healthy after the congested subscription
	// failed, and other requests are neither starved nor cross-delivered.
	type statResult struct {
		res  *statOut
		code int
	}
	stat := make(chan statResult, 1)
	go func() {
		res, code := c.statPath("agent-1", "ok.txt", false, 5*time.Second)
		stat <- statResult{res, code}
	}()
	select {
	case got := <-stat:
		if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Size != 7 {
			t.Fatalf("post-flood stat failed: code=%d res=%+v", got.code, got.res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("connection unusable after slow subscription congestion")
	}

	// Slow subscription must have failed explicitly and counted drops. The
	// adapter delivers queued frames first, then an err frame carrying the local
	// overflow marker (never a node-authored rejection).
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m := <-slow.frames:
			if m.T == "err" && m.State == localOverflow {
				if c.droppedFrameCount() == 0 {
					t.Fatal("overflow frames were not counted as drops")
				}
				return
			}
		case <-timeout:
			t.Fatal("slow subscription did not deliver an explicit overflow frame")
		}
	}
}

// TestFieldR3DualStreamLargeJobLogs pages a job whose stdout and stderr each
// fill the full per-stream prefix limit. Both streams must be delivered in full
// across pages, in order, with totals matching.
func TestFieldR3DualStreamLargeJobLogs(t *testing.T) {
	h := newN11TestHub(t)
	const n = wa.JobStreamLimit // each stream may retain at most this prefix
	outData := strings.Repeat("A", n)
	errData := strings.Repeat("B", n)
	type result struct {
		res  *jobLogOut
		code int
	}
	done := make(chan result, 1)
	go func() {
		res, code := h.Ctl.jobLog("agent-1", "job1", false, 5*time.Second, 0)
		done <- result{res, code}
	}()
	// page 1: full stdout prefix; combined payload cap leaves no stderr room.
	req := h.Next(t, "first job_poll")
	if req.T != "job_poll" || req.Job != "job1" {
		t.Fatalf("unexpected first poll: %+v", req)
	}
	page1 := wa.Msg{T: "job_data", ID: req.ID, Agent: "agent-1", Job: "job1", OK: true, State: "exited",
		D: base64.StdEncoding.EncodeToString([]byte(outData)), TotOut: int64(n), TotErr: int64(n), Resume: true}
	if len(wa.EncodeMsg(&page1)) > wa.MaxWSMessage {
		t.Fatalf("page1 would exceed frame limit: %d", len(wa.EncodeMsg(&page1)))
	}
	h.Route(page1)
	// page 2: stderr prefix after composed offset; Resume=false (terminal)
	req2 := h.Next(t, "second job_poll")
	if req2.Offset != int64(n) || req2.Size != 0 {
		t.Fatalf("second poll offsets: Offset=%d Size=%d", req2.Offset, req2.Size)
	}
	page2 := wa.Msg{T: "job_data", ID: req2.ID, Agent: "agent-1", Job: "job1", OK: true, State: "exited",
		E: base64.StdEncoding.EncodeToString([]byte(errData)), TotOut: int64(n), TotErr: int64(n)}
	if len(wa.EncodeMsg(&page2)) > wa.MaxWSMessage {
		t.Fatalf("page2 would exceed frame limit: %d", len(wa.EncodeMsg(&page2)))
	}
	h.Route(page2)

	got := waitResult(t, done, "jobLog dual stream")
	if got.code != exitOK || got.res == nil || !got.res.OK || got.res.Truncated {
		t.Fatalf("jobLog code=%d res=%+v", got.code, got.res)
	}
	if got.res.Stdout != outData || got.res.Stderr != errData {
		t.Fatalf("streams truncated: out=%d err=%d want %d/%d", len(got.res.Stdout), len(got.res.Stderr), n, n)
	}
	if got.res.TotOut != int64(n) || got.res.TotErr != int64(n) {
		t.Fatalf("totals: out=%d err=%d", got.res.TotOut, got.res.TotErr)
	}
}

// TestFieldR3ExecOverflowIsExplicitUnknown fills an exec subscription past its
// limit; the command must end as an explicit result-unknown failure with non-OK
// audit, never as success and never silently.
func TestFieldR3ExecOverflowIsExplicitUnknown(t *testing.T) {
	h := newN11TestHub(t)
	done := make(chan execCall, 1)
	go func() {
		res, code := h.Ctl.doExecJSON("agent-1", "echo", 5*time.Second, 1<<20)
		done <- execCall{res, code}
	}()
	req := h.Next(t, "exec request")
	if req.T != "exec" || req.Agent != "agent-1" {
		t.Fatalf("unexpected exec request: %+v", req)
	}
	// Overflow the subscription: default limit is 1024 msgs / 32 MiB.
	big := strings.Repeat("x", 64<<10)
	for i := 0; i < 2000; i++ {
		h.Route(wa.Msg{T: "out", ID: req.ID, Agent: "agent-1", D: big})
	}
	got := waitResult(t, done, "exec overflow result")
	if got.code == exitOK || got.res == nil {
		t.Fatalf("overflow reported as success: code=%d res=%+v", got.code, got.res)
	}
	if got.res.OK || got.res.Terminal || !got.res.ResultUnknown {
		t.Fatalf("overflow result flags: ok=%v terminal=%v unknown=%v", got.res.OK, got.res.Terminal, got.res.ResultUnknown)
	}
	if !strings.Contains(strings.ToLower(got.res.Error), "result unknown") {
		t.Fatalf("overflow error not explicit: %q", got.res.Error)
	}
	if h.Ctl.droppedFrameCount() == 0 {
		t.Fatal("overflow not counted")
	}
}
