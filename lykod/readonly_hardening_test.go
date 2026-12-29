//go:build windows

package main

import (
	"net"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

func TestReadOnlyAllowlistFailClosed(t *testing.T) {
	a := &agent{readOnly: true}
	mutating := []*wa.Msg{
		{T: "exec", Cmd: "whoami"},
		{T: "exec_async", Cmd: "whoami"},
		{T: "shell_start"},
		{T: "sin", D: "whoami"},
		{T: "shell_stop"},
		{T: "kill"},
		{T: "job_kill"},
		{T: "put"},
		{T: "tarput"},
		{T: "fchunk"},
		{T: "fend"},
		{T: "chtimes"},
		{T: "pf", Cmd: "dial", Path: "127.0.0.1:445"},
		{T: "pf", Cmd: "rlisten"},
		{T: "pf", Cmd: "rstop"},
		{T: "pf", Cmd: "ack"},
		{T: "pfdata", D: "AA=="},
		{T: "pfend", Cmd: "rst"},
		{T: "vnc", Cmd: "start"},
		{T: "vnc", Cmd: "stop"},
		{T: "vnc", Cmd: "refresh"},
		{T: "vin", D: "{}"},
		{T: "screenshot"},
		{T: "clip", D: "set", Cmd: "text"},
		{T: "clip", Cmd: "set"}, // 操作类型在 D，未知 D 必须拒绝
		{T: "p2p", Cmd: "init", Msg: "put"},
		{T: "p2p", Cmd: "file", Msg: "put"},
		{T: "update_stage"},
		{T: "update_apply"},
		{T: "elevate"},
		{T: "bye"},
		{T: "unknown-future-type"},
	}
	for _, m := range mutating {
		if !a.isMutating(m) {
			t.Fatalf("message %s (%q/%q) must be denied in read-only mode", m.T, m.Cmd, m.D)
		}
	}
	allowed := []*wa.Msg{
		{T: "get", Path: "a"},
		{T: "ls"},
		{T: "stat"},
		{T: "tar"},
		{T: "jobs"},
		{T: "job_poll"},
		{T: "job_data"},
		{T: "sysinfo"},
		{T: "clip", D: "get"},
		{T: "p2p", Cmd: "diag"},
		{T: "p2p", Cmd: "init", Msg: "get"},
		{T: "p2p", Cmd: "file", Msg: "get"},
		{T: "p2p", Cmd: "confirm"},
		{T: "p2p", Cmd: "cand"},
		{T: "p2p", Cmd: "relay"},
		{T: "p2p", Cmd: "stop"},
		{T: "ping"},
		{T: "hello_ack"},
		{T: "list"},
		{T: "keys"},
	}
	for _, m := range allowed {
		if a.isMutating(m) {
			t.Fatalf("read-only operation %s (%q) must remain allowed", m.T, m.Cmd)
		}
	}
}

// 只读节点收到 pf dial/rlisten/pfdata/vnc start/clip set 必须只回 err，
// 不得发起 net.Dial / net.Listen / 截屏 / 写入 pf 连接或剪贴板。
func TestReadOnlyBlocksPFVNCBeforeSideEffects(t *testing.T) {
	a := &agent{
		conn:     &websocket.Conn{},
		readOnly: true,
		hiQ:      make(chan []byte, 8),
		loQ:      make(chan []byte, 8),
		wDone:    make(chan struct{}),
	}
	expectOnlyErr := func(m *wa.Msg) {
		t.Helper()
		a.handle(m)
		select {
		case b := <-a.hiQ:
			reply, err := wa.DecodeMsg(b)
			if err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			if reply.T != "err" || reply.ID != m.ID || reply.Msg == "" {
				t.Fatalf("%s expected read-only err, got %+v", m.T, reply)
			}
		default:
			t.Fatalf("%s produced no read-only error", m.T)
		}
		select {
		case b := <-a.hiQ:
			r, _ := wa.DecodeMsg(b)
			t.Fatalf("%s produced extra reply: %+v", m.T, r)
		case b := <-a.loQ:
			r, _ := wa.DecodeMsg(b)
			t.Fatalf("%s produced extra large reply: %+v", m.T, r)
		case <-time.After(120 * time.Millisecond):
		}
	}

	// pf dial：不得对目标发起 TCP 连接
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, e := ln.Accept(); e == nil {
			accepted <- c
		}
	}()
	expectOnlyErr(&wa.Msg{T: "pf", ID: "ro-pf-dial", Cmd: "dial", Path: ln.Addr().String()})
	if pf.get("ro-pf-dial") != nil {
		t.Fatal("read-only node registered a pf dial connection")
	}
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("read-only node dialed the target in pf dial")
	case <-time.After(150 * time.Millisecond):
	}

	// pf rlisten：不得打开监听端口
	expectOnlyErr(&wa.Msg{T: "pf", ID: "ro-pf-listen", Cmd: "rlisten", Path: "127.0.0.1:0"})
	pf.mu.Lock()
	_, listened := pf.listeners["ro-pf-listen"]
	pf.mu.Unlock()
	if listened {
		t.Fatal("read-only node created a pf listener")
	}

	// pfdata：不得向已存在的 pf 连接 inbox 写入数据
	pc := &pfConn{id: "ro-pf-data", inbox: make(chan []byte, 2), ackCh: make(chan struct{})}
	pf.put(pc)
	defer pf.del(pc.id)
	expectOnlyErr(&wa.Msg{T: "pfdata", ID: pc.id, Offset: 0, D: "aGVsbG8="})
	if len(pc.inbox) != 0 {
		t.Fatal("read-only node enqueued pfdata into connection")
	}

	// vnc start：不得创建/替换 VNC 会话或回 open
	vncMu.Lock()
	before := vncCur
	vncMu.Unlock()
	expectOnlyErr(&wa.Msg{T: "vnc", ID: "ro-vnc", Cmd: "start", Path: `{"fps":5}`})
	vncMu.Lock()
	after := vncCur
	vncMu.Unlock()
	if after != before {
		t.Fatal("read-only node started a VNC session")
	}

	// clip set：D 字段是操作类型，必须被拒绝（不得调用 clipSet）
	expectOnlyErr(&wa.Msg{T: "clip", ID: "ro-clip", D: "set", Cmd: "secret"})
}
