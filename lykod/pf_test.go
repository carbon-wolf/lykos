//go:build windows

package main

import (
	"net"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// 真实 lykod dispatch 必须处理 T="pfend"（hub 拒绝 rconn、控制端关闭隧道都会发它），
// 以及既有的 T="pf" + Cmd="rst|eof"；收到后立即关闭对应子连接。
func TestPfResetClosesChildConn(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  string
	}{
		{"pfend-wire", "pfend"},
		{"pf-wire", "pf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "child-test-" + tc.name
			c1, c2 := net.Pipe()
			defer c2.Close()
			pc := &pfConn{id: id, c: c1, inbox: make(chan []byte, 1), ackCh: make(chan struct{})}
			pf.put(pc)
			a := &agent{}
			a.handle(&wa.Msg{T: tc.typ, ID: id, Cmd: "rst"})

			deadline := time.Now().Add(2 * time.Second)
			for pf.get(id) != nil && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if pf.get(id) != nil {
				t.Fatalf("%s rst did not remove pf connection", tc.typ)
			}
			_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			var b [1]byte
			if _, err := c2.Read(b[:]); err == nil {
				t.Fatalf("%s rst did not close peer end", tc.typ)
			}
		})
	}
}
