//go:build windows

package main

import (
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestDoVncStopRequiresSessionID(t *testing.T) {
	s := &vncSession{id: "sess-1", lastIn: make(chan struct{}, 1), stop: make(chan struct{})}
	vncMu.Lock()
	old := vncCur
	vncCur = s
	vncMu.Unlock()
	defer func() {
		vncMu.Lock()
		vncCur = old
		vncMu.Unlock()
	}()

	a := &agent{}
	for _, id := range []string{"other", ""} {
		a.doVnc(&wa.Msg{Cmd: "stop", ID: id})
		select {
		case <-s.stop:
			t.Fatalf("doVnc stop accepted session id %q", id)
		default:
		}
		vncMu.Lock()
		cur := vncCur
		vncMu.Unlock()
		if cur != s {
			t.Fatalf("doVnc stop with id %q cleared current session", id)
		}
	}
	a.doVnc(&wa.Msg{Cmd: "stop", ID: "sess-1"})
	select {
	case <-s.stop:
	default:
		t.Fatal("doVnc stop with matching id did not stop session")
	}
	vncMu.Lock()
	cur := vncCur
	vncMu.Unlock()
	if cur != nil {
		t.Fatal("doVnc stop with matching id did not clear current session")
	}
}

func TestDoVinRejectsWrongSessionID(t *testing.T) {
	s := &vncSession{id: "sess-1", lastIn: make(chan struct{}, 1), stop: make(chan struct{})}
	vncMu.Lock()
	old := vncCur
	vncCur = s
	vncMu.Unlock()
	defer func() {
		vncMu.Lock()
		vncCur = old
		vncMu.Unlock()
	}()

	a := &agent{}
	for _, id := range []string{"other", ""} {
		a.doVin(&wa.Msg{ID: id, D: `{"t":"mm","x":1,"y":2}`})
		select {
		case <-s.lastIn:
			t.Fatalf("doVin accepted session id %q", id)
		default:
		}
	}
	// 匹配会话 ID 且 JSON 非法时只触碰心跳，不会注入输入
	a.doVin(&wa.Msg{ID: "sess-1", D: "not-json"})
	select {
	case <-s.lastIn:
	default:
		t.Fatal("doVin did not recognize matching session id")
	}
}
