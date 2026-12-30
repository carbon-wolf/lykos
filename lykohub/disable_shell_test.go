package main

import (
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestDisableShellRejectsShellMessagesButKeepsExec(t *testing.T) {
	env := newTestHubWithConfig(t, func(h *hub) { h.disableShell = true })
	forwarded := make(chan string, 4)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		if m.T == "exec" {
			send(&wa.Msg{T: "exit", ID: m.ID, Code: 0})
			return
		}
		forwarded <- m.T
	})
	ctrl := connectCtrl(t, env)

	for _, msg := range []*wa.Msg{
		{T: "shell_start", Agent: "node1", ID: "sh-a"},
		{T: "sin", Agent: "node1", ID: "sh-a", D: "whoami"},
		{T: "shell_stop", Agent: "node1", ID: "sh-a"},
	} {
		ctrl.send(msg)
		reply := ctrl.nextNonAgents(2 * time.Second)
		if reply == nil || reply.T != "err" || reply.ID != msg.ID || !strings.Contains(reply.Msg, "disabled") {
			t.Fatalf("shell message %q was not denied by hub flag: %+v", msg.T, reply)
		}
	}

	ctrl.send(&wa.Msg{T: "exec", Agent: "node1", ID: "e-1", Cmd: "whoami"})
	if reply := ctrl.nextType("exit", 2*time.Second); reply == nil || reply.ID != "e-1" {
		t.Fatalf("exec was affected by -disable-shell: %+v", reply)
	}
	select {
	case typ := <-forwarded:
		t.Fatalf("shell message %q was forwarded despite -disable-shell", typ)
	case <-time.After(50 * time.Millisecond):
	}
	assertCtrlAlive(t, ctrl)
}
