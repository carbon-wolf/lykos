package main

import (
	wa "github.com/carbon-wolf/lykos/common"
	"testing"
	"time"
)

func awaitR1Message(t *testing.T, c *wsClient, typ, id, what string) *wa.Msg {
	t.Helper()
	m := c.nextNonAgents(2 * time.Second)
	if m == nil || m.T != typ || (id != "" && m.ID != id) {
		t.Fatalf("%s: got %+v, want type=%s id=%q", what, m, typ, id)
	}
	return m
}

func TestR1ControllerLossStopsOnlyItsShell(t *testing.T) {
	env := newTestHub(t)
	node := connectAgent(t, env, "node1", nil)
	a, b := connectCtrl(t, env), connectCtrl(t, env)
	start := func(c *wsClient, id string) string {
		c.send(&wa.Msg{T: "shell_start", ID: id, Agent: "node1", State: "pty", D: "80,25"})
		m := node.nextNonAgents(2 * time.Second)
		if m == nil || m.T != "shell_start" || m.ID == "" {
			t.Fatal("missing shell start")
		}
		return m.ID
	}
	idA, idB := start(a, "a"), start(b, "b")
	if idA == idB {
		t.Fatal("shared internal ID")
	}
	_ = a.conn.Close()
	m := node.nextNonAgents(2 * time.Second)
	if m == nil || m.T != "shell_stop" || m.ID != idA {
		t.Fatalf("missing owner cleanup: %+v", m)
	}
	b.send(&wa.Msg{T: "sin", ID: "b", Agent: "node1", D: "x"})
	m = node.nextNonAgents(2 * time.Second)
	if m == nil || m.T != "sin" || m.ID != idB {
		t.Fatalf("surviving owner lost its session: %+v", m)
	}
	b.send(&wa.Msg{T: "shell_stop", ID: "b", Agent: "node1"})
	if m = node.nextNonAgents(2 * time.Second); m == nil || m.T != "shell_stop" || m.ID != idB {
		t.Fatal("explicit stop missing")
	}
	_ = start(b, "b") // also acts as a barrier for a duplicate stop
	b.send(&wa.Msg{T: "sin", ID: "b", Agent: "node1", D: "x"})
	if m = node.nextNonAgents(2 * time.Second); m == nil || m.T != "sin" {
		t.Fatal("unexpected cleanup after explicit stop")
	}
}

func TestR1ControllerLossThenNodeReplacementDoesNotReplayInputOrStop(t *testing.T) {
	env := newTestHub(t)
	oldNode := connectAgent(t, env, "node1", nil)
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "shell_start", ID: "old-session", Agent: "node1", State: "pty", D: "80,25"})
	start := awaitR1Message(t, oldNode, "shell_start", "", "old node start")
	oldInternal := start.ID
	if oldInternal == "" {
		t.Fatal("missing internal shell id")
	}
	_ = oldNode.conn.Close()
	waitUntil(t, 2*time.Second, func() bool {
		env.h.mu.Lock()
		defer env.h.mu.Unlock()
		return env.h.agents["node1"] == nil && len(env.h.routes) == 0
	})

	replacement := connectAgent(t, env, "node1", nil)
	replacement.expectQuiet(150 * time.Millisecond)
	ctrl.send(&wa.Msg{T: "sin", ID: "old-session", Agent: "node1", D: "stale input"})
	if em := ctrl.nextType("err", 2*time.Second); em == nil || em.ID != "old-session" {
		t.Fatalf("stale input after node replacement was not rejected: %+v", em)
	}
	replacement.expectQuiet(150 * time.Millisecond)
}

func TestR1NodeLossDoesNotStopOrReplayOnReplacement(t *testing.T) {
	env := newTestHub(t)
	oldNode := connectAgent(t, env, "node1", nil)
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "shell_start", ID: "session-1", Agent: "node1", State: "pty", D: "80,25"})
	msg := awaitR1Message(t, oldNode, "shell_start", "", "old node start")
	oldInternal := msg.ID

	_ = oldNode.conn.Close()
	waitUntil(t, 2*time.Second, func() bool {
		env.h.mu.Lock()
		defer env.h.mu.Unlock()
		return env.h.agents["node1"] == nil && len(env.h.routes) == 0
	})
	replacement := connectAgent(t, env, "node1", nil)
	replacement.expectQuiet(150 * time.Millisecond)
	ctrl.send(&wa.Msg{T: "sin", ID: "session-1", Agent: "node1", D: "must not replay"})
	if em := ctrl.nextType("err", 2*time.Second); em == nil || em.ID != "session-1" {
		t.Fatalf("stale session after node loss was not rejected: %+v", em)
	}
	replacement.expectQuiet(150 * time.Millisecond)
	if oldInternal == "" {
		t.Fatal("empty old internal id")
	}
}

func TestR1ControllerLossReleasesShellRouteForSameClientIDReuse(t *testing.T) {
	env := newTestHub(t)
	node := connectAgent(t, env, "node1", nil)
	first := connectCtrl(t, env)
	first.send(&wa.Msg{T: "shell_start", ID: "same-client-id", Agent: "node1", State: "pty", D: "80,25"})
	old := awaitR1Message(t, node, "shell_start", "", "first shell start")
	_ = first.conn.Close()
	stop := awaitR1Message(t, node, "shell_stop", old.ID, "controller-loss cleanup")
	_ = stop

	second := connectCtrl(t, env)
	second.send(&wa.Msg{T: "shell_start", ID: "same-client-id", Agent: "node1", State: "pty", D: "80,25"})
	next := awaitR1Message(t, node, "shell_start", "", "second shell start")
	if next.ID == "" || next.ID == old.ID {
		t.Fatalf("reused client id got stale internal id: old=%q new=%q", old.ID, next.ID)
	}
	second.send(&wa.Msg{T: "sin", ID: "same-client-id", Agent: "node1", D: "x"})
	if m := awaitR1Message(t, node, "sin", next.ID, "new owner input"); m.D != "x" {
		t.Fatalf("new owner input changed: %+v", m)
	}
	node.expectQuiet(150 * time.Millisecond)
}
