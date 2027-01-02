package main

import (
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// TestHubForwardsRelayOnlyMarkers ensures relay-only capability negotiation
// adds no wire field or message type: the hub forwards ping/pong State and
// p2p init State unchanged, while still replacing controller-supplied State
// with a signed ticket for relay requests.
func TestHubForwardsRelayOnlyMarkers(t *testing.T) {
	env := newTestHub(t)
	agentGot := make(chan *wa.Msg, 8)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) {
		agentGot <- m
		if m.T == "ping" && m.State == wa.P2PRelayOnlyProbe {
			send(&wa.Msg{T: "pong", ID: m.ID, State: wa.P2PRelayOnlyCapability})
		}
	})
	ctrl := connectCtrl(t, env)

	ctrl.send(&wa.Msg{T: "ping", Agent: "node1", ID: "probe-1", State: wa.P2PRelayOnlyProbe})
	select {
	case got := <-agentGot:
		if got.T != "ping" || got.ID == "probe-1" || got.State != wa.P2PRelayOnlyProbe {
			t.Fatalf("agent got ping %+v, want rewritten ID with relay-only probe State", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hub did not forward relay-only ping")
	}
	pong := ctrl.nextType("pong", 2*time.Second)
	if pong == nil || pong.ID != "probe-1" || pong.State != wa.P2PRelayOnlyCapability {
		t.Fatalf("controller got pong %+v, want client ID with relay-only capability State", pong)
	}

	initState := wa.P2PInitState(true, true)
	ctrl.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "session-1", Cmd: "init", D: "m1", State: initState})
	select {
	case got := <-agentGot:
		if got.T != "p2p" || got.Cmd != "init" || got.State != initState {
			t.Fatalf("agent got p2p %+v, want init with State %q unchanged", got, initState)
		}
		if got.State == "" || got.State == "gz" {
			t.Fatalf("relay-only marker was dropped: %q", got.State)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hub did not forward p2p init")
	}
}
