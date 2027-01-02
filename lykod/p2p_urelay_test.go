//go:build windows

package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type nodeURelayFake struct {
	mu         sync.Mutex
	candArgs   []string
	closeCalls atomic.Int32
	setupCalls atomic.Int32
	joinCalls  atomic.Int32
	punchCalls atomic.Int32
}

func (f *nodeURelayFake) HandshakeStep([]byte) ([]byte, error) { return []byte("m2"), nil }
func (f *nodeURelayFake) ConfirmHandshake([]byte) error        { return nil }
func (f *nodeURelayFake) Cands(stun string) []wa.P2PCand {
	f.mu.Lock()
	f.candArgs = append(f.candArgs, stun)
	f.mu.Unlock()
	return []wa.P2PCand{{Kind: 1, Addr: "127.0.0.1:9"}}
}
func (f *nodeURelayFake) Punch([]wa.P2PCand, time.Duration) (*net.UDPAddr, error) {
	f.punchCalls.Add(1)
	return nil, nil
}
func (f *nodeURelayFake) CancelPunch() {}
func (f *nodeURelayFake) SetupRelay(string, []byte, byte, string) error {
	f.setupCalls.Add(1)
	return nil
}
func (f *nodeURelayFake) JoinRelay(time.Duration) error {
	f.joinCalls.Add(1)
	return nil
}
func (f *nodeURelayFake) SendFileRange(*os.File, int64, int64, func(int64)) error { return nil }
func (f *nodeURelayFake) RecvStreamTo(io.WriterAt, int64, func(int64)) (int64, error) {
	return 0, nil
}
func (f *nodeURelayFake) Close() { f.closeCalls.Add(1) }

func overrideNewNodeP2P(t *testing.T, fake nodeP2P) *struct {
	mu        sync.Mutex
	isClient  []bool
	relayOnly []bool
	stun      []string
} {
	t.Helper()
	rec := &struct {
		mu        sync.Mutex
		isClient  []bool
		relayOnly []bool
		stun      []string
	}{}
	old := newP2PTransport
	newP2PTransport = func(isClient, relayOnly bool, stun string) (nodeP2P, error) {
		rec.mu.Lock()
		rec.isClient = append(rec.isClient, isClient)
		rec.relayOnly = append(rec.relayOnly, relayOnly)
		rec.stun = append(rec.stun, stun)
		rec.mu.Unlock()
		return fake, nil
	}
	t.Cleanup(func() { newP2PTransport = old })
	return rec
}

// TestNodeURelayInitSkipsCandidatesAndDirectProbe verifies the node side of
// --urelay: init with the relay-only marker creates no STUN-bearing socket,
// never collects candidates, never emits cand and never punches; it waits for
// the ticket-bearing relay request and then joins the relay before data work.
func TestNodeURelayInitSkipsCandidatesAndDirectProbe(t *testing.T) {
	a := newTestAgent(t)
	a.stunAddr = "hub.example:3478"
	fake := &nodeURelayFake{}
	rec := overrideNewNodeP2P(t, fake)
	missing := filepath.Join(t.TempDir(), "missing.bin")
	id := "relay-only-1"
	a.handle(&wa.Msg{
		T: "p2p", ID: id, Cmd: "init", D: "m1", Msg: "get", Path: missing,
		State: wa.P2PInitState(false, true),
	})
	ack := recvAgentUntil(t, a, 5*time.Second, "p2p ack", func(m *wa.Msg) bool {
		return m.T == "p2p" && m.ID == id && m.Cmd == "ack"
	})
	if ack.D == "" {
		t.Fatal("ack did not carry handshake response")
	}
	rec.mu.Lock()
	gotClient := append([]bool(nil), rec.isClient...)
	gotRelay := append([]bool(nil), rec.relayOnly...)
	gotStun := append([]string(nil), rec.stun...)
	rec.mu.Unlock()
	if len(gotClient) != 1 || gotClient[0] || len(gotRelay) != 1 || !gotRelay[0] {
		t.Fatalf("node constructor isClient=%v relayOnly=%v; want server side relay-only", gotClient, gotRelay)
	}
	if gotStun[0] != "" {
		t.Fatalf("relay-only constructor received STUN server %q", gotStun[0])
	}
	room := make([]byte, 16)
	a.handle(&wa.Msg{
		T: "p2p", ID: id, Cmd: "relay", D: string(room), E: "relay.example:3478",
		State: strings.Repeat("T", wa.RelayTicketSize),
	})
	term := recvAgentUntil(t, a, 5*time.Second, "data-phase err", func(m *wa.Msg) bool {
		return m.T == "p2p" && m.ID == id && m.Cmd == "err"
	})
	if term.Msg != "read-file" {
		t.Fatalf("terminal err=%q, want read-file after relay setup", term.Msg)
	}
	fake.mu.Lock()
	gotCandArgs := append([]string(nil), fake.candArgs...)
	fake.mu.Unlock()
	if len(gotCandArgs) != 0 {
		t.Fatalf("relay-only node called Cands(%v)", gotCandArgs)
	}
	if fake.punchCalls.Load() != 0 {
		t.Fatalf("relay-only node called Punch %d time(s)", fake.punchCalls.Load())
	}
	if fake.setupCalls.Load() != 1 || fake.joinCalls.Load() != 1 {
		t.Fatalf("relay-only node setup=%d join=%d, want 1/1", fake.setupCalls.Load(), fake.joinCalls.Load())
	}
	a.handle(&wa.Msg{T: "p2p", ID: id, Cmd: "stop"})
	if fake.closeCalls.Load() != 1 {
		t.Fatalf("stop closed relay-only session %d time(s), want 1", fake.closeCalls.Load())
	}
}

// TestNodeDefaultInitStillCollectsCandidates protects the automatic path: an
// init without the marker must still use the configured STUN server, collect
// candidates and emit cand as before.
func TestNodeDefaultInitStillCollectsCandidates(t *testing.T) {
	a := newTestAgent(t)
	a.stunAddr = "hub.example:3478"
	fake := &nodeURelayFake{}
	rec := overrideNewNodeP2P(t, fake)
	missing := filepath.Join(t.TempDir(), "missing.bin")
	id := "default-1"
	a.handle(&wa.Msg{T: "p2p", ID: id, Cmd: "init", D: "m1", Msg: "get", Path: missing})
	recvAgentUntil(t, a, 5*time.Second, "p2p ack", func(m *wa.Msg) bool {
		return m.T == "p2p" && m.ID == id && m.Cmd == "ack"
	})
	recvAgentUntil(t, a, 5*time.Second, "p2p cand", func(m *wa.Msg) bool {
		return m.T == "p2p" && m.ID == id && m.Cmd == "cand"
	})
	rec.mu.Lock()
	gotClient := append([]bool(nil), rec.isClient...)
	gotRelay := append([]bool(nil), rec.relayOnly...)
	gotStun := append([]string(nil), rec.stun...)
	rec.mu.Unlock()
	if len(gotClient) != 1 || gotClient[0] || len(gotRelay) != 1 || gotRelay[0] {
		t.Fatalf("default node constructor isClient=%v relayOnly=%v; want server side direct-capable", gotClient, gotRelay)
	}
	if len(gotStun) != 1 || gotStun[0] != "hub.example:3478" {
		t.Fatalf("default node constructor stun=%q; want configured STUN", gotStun)
	}
	fake.mu.Lock()
	gotCandArgs := append([]string(nil), fake.candArgs...)
	fake.mu.Unlock()
	if len(gotCandArgs) != 1 || gotCandArgs[0] != "hub.example:3478" {
		t.Fatalf("default node Cands args=%v, want configured STUN", gotCandArgs)
	}
	// Provide the peer candidate so the default path continues through direct
	// probing and terminates on the missing file, avoiding a stray 12s waiter.
	a.handle(&wa.Msg{T: "p2p", ID: id, Cmd: "cand", D: string(wa.EncodeCands([]wa.P2PCand{{Kind: 1, Addr: "127.0.0.1:9"}}))})
	term := recvAgentUntil(t, a, 5*time.Second, "default data-phase err", func(m *wa.Msg) bool {
		return m.T == "p2p" && m.ID == id && m.Cmd == "err"
	})
	if term.Msg != "read-file" {
		t.Fatalf("default path terminal err=%q, want read-file", term.Msg)
	}
	if fake.punchCalls.Load() != 1 {
		t.Fatalf("default node Punch calls=%d, want 1", fake.punchCalls.Load())
	}
}

func TestNodePingAdvertisesRelayOnlyCapability(t *testing.T) {
	a := newTestAgent(t)
	a.handle(&wa.Msg{T: "ping", ID: "p1", State: wa.P2PRelayOnlyProbe})
	got := recvAgentUntil(t, a, 5*time.Second, "capability pong", func(m *wa.Msg) bool {
		return m.T == "pong" && m.ID == "p1"
	})
	if !wa.P2PRelayOnlyCapable(got.State) {
		t.Fatalf("probe pong State=%q, want relay-only capability", got.State)
	}
	a.handle(&wa.Msg{T: "ping", ID: "p2"})
	plain := recvAgentUntil(t, a, 5*time.Second, "plain pong", func(m *wa.Msg) bool {
		return m.T == "pong" && m.ID == "p2"
	})
	if plain.State != "" {
		t.Fatalf("plain ping carried unexpected State=%q", plain.State)
	}
}
