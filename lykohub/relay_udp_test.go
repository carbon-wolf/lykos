package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func relayTestJoinPkt(room []byte, side byte, ticket string) []byte {
	var r [16]byte
	copy(r[:], room)
	return wa.RelayJoinPacket(r, side, ticket)
}

func TestRelayJoinRejectsForgedExpiredAndMismatchedTickets(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	room := bytes.Repeat([]byte{0x11}, 16)
	otherRoom := bytes.Repeat([]byte{0x22}, 16)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 4000}

	valid := wa.SignRelayTicket(secret, room, 1, now.Add(wa.RelayTicketTTL))
	if len(valid) != wa.RelayTicketSize {
		t.Fatalf("ticket size = %d, want %d", len(valid), wa.RelayTicketSize)
	}
	tampered := valid[:len(valid)-1] + string(byte(valid[len(valid)-1]^1))
	forgedSecret := wa.SignRelayTicket(bytes.Repeat([]byte{0x99}, 32), room, 1, now.Add(wa.RelayTicketTTL))
	expired := wa.SignRelayTicket(secret, room, 1, now.Add(-time.Second))
	expiresNow := wa.SignRelayTicket(secret, room, 1, now)
	wrongSide := wa.SignRelayTicket(secret, room, 2, now.Add(wa.RelayTicketTTL))
	wrongRoom := wa.SignRelayTicket(secret, otherRoom, 1, now.Add(wa.RelayTicketTTL))

	oldJoin := relayTestJoinPkt(room, 1, "")[:wa.RelayCtrlSize]

	cases := []struct {
		name   string
		packet []byte
		relay  *udpRelay
	}{
		{"forged-secret", relayTestJoinPkt(room, 1, forgedSecret), nil},
		{"tampered", relayTestJoinPkt(room, 1, tampered), nil},
		{"expired", relayTestJoinPkt(room, 1, expired), nil},
		{"expires-at-now", relayTestJoinPkt(room, 1, expiresNow), nil},
		{"wrong-side", relayTestJoinPkt(room, 1, wrongSide), nil},
		{"wrong-room", relayTestJoinPkt(room, 1, wrongRoom), nil},
		{"truncated-ticket", relayTestJoinPkt(room, 1, valid[:len(valid)-1]), nil},
		{"bad-base64", relayTestJoinPkt(room, 1, strings.Repeat("!", wa.RelayTicketSize)), nil},
		{"old-22-byte-join", oldJoin, nil},
		{"empty-secret", relayTestJoinPkt(room, 1, valid), newUDPRelayNoGC(nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.relay
			if r == nil {
				r = newUDPRelayNoGC(secret)
			}
			r.now = func() time.Time { return now }
			r.handleCtrl(tc.packet, addr)
			if len(r.rooms) != 0 {
				t.Fatalf("invalid ticket created %d room(s)", len(r.rooms))
			}
			if len(r.byAddr) != 0 {
				t.Fatalf("invalid ticket bound %d address(es)", len(r.byAddr))
			}
		})
	}

	// 阳性对照：合法票据能让两端入房。
	r := newUDPRelayNoGC(secret)
	r.now = func() time.Time { return now }
	r.handleCtrl(relayTestJoinPkt(room, 1, valid), addr)
	r.handleCtrl(relayTestJoinPkt(room, 2, wa.SignRelayTicket(secret, room, 2, now.Add(wa.RelayTicketTTL))), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 11), Port: 4001})
	if len(r.rooms) != 1 {
		t.Fatalf("valid tickets should create one room, got %d", len(r.rooms))
	}
	rm := r.rooms[string(room)]
	if rm == nil || rm.a == nil || rm.b == nil {
		t.Fatalf("valid tickets should bind both sides: %+v", rm)
	}
}

func TestRelayControlPacketDetection(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	room := bytes.Repeat([]byte{0x11}, 16)
	ticket := wa.SignRelayTicket(secret, room, 1, now.Add(wa.RelayTicketTTL))
	if !isRelayControl(relayTestJoinPkt(room, 1, ticket)) {
		t.Fatal("valid join packet should be recognized as a control packet")
	}
	var roomArr [16]byte
	copy(roomArr[:], room)
	leave := wa.RelayLeavePacket(roomArr)
	if !isRelayControl(leave) {
		t.Fatal("leave packet should be recognized as a control packet")
	}
	oldJoin := relayTestJoinPkt(room, 1, ticket)[:wa.RelayCtrlSize]
	if isRelayControl(oldJoin) {
		t.Fatal("legacy 22-byte join without ticket must not be accepted as control packet")
	}
	if isRelayControl(relayTestJoinPkt(room, 1, ticket)[:wa.RelayJoinSize-1]) {
		t.Fatal("truncated join packet must not be accepted as control packet")
	}
}

func TestRelayRoomLimit(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	r := newUDPRelayNoGC(secret)
	r.now = func() time.Time { return now }
	r.maxRooms = 2
	for i := 0; i < 3; i++ {
		room := bytes.Repeat([]byte{byte(0x30 + i)}, 16)
		ticket := wa.SignRelayTicket(secret, room, 1, now.Add(wa.RelayTicketTTL))
		addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(20+i)), Port: 4000}
		r.handleCtrl(relayTestJoinPkt(room, 1, ticket), addr)
	}
	if len(r.rooms) != 2 {
		t.Fatalf("room count = %d, want cap 2", len(r.rooms))
	}
}

func relayTestReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}

func relayTestJoinPair(t *testing.T, r *udpRelay, secret []byte, room []byte, now time.Time, a, b *net.UDPAddr) {
	t.Helper()
	r.handleCtrl(relayTestJoinPkt(room, 1, wa.SignRelayTicket(secret, room, 1, now.Add(wa.RelayTicketTTL))), a)
	r.handleCtrl(relayTestJoinPkt(room, 2, wa.SignRelayTicket(secret, room, 2, now.Add(wa.RelayTicketTTL))), b)
}

func TestRelayPerRoomBandwidthCap(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	peerA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerA.Close()
	peerB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerB.Close()

	r := newUDPRelayNoGC(secret)
	r.now = func() time.Time { return now }
	r.roomBps = 1000
	r.globalBps = 100000
	addrA := peerA.LocalAddr().(*net.UDPAddr)
	addrB := peerB.LocalAddr().(*net.UDPAddr)
	room := bytes.Repeat([]byte{0x51}, 16)
	relayTestJoinPair(t, r, secret, room, now, addrA, addrB)
	r.conn = srv

	p1 := bytes.Repeat([]byte{0x11}, 600)
	p2 := bytes.Repeat([]byte{0x22}, 600)
	p3 := bytes.Repeat([]byte{0x33}, 600)
	r.handleData(p1, len(p1), addrA)
	if got, ok := relayTestReadUDP(peerB, 300*time.Millisecond); !ok || !bytes.Equal(got, p1) {
		t.Fatalf("first packet within budget should be forwarded (ok=%v, len=%d)", ok, len(got))
	}
	r.handleData(p2, len(p2), addrA)
	if got, ok := relayTestReadUDP(peerB, 150*time.Millisecond); ok {
		t.Fatalf("second packet over per-room budget should be dropped, got %x...", got[:min(len(got), 8)])
	}
	now = now.Add(time.Second)
	r.handleData(p3, len(p3), addrA)
	if got, ok := relayTestReadUDP(peerB, 300*time.Millisecond); !ok || !bytes.Equal(got, p3) {
		t.Fatalf("packet after token refill should be forwarded in order (ok=%v, first=%x)", ok, got[:min(len(got), 8)])
	}
}

func TestRelayGlobalBandwidthCap(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	mk := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	a1, b1, a2, b2 := mk(), mk(), mk(), mk()

	r := newUDPRelayNoGC(secret)
	r.now = func() time.Time { return now }
	r.roomBps = 2000
	r.globalBps = 1000
	room1 := bytes.Repeat([]byte{0x61}, 16)
	room2 := bytes.Repeat([]byte{0x62}, 16)
	relayTestJoinPair(t, r, secret, room1, now, a1.LocalAddr().(*net.UDPAddr), b1.LocalAddr().(*net.UDPAddr))
	relayTestJoinPair(t, r, secret, room2, now, a2.LocalAddr().(*net.UDPAddr), b2.LocalAddr().(*net.UDPAddr))
	r.conn = srv

	p1 := bytes.Repeat([]byte{0x44}, 600)
	p2 := bytes.Repeat([]byte{0x55}, 600)
	p3 := bytes.Repeat([]byte{0x66}, 600)
	r.handleData(p1, len(p1), a1.LocalAddr().(*net.UDPAddr))
	if got, ok := relayTestReadUDP(b1, 300*time.Millisecond); !ok || !bytes.Equal(got, p1) {
		t.Fatal("first room within global budget should be forwarded")
	}
	r.handleData(p2, len(p2), a2.LocalAddr().(*net.UDPAddr))
	if got, ok := relayTestReadUDP(b2, 150*time.Millisecond); ok {
		t.Fatalf("second room over global budget should be dropped, got %x", got[:min(len(got), 8)])
	}
	now = now.Add(time.Second)
	r.handleData(p3, len(p3), a2.LocalAddr().(*net.UDPAddr))
	if got, ok := relayTestReadUDP(b2, 300*time.Millisecond); !ok || !bytes.Equal(got, p3) {
		t.Fatalf("second room after global token refill should be forwarded in order (ok=%v, first=%x)", ok, got[:min(len(got), 8)])
	}
}

func TestHubIssuesRelayTicketsViaSignaling(t *testing.T) {
	env := newTestHub(t)
	secret := bytes.Repeat([]byte{0x5a}, 32)
	env.h.relaySecret = secret

	agentGot := make(chan *wa.Msg, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) { agentGot <- m })
	ctrl := connectCtrl(t, env)

	ctrl.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-r", Cmd: "init", D: "x"})
	select {
	case m := <-agentGot:
		if m.T != "p2p" || m.Cmd != "init" {
			t.Fatalf("expected p2p init at agent, got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive p2p init")
	}

	room := "0123456789abcdef"
	// 控制端自带伪造的 State 必须被 hub 覆盖为真实 side=2 票据。
	ctrl.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-r", Cmd: "relay", D: room, E: "hub.example:3478", State: "forged-ticket"})

	var toAgent, toCtrl *wa.Msg
	deadline := time.After(2 * time.Second)
	for toAgent == nil || toCtrl == nil {
		select {
		case m := <-agentGot:
			if m.T == "p2p" && m.Cmd == "relay" {
				toAgent = m
			}
		case m := <-ctrl.msgs:
			if m.T == "p2p" && m.Cmd == "relay_ticket" {
				toCtrl = m
			}
		case <-deadline:
			t.Fatalf("missing relay ticket delivery (agent=%v ctrl=%v)", toAgent, toCtrl)
		}
	}
	if toCtrl.ID != "p2p-r" {
		t.Fatalf("relay ticket ID = %q, want client session ID", toCtrl.ID)
	}
	if toAgent.D != room || toAgent.E != "hub.example:3478" {
		t.Fatalf("relay request mutated: %+v", toAgent)
	}
	if toAgent.State == "forged-ticket" {
		t.Fatal("hub did not override controller-supplied State with a signed ticket")
	}
	now := time.Now()
	if !wa.VerifyRelayTicket(secret, []byte(room), 1, toCtrl.D, now) {
		t.Fatalf("hub side-1 ticket did not verify: %q", toCtrl.D)
	}
	if !wa.VerifyRelayTicket(secret, []byte(room), 2, toAgent.State, now) {
		t.Fatalf("hub side-2 ticket did not verify: %q", toAgent.State)
	}
	if wa.VerifyRelayTicket(secret, []byte(room), 2, toCtrl.D, now) {
		t.Fatal("side-1 ticket must not be valid for side 2")
	}
	if wa.VerifyRelayTicket(secret, []byte("fedcba9876543210"), 1, toCtrl.D, now) {
		t.Fatal("ticket must not verify for a different room")
	}
	if wa.VerifyRelayTicket(secret, []byte(room), 1, toCtrl.D, now.Add(wa.RelayTicketTTL+time.Second)) {
		t.Fatal("ticket must be rejected after TTL")
	}
	if toCtrl.D == toAgent.State {
		t.Fatal("side-1 and side-2 tickets must differ")
	}
}

func TestLoadRelaySecret(t *testing.T) {
	randSecret, err := loadRelaySecret("")
	if err != nil {
		t.Fatalf("empty secret should generate random: %v", err)
	}
	if len(randSecret) != 32 {
		t.Fatalf("generated secret length = %d, want 32", len(randSecret))
	}
	rand2, err := loadRelaySecret("  ")
	if err != nil || len(rand2) != 32 || bytes.Equal(randSecret, rand2) {
		t.Fatalf("each start must generate a fresh 32-byte secret (err=%v)", err)
	}
	ok, err := loadRelaySecret(strings.Repeat("ab", 16))
	if err != nil || len(ok) != 16 {
		t.Fatalf("valid hex secret rejected: len=%d err=%v", len(ok), err)
	}
	if _, err := loadRelaySecret("zz"); err == nil {
		t.Fatal("non-hex relay secret must be rejected")
	}
	if _, err := loadRelaySecret("abcd"); err == nil {
		t.Fatal("short relay secret must be rejected")
	}
}

func TestRelayExpiredTicketRefreshOnlyForSameBoundIP(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	now := time.Unix(1700000000, 0)
	r := newUDPRelayNoGC(secret)
	r.now = func() time.Time { return now }
	room := bytes.Repeat([]byte{0x71}, 16)
	addrA := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4500}
	addrA2 := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4501} // 同公网 IP、端口刷新
	addrB := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 6), Port: 4600}
	addrEvil := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 99), Port: 4700}
	ticket1 := wa.SignRelayTicket(secret, room, 1, now.Add(wa.RelayTicketTTL))
	ticket2 := wa.SignRelayTicket(secret, room, 2, now.Add(wa.RelayTicketTTL))
	r.handleCtrl(relayTestJoinPkt(room, 1, ticket1), addrA)
	r.handleCtrl(relayTestJoinPkt(room, 2, ticket2), addrB)
	rm := r.rooms[string(room)]
	if rm == nil || rm.a == nil || rm.b == nil {
		t.Fatalf("initial valid join failed: %+v", rm)
	}

	// 票据过期后，同一来源 IP 的已绑定 side 仍可用原票据做保活刷新（仅校验 MAC）。
	now = now.Add(wa.RelayTicketTTL + time.Minute)
	r.handleCtrl(relayTestJoinPkt(room, 1, ticket1), addrA2)
	if !rm.last.Equal(now) {
		t.Fatalf("expired-ticket refresh from same IP did not update room.last: %v", rm.last)
	}
	if rm.a.String() != addrA2.String() || r.byAddr[addrA.String()].r != nil {
		t.Fatalf("same-IP refresh did not rebind side 1 to new port: a=%v", rm.a)
	}

	// 过期票据不能跨 IP 刷新，也不能绑定尚未绑定的 side。
	r.handleCtrl(relayTestJoinPkt(room, 1, ticket1), addrEvil)
	if rm.a.String() != addrA2.String() {
		t.Fatalf("expired ticket hijacked bound side from another IP: %v", rm.a)
	}
	room2 := bytes.Repeat([]byte{0x72}, 16)
	r.handleCtrl(relayTestJoinPkt(room2, 1, wa.SignRelayTicket(secret, room2, 1, now.Add(-time.Minute))), addrA)
	if r.rooms[string(room2)] != nil {
		t.Fatal("expired ticket must not create a new room")
	}
	// 已有 room 但 side 2 尚未绑定：过期票据同样不能首次绑定。
	r.rooms[string(room2)] = &udpRoom{id: string(room2), created: now, last: now, a: addrA}
	r.handleCtrl(relayTestJoinPkt(room2, 2, wa.SignRelayTicket(secret, room2, 2, now.Add(-time.Minute))), addrB)
	if rm2 := r.rooms[string(room2)]; rm2 == nil || rm2.b != nil {
		t.Fatal("expired ticket must not bind an unbound side")
	}

	// 同 IP 但签名被篡改的过期票据仍被拒绝，且不得刷新房间。
	forged := ticket1[:len(ticket1)-1] + string(byte(ticket1[len(ticket1)-1]^1))
	now = now.Add(time.Minute)
	r.handleCtrl(relayTestJoinPkt(room, 1, forged), addrA2)
	if rm.last.Equal(now) {
		t.Fatal("forged expired ticket refreshed the room")
	}
}

func TestHubRelayBadRoomNotForwarded(t *testing.T) {
	env := newTestHub(t)
	env.h.relaySecret = bytes.Repeat([]byte{0x5a}, 32)
	agentGot := make(chan *wa.Msg, 16)
	connectAgent(t, env, "node1", func(m *wa.Msg, send func(*wa.Msg)) { agentGot <- m })
	ctrl := connectCtrl(t, env)
	ctrl.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-bad", Cmd: "init", D: "x"})
	select {
	case m := <-agentGot:
		if m.Cmd != "init" {
			t.Fatalf("expected init, got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive init")
	}
	ctrl.send(&wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-bad", Cmd: "relay", D: "short", E: "hub.example:3478"})
	em := ctrl.nextType("err", 2*time.Second)
	if em == nil || em.ID != "p2p-bad" || !strings.Contains(em.Msg, "bad relay room") {
		t.Fatalf("expected bad relay room error, got %+v", em)
	}
	select {
	case m := <-agentGot:
		t.Fatalf("bad relay request must not be forwarded to agent: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
}
