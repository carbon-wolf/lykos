package main

import (
	"bytes"
	"net"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestFieldRelayHardExpiryBeforeSweep(t *testing.T) {
	for _, event := range []string{"data", "refresh"} {
		t.Run(event, func(t *testing.T) {
			secret := bytes.Repeat([]byte{0x66}, 32)
			r := newUDPRelayNoGC(secret)
			start := time.Unix(1700000000, 0)
			now := start
			r.now = func() time.Time { return now }
			room := bytes.Repeat([]byte{1}, 16)
			a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
			b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9002}
			join := func(side byte) []byte {
				return relayTestJoinPkt(room, side, wa.SignRelayTicket(secret, room, side, start.Add(wa.RelayTicketTTL)))
			}
			r.handleCtrl(join(1), a)
			r.handleCtrl(join(2), b)
			rm := r.rooms[string(room)]
			if rm == nil {
				t.Fatal("no room")
			}
			for sec := 1; sec < 1800; sec++ {
				now = start.Add(time.Duration(sec) * time.Second)
				r.handleData([]byte{0}, 1, a)
				if rm.roomBytes != uint64(sec) {
					t.Fatalf("active room lost after %ds", sec)
				}
			}
			now = start.Add(30 * time.Minute)
			if event == "data" {
				r.handleData([]byte{0}, 1, a)
			} else {
				r.handleCtrl(join(1), a)
			}
			if rm.roomBytes != 1799 || len(r.rooms) != 0 || len(r.byAddr) != 0 {
				t.Fatalf("expired room accepted %s or left indexes: %d/%d/%d", event, rm.roomBytes, len(r.rooms), len(r.byAddr))
			}
			r.handleCtrl(join(2), b)
			if len(r.rooms) != 0 {
				t.Fatal("expired ticket recreated room")
			}
		})
	}
}

func TestFieldRelayReleasePreservesCurrentBinding(t *testing.T) {
	secret := bytes.Repeat([]byte{0x44}, 32)
	r := newUDPRelayNoGC(secret)
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
	first := bytes.Repeat([]byte{1}, 16)
	second := bytes.Repeat([]byte{2}, 16)
	for _, room := range [][]byte{first, second} {
		r.handleCtrl(relayTestJoinPkt(room, 1, wa.SignRelayTicket(secret, room, 1, r.clock().Add(wa.RelayTicketTTL))), a)
	}
	newer := r.rooms[string(second)]
	if newer == nil || r.byAddr[a.String()].r != newer {
		t.Fatal("missing fresh room")
	}
	r.dropRoomLocked(r.rooms[string(first)])
	if r.byAddr[a.String()].r != newer {
		t.Fatal("old room removed current address binding")
	}
}

func TestFieldRelayIdleAndSharedEgress(t *testing.T) {
	for _, peers := range []int{15, 30, 45, 60} {
		secret := bytes.Repeat([]byte{0x22}, 32)
		r := newUDPRelayNoGC(secret)
		now := time.Unix(1700000000, 0)
		r.now = func() time.Time { return now }
		allowed := 0
		for i := 0; i < peers; i++ {
			a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000 + i}
			if !r.allowCtrl(a) {
				continue
			}
			allowed++
			room := bytes.Repeat([]byte{byte(1 + i/2)}, 16)
			side := byte(1 + i%2)
			r.handleCtrl(relayTestJoinPkt(room, side, wa.SignRelayTicket(secret, room, side, now.Add(wa.RelayTicketTTL))), a)
		}
		want := min(30, peers)
		if allowed != want || len(r.byAddr) != want {
			t.Fatalf("burst %d got %d/%d", peers, allowed, len(r.byAddr))
		}
		for _, rs := range r.byAddr {
			if rs.r.b != nil {
				r.handleData([]byte{1}, 1, rs.r.a)
			}
		}
		for _, rm := range r.rooms {
			if rm.b != nil && rm.roomBytes != 2 {
				t.Fatal("missing paired traffic")
			}
		}
		now = now.Add(75 * time.Second)
		r.sweepRooms()
		if len(r.rooms) != want/2 {
			t.Fatalf("75s: rooms=%d", len(r.rooms))
		}
		now = now.Add(20 * time.Second)
		r.sweepRooms()
		if len(r.rooms)+len(r.byAddr) != 0 {
			t.Fatalf("95s: stale room or address")
		}
		now = now.Add(26 * time.Second)
		r.sweepRooms()
		if len(r.rl) != 0 {
			t.Fatal("source limiter outlived idle deadline")
		}
		t.Logf("source peers=%d admitted=%d paired=%d reclaimed=true", peers, allowed, want/2)
	}
}
