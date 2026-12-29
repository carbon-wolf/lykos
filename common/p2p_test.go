package common

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand"
	"net"
	"sync"
	"testing"
	"time"
)

func TestP2PDirectTransfer(t *testing.T) {
	a, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewP2P(false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	if err := a.Derive(b.Pub()); err != nil {
		t.Fatal(err)
	}
	if err := b.Derive(a.Pub()); err != nil {
		t.Fatal(err)
	}

	candsB := LocalCands(b.Port())
	candsA := LocalCands(a.Port())
	if len(candsB) == 0 || len(candsA) == 0 {
		t.Skip("no non-loopback IPv4 interface")
	}

	type res struct {
		data []byte
		err  error
	}
	done := make(chan res, 1)
	go func() {
		if _, err := b.Punch(candsA, 4*time.Second); err != nil {
			done <- res{err: err}
			return
		}
		got, err := b.RecvStream(nil)
		done <- res{data: got, err: err}
	}()

	if _, err := a.Punch(candsB, 4*time.Second); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 300*1024)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := a.SendStream(data, nil); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !bytes.Equal(data, r.data) {
		t.Fatalf("data mismatch: sent %d bytes, got %d bytes", len(data), len(r.data))
	}
}

func TestP2PUDPURelayLocal(t *testing.T) {
	hostIP := net.ParseIP("127.0.0.1")
	for _, c := range LocalCands(0) {
		h, _, _ := net.SplitHostPort(c.Addr)
		hostIP = net.ParseIP(h)
		break
	}
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	roomID := make([]byte, 16)
	_, _ = rand.Read(roomID)
	var mu sync.Mutex
	var addrs [2]*net.UDPAddr
	ready := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == relayCtrlSize && buf[0] == 'W' && buf[4] == relayCmdJoin {
				side := int(buf[21]) - 1
				ack := make([]byte, relayCtrlSize)
				copy(ack, buf[:21])
				ack[4] = relayCmdJoinAck
				mu.Lock()
				addrs[side] = from
				if addrs[0] != nil && addrs[1] != nil {
					ack[21] = 1
				}
				a1, a2 := addrs[0], addrs[1]
				mu.Unlock()
				_, _ = srv.WriteToUDP(ack, from)
				if a1 != nil && a2 != nil {
					select {
					case <-ready:
					default:
						close(ready)
					}
				}
				continue
			}
			mu.Lock()
			var dst *net.UDPAddr
			if addrs[0] != nil && from.String() == addrs[0].String() {
				dst = addrs[1]
			} else if addrs[1] != nil && from.String() == addrs[1].String() {
				dst = addrs[0]
			}
			mu.Unlock()
			if dst != nil {
				// 4% 随机丢包压测 Selective Repeat
				if mrand.Intn(100) < 4 {
					continue
				}
				_, _ = srv.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	a, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewP2P(false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.Derive(b.Pub()); err != nil {
		t.Fatal(err)
	}
	if err := b.Derive(a.Pub()); err != nil {
		t.Fatal(err)
	}
	srvAddr := net.JoinHostPort(hostIP.String(), itoa(srv.LocalAddr().(*net.UDPAddr).Port))
	a.InitBps = 4 * 1024 * 1024
	if err := a.SetupRelay(srvAddr, roomID, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.SetupRelay(srvAddr, roomID, 2); err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.JoinRelay(5 * time.Second) }()
	if err := a.JoinRelay(5 * time.Second); err != nil {
		t.Fatal(err)
	}

	data := make([]byte, 600*1024+123)
	_, _ = rand.Read(data)
	type res struct {
		b   []byte
		err error
	}
	done := make(chan res, 1)
	go func() {
		got, rerr := b.RecvStream(nil)
		done <- res{got, rerr}
	}()
	start := time.Now()
	if err := a.SendStream(data, nil); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !bytes.Equal(data, r.b) {
		t.Fatalf("mismatch: %d vs %d", len(data), len(r.b))
	}
	t.Logf("relayed %d bytes (4%% loss) in %v (%.2f MB/s)", len(data), time.Since(start), float64(len(data))/time.Since(start).Seconds()/1e6)
}
