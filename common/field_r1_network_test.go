//go:build integration

package common

import (
	"bytes"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"
)

// Exercise the existing encrypted data path through a loopback fault fixture.
// No interface, OS routing table or external STUN server is touched.
func TestFieldR1UDPImpairments(t *testing.T) {
	for _, tc := range []struct {
		name   string
		loss   int
		pause  time.Duration
		jitter bool
	}{
		{"loss1", 1, 0, false}, {"loss4", 4, 0, false}, {"one-way-jitter", 0, 0, true},
		{"pause2", 0, 2 * time.Second, false}, {"pause10", 0, 10 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const seed = 20270102
			listen := func() *net.UDPConn {
				s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			proxy := listen()
			open := func(client bool) *P2P {
				p, err := newP2PWithConn(listen(), client)
				if err != nil {
					t.Fatal(err)
				}
				p.peerAddr = proxy.LocalAddr().(*net.UDPAddr)
				return p
			}
			a, b := open(true), open(false)
			defer a.Close()
			defer b.Close()
			handshakeP2P(t, a, b)
			left, right := a.conn.LocalAddr().(*net.UDPAddr), b.conn.LocalAddr().(*net.UDPAddr)
			stopped := make(chan struct{})
			dropped := 0
			go func() {
				defer close(stopped)
				var delayed sync.WaitGroup
				defer delayed.Wait()
				rng := rand.New(rand.NewSource(seed))
				var resume time.Time
				var packet [4096]byte
				for n := 0; ; n++ {
					size, from, err := proxy.ReadFromUDP(packet[:])
					if err != nil {
						return
					}
					dst := right
					if from.Port == right.Port {
						dst = left
					}
					if n == 24 && tc.pause > 0 {
						resume = time.Now().Add(tc.pause)
					}
					if n >= 24 && (time.Now().Before(resume) || rng.Intn(100) < tc.loss) {
						dropped++
						continue
					}
					if tc.jitter && dst == right {
						data := bytes.Clone(packet[:size])
						delay := time.Duration(30+(rng.Intn(61)-30)) * time.Millisecond
						delayed.Add(1)
						time.AfterFunc(delay, func() { defer delayed.Done(); _, _ = proxy.WriteToUDP(data, right) })
					} else {
						_, _ = proxy.WriteToUDP(packet[:size], dst)
					}
				}
			}()
			data := make([]byte, 384*1024+91)
			_, _ = rand.New(rand.NewSource(seed)).Read(data)
			var got []byte
			var rx, tx error
			done := make(chan struct{})
			start := time.Now()
			go func() {
				defer close(done)
				var wg sync.WaitGroup
				wg.Add(1)
				go func() { defer wg.Done(); got, rx = b.RecvStream(nil) }()
				tx = a.SendStream(data, nil)
				wg.Wait()
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				proxy.Close()
				<-stopped
				t.Fatal("transfer did not reach bounded result")
			}
			proxy.Close()
			<-stopped
			t.Logf("seed=%d elapsed=%s dropped=%d send=%v receive=%v", seed, time.Since(start), dropped, tx, rx)
			if !tc.jitter && dropped == 0 {
				t.Fatal("no fault injected")
			}
			if tc.pause > 8*time.Second {
				if tx == nil || rx == nil || time.Since(start) > 15*time.Second {
					t.Fatal("long outage did not fail both sides within bound")
				}
			} else if tx != nil || rx != nil || !bytes.Equal(got, data) {
				t.Fatalf("damaged stream or transfer failure: %v / %v", tx, rx)
			}
		})
	}
}
