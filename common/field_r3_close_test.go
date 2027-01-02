package common

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func r3LocalStreams(t *testing.T) (*P2P, *P2P) {
	t.Helper()
	open := func(client bool) *P2P {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		p, err := newP2PWithConn(conn, client)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	a, b := open(true), open(false)
	a.peerAddr = b.conn.LocalAddr().(*net.UDPAddr)
	b.peerAddr = a.conn.LocalAddr().(*net.UDPAddr)
	handshakeP2P(t, a, b)
	return a, b
}

// Closing a session is terminal. In particular, an already closed socket
// must not spin in the metadata retry loop until the network timeout.
func TestFieldR3StreamCloseDuringMetadata(t *testing.T) {
	for _, side := range []string{"sender", "receiver"} {
		t.Run(side, func(t *testing.T) {
			a, b := r3LocalStreams(t)
			finished := make(chan error, 1)
			if side == "sender" {
				a.Close()
				go func() { finished <- a.SendStream([]byte("synthetic"), nil) }()
			} else {
				b.Close()
				go func() { _, err := b.RecvStream(nil); finished <- err }()
			}
			select {
			case err := <-finished:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatalf("lost close reason: %v", err)
				}
			case <-time.After(time.Second):
				t.Error("closed socket still waiting for metadata")
			}
		})
	}
}

type r3BlockedWriter struct {
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (w *r3BlockedWriter) WriteAt(buf []byte, _ int64) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.resume })
	return len(buf), nil
}

func TestFieldR3SlowWriterDisconnect(t *testing.T) {
	a, b := r3LocalStreams(t)
	w := &r3BlockedWriter{entered: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(w.resume) })
	defer resume()
	tx, rx := make(chan error, 1), make(chan error, 1)
	go func() { _, err := b.RecvStreamTo(w, 0, nil); rx <- err }()
	go func() { tx <- a.SendStream(make([]byte, 512<<10), nil) }()
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no data reached writer")
	}
	a.Close()
	b.Close()
	select {
	case <-rx:
		t.Fatal("receiver released before disk worker")
	default:
	}
	resume()
	for _, result := range []chan error{tx, rx} {
		select {
		case err := <-result:
			if err == nil {
				t.Fatal("interrupted stream reported success")
			}
		case <-time.After(time.Second):
			t.Fatal("stream outlived closed sockets and released writer")
		}
	}
}
