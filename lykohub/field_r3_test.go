package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestFieldR3SlowPeerByteBudget(t *testing.T) {
	slow := &peer{role: "ctrl", out: make(chan []byte, 2048), done: make(chan struct{})}
	msg := &wa.Msg{T: "out", D: strings.Repeat("a", 1<<20)}
	for i := 0; i < 33; i++ {
		if err := slow.send(msg); err != nil {
			break
		}
	}
	if !slow.closed.Load() || len(slow.out) > 32 {
		t.Fatalf("retained over 32 MiB for slow peer: %d frames", len(slow.out))
	}
	fast := &peer{role: "ctrl", out: make(chan []byte, 1), done: make(chan struct{})}
	if err := fast.send(&wa.Msg{T: "stat", ID: "other"}); err != nil {
		t.Fatal(err)
	}
}

// Concurrent announcements must not overwrite the final snapshot with an
// earlier one. Check the final enqueued snapshot after all publishers return.
func TestFieldR3ConcurrentSnapshotOrder(t *testing.T) {
	for trial := 0; trial < 12; trial++ {
		c := &peer{role: "ctrl", out: make(chan []byte, 128), done: make(chan struct{})}
		h := &hub{agents: map[string]*peer{}, ctrls: map[*peer]bool{c: true}}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 80; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				h.addAgent(&peer{}, fmt.Sprintf("n-%d", i), wa.AgentInfo{Host: strings.Repeat("h", 128)})
			}(i)
		}
		close(start)
		wg.Wait()
		prev := 0
		for len(c.out) > 0 {
			m, err := wa.DecodeMsg(<-c.out)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.List) < prev {
				t.Fatalf("list moved backwards during join-only wave: %d -> %d", prev, len(m.List))
			}
			prev = len(m.List)
		}
		if prev != 80 {
			t.Fatalf("stale last snapshot %d", prev)
		}
	}
}

func TestFieldR3BlockedPeerDoesNotStopRegistry(t *testing.T) {
	c := &peer{role: "ctrl", out: make(chan []byte), done: make(chan struct{})}
	h := &hub{agents: map[string]*peer{}, ctrls: map[*peer]bool{c: true}}
	done := make(chan struct{})
	go func() { defer close(done); h.addAgent(&peer{}, "test", wa.AgentInfo{}) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked registry")
	}
	if !c.closed.Load() {
		t.Fatal("slow consumer was not disconnected")
	}
}
