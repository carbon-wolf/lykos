//go:build integration

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// Drop the *controller* while a real Windows agent is sleeping between
// chunks, keeping both agents and the hub alive across all generations.
// All transfers reuse the client ID. The hub owns wire IDs and cancellation.
func TestFieldT6ControllerChurn(t *testing.T) {
	addr, key, ca, dir := t5Lab(t)
	src := filepath.Join(dir, "held")
	if err := os.WriteFile(src, make([]byte, 96<<10), 0600); err != nil {
		t.Fatal(err)
	}
	var maxRelease time.Duration
	cycle := func() {
		t.Helper()
		c, err := dial([]string{"wss://" + addr + "/ws"}, nil, "", "", key, ca, false)
		if err != nil {
			t.Fatal(err)
		}
		defer c.conn.Close()
		if len(c.awaitAgents(time.Second*3)) != 2 {
			t.Fatal("unexpected agent list")
		}
		id := trackedRequestPrefix + "g-repeat"
		r, err := c.openRequest(id, "A", "fbegin", "fchunk", "fend", "err")
		if err != nil {
			t.Fatal(err)
		}
		defer r.release()
		if err = c.send(&wa.Msg{T: "get", ID: id, Agent: "A", Path: src, Rate: 1024}); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"fbegin", "fchunk"} {
			m, err := r.next(c.deadlineBudget(4 * time.Second))
			if err != nil || m.T != kind || m.Agent != "A" || m.ID != id {
				t.Fatalf("expected %s for A, err=%v", kind, err)
			}
		}
		if s, code := c.statPath("B", src, false, 3*time.Second); code != exitOK || s == nil || s.Agent != "B" || s.Size != 96<<10 {
			t.Fatal("B failed during download")
		}
		start := time.Now()
		_ = c.conn.Close()
		select {
		case <-c.doneCh:
		case <-time.After(3 * time.Second):
			t.Fatal("controller reader retained")
		}
		r.release()
		if c.activeRequestCount() != 0 {
			t.Fatal("old controller retained a subscription")
		}
		for {
			// os.Open holds the Windows source against rename until cancellation.
			if err := os.Rename(src, src+".closed"); err == nil {
				break
			} else if time.Since(start) > 3*time.Second {
				t.Fatalf("node still holds source after owner disconnect: %v", err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		maxRelease = max(maxRelease, time.Since(start))
		if err := os.Rename(src+".closed", src); err != nil {
			t.Fatal(err)
		}
	}
	sample := func(i int) (int64, int) {
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		g := runtime.NumGoroutine()
		t.Logf("cycles=%d controller_heap=%d goroutines=%d max_release=%v", i, mem.HeapAlloc, g, maxRelease)
		return int64(mem.HeapAlloc), g
	}
	n := 100
	if testing.Short() {
		n = 5
	}
	cycle()
	time.Sleep(150 * time.Millisecond)
	before, base := sample(0)
	for i := 1; i <= n; i++ {
		cycle()
		if i%25 == 0 {
			sample(i)
		}
	}
	time.Sleep(500 * time.Millisecond)
	after, live := sample(n)
	if after-before >= 4<<20 || live > base+2 {
		t.Errorf("controller growth heap=%d goroutines=%d", after-before, live-base)
	}
	audit, err := os.ReadFile(filepath.Join(dir, "hub.jsonl"))
	if err != nil || strings.Count(string(audit), `"agent_online"`) != 2 {
		t.Fatal("agents reconnected during churn")
	}
}
