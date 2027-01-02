//go:build integration

package main

import (
	"fmt"
	wa "github.com/carbon-wolf/lykos/common"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// All endpoints are local httptest WebSockets. The simulated nodes only
// synthesize replies. This is a routing test, not a file throughput benchmark.
func TestFieldR4Fanout(t *testing.T) {
	for _, n := range []int{1, 10, 100, 1000} {
		t.Run(fmt.Sprintf("nodes-%d", n), func(t *testing.T) {
			if testing.Short() && n > 100 {
				t.Skip("large local socket matrix")
			}
			e := newTestHub(t)
			nodes := make([]*wsClient, n)
			var received atomic.Int64
			var wg sync.WaitGroup
			join := func(i int) {
				id := fmt.Sprintf("sim-%d", i)
				nodes[i] = connectAgent(t, e, id, func(m *wa.Msg, send func(*wa.Msg)) {
					if m.T != "stat" {
						t.Errorf("unexpected node action %s", m.T)
						return
					}
					received.Add(1)
					send(&wa.Msg{T: "stat", Agent: id, ID: m.ID, Path: m.Path, OK: true})
				})
			}
			closeNodes := func() {
				for _, a := range nodes {
					if a != nil {
						_ = a.conn.Close()
					}
				}
				waitUntil(t, 30*time.Second, func() bool { return len(e.h.agentList()) == 0 })
			}
			for i := range nodes {
				join(i)
			}
			if got := len(e.h.agentList()); got != n {
				t.Fatalf("connected %d/%d", got, n)
			}
			var ctrls []*wsClient
			for _, k := range []int{1, 8} {
				for len(ctrls) < k {
					ctrls = append(ctrls, connectCtrlRO(t, e))
				}
				count := max(100, n)
				lat := make([]time.Duration, k*count)
				before := received.Load()
				gate := make(chan struct{})
				for i, c := range ctrls {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-gate
						for j := 0; j < count; j++ {
							id := fmt.Sprintf("probe-%d-%d-%d", k, i, j)
							dest := fmt.Sprintf("sim-%d", (i+j)%n)
							start := time.Now()
							c.send(&wa.Msg{T: "stat", Agent: dest, ID: id, Path: id})
							r := c.nextNonAgents(5 * time.Second)
							lat[i*count+j] = time.Since(start)
							if r == nil || !r.OK || r.T != "stat" || r.Agent != dest || r.ID != id || r.Path != id {
								t.Errorf("unmatched response %s", id)
								return
							}
						}
					}()
				}
				close(gate)
				wg.Wait()
				if got := received.Load() - before; got != int64(len(lat)) {
					t.Fatalf("dispatches=%d expected=%d", got, len(lat))
				}
				sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
				waitUntil(t, 3*time.Second, func() bool { return routeCountForPeers(e) == 0 })
				t.Logf("registered=%d controllers=%d metadata=%d p95=%v max=%v", n, k, len(lat), lat[(len(lat)*95-1)/100], lat[len(lat)-1])
			}
			// Keep readers draining lists while the entire population is replaced.
			before := received.Load()
			for _, c := range ctrls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sawEmpty := false
					deadline := time.After(75 * time.Second)
					for {
						select {
						case m, ok := <-c.msgs:
							if !ok || m.T != "agents" {
								t.Errorf("list stream ended: %v", c.lastReadErr())
								return
							}
							if len(m.List) == 0 {
								sawEmpty = true
							}
							if sawEmpty && len(m.List) == n {
								set := map[string]bool{}
								for _, a := range m.List {
									set[a.ID] = true
								}
								for i := 0; i < n; i++ {
									if !set[fmt.Sprintf("sim-%d", i)] {
										t.Error("incomplete registry")
										return
									}
								}
								return
							}
						case <-deadline:
							t.Error("list failed to converge")
							return
						}
					}
				}()
			}
			closeNodes()
			start := time.Now()
			var joining sync.WaitGroup
			slots := make(chan struct{}, 24)
			for i := range nodes {
				slots <- struct{}{}
				joining.Add(1)
				go func() { defer joining.Done(); defer func() { <-slots }(); join(i) }()
			}
			joining.Wait()
			wg.Wait()
			if received.Load() != before {
				t.Fatal("action replayed after reconnect")
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			t.Logf("reconnected=%d visibility=%d controllers=%d elapsed=%v heapMiB=%d", n, len(e.h.agentList()), len(ctrls), time.Since(start), ms.HeapAlloc>>20)
			for _, c := range ctrls {
				_ = c.conn.Close()
			}
			waitUntil(t, 10*time.Second, func() bool { e.h.mu.Lock(); defer e.h.mu.Unlock(); return len(e.h.ctrls) == 0 })
			closeNodes()
			if routeCountForPeers(e) != 0 {
				t.Fatal("orphaned routes")
			}
		})
	}
}

func TestFieldR4SharedAndIndependent(t *testing.T) {
	for _, work := range []string{"slow-source", "slow-reader", "logs"} {
		for _, shared := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/shared-%t", work, shared), func(t *testing.T) {
				e := newTestHub(t)
				const chunks = 512
				const probes = 60
				payload := strings.Repeat("s", 8192)
				connectAgent(t, e, "A", func(m *wa.Msg, send func(*wa.Msg)) {
					for i := 0; i < chunks; i++ {
						typ := "fchunk"
						if work == "logs" {
							typ = "out"
							if i%2 != 0 {
								typ = "eout"
							}
						}
						send(&wa.Msg{T: typ, ID: m.ID, Agent: "A", Offset: int64(i), D: payload})
						if work == "slow-source" || work == "logs" {
							time.Sleep(time.Millisecond)
						}
					}
					typ := "fend"
					if work == "logs" {
						typ = "exit"
					}
					send(&wa.Msg{T: typ, Agent: "A", ID: m.ID, OK: true})
				})
				connectAgent(t, e, "B", func(m *wa.Msg, send func(*wa.Msg)) {
					send(&wa.Msg{T: "stat", ID: m.ID, Agent: "B", Path: m.Path, OK: true})
				})
				a := connectCtrl(t, e)
				b := a
				if !shared {
					b = connectCtrl(t, e)
				}
				kind := "get"
				if work == "logs" {
					kind = "exec"
				}
				a.send(&wa.Msg{T: kind, ID: "stream", Agent: "A", Path: "synthetic"})
				at := make([]time.Time, probes)
				lat := make([]time.Duration, 0, probes)
				next := time.NewTicker(5 * time.Millisecond)
				defer next.Stop()
				deadline := time.After(20 * time.Second)
				sent, seen := 0, 0
				terminal := false
				var other <-chan *wa.Msg
				if !shared {
					other = b.msgs
				}
				for !terminal || len(lat) < probes {
					var m *wa.Msg
					select {
					case <-next.C:
						if sent < probes {
							key := fmt.Sprintf("b-%d", sent)
							at[sent] = time.Now()
							b.send(&wa.Msg{T: "stat", Agent: "B", ID: key, Path: key})
							sent++
						}
						continue
					case m = <-a.msgs:
						if !shared && m != nil && m.Agent != "A" {
							t.Fatal("foreign response on stream")
						}
					case m = <-other:
						if m != nil && m.Agent != "B" {
							t.Fatal("foreign response on metadata channel")
						}
					case <-deadline:
						t.Fatalf("starved stream=%d metadata=%d", seen, len(lat))
					}
					if m == nil {
						t.Fatal("connection lost")
					}
					if m.Agent == "B" {
						key := fmt.Sprintf("b-%d", len(lat))
						if m.ID != key || m.Path != key || m.T != "stat" || !m.OK || len(lat) >= sent {
							t.Fatalf("bad metadata: %s", m.ID)
						}
						lat = append(lat, time.Since(at[len(lat)]))
						continue
					}
					if m.Agent != "A" || m.ID != "stream" || terminal {
						t.Fatal("bad stream identity")
					}
					if m.T == "exit" || m.T == "fend" {
						if seen != chunks || !m.OK {
							t.Fatalf("incomplete stream: %d", seen)
						}
						terminal = true
						continue
					}
					if m.Offset != int64(seen) || m.D != payload {
						t.Fatalf("stream gap at %d", seen)
					}
					seen++
					if work == "slow-reader" {
						time.Sleep(time.Millisecond)
					}
				}
				sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
				t.Logf("frames=%d metadata=%d p95=%v max=%v", seen, len(lat), lat[(probes*95-1)/100], lat[probes-1])
				assertCtrlAlive(t, a)
				if !shared {
					assertCtrlAlive(t, b)
				}
			})
		}
	}
}
