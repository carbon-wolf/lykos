package main

import (
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// TestN11ApprovalTargetRace exercises the exact background validation path
// (approval.validateFor) concurrently with the interactive target switching
// paths (cmdUse and ensureAgent auto-switch). Before the fix the validator read
// c.cur directly while the REPL wrote c.cur without synchronization, which the
// race detector reports; after the fix target changes are synchronized / epoch
// checked and background validation never reads a mutable c.cur.
//
// Synchronization is channel/sequence based (no sleeps): validators run only
// until one observes the switched epoch, while the writer keeps switching until
// that observation is signalled. This makes the test deterministic even when a
// validator goroutine is scheduled before the writer.
func TestN11ApprovalTargetRace(t *testing.T) {
	opts := xferOpts{Path: pathPolicy{URelayOnly: true}, AuditSource: "repl"}

	t.Run("cmdUse switches target concurrently with validateFor", func(t *testing.T) {
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node1"}, {ID: "node2"}})
		r := &replState{c: c}
		ap, err := newApproval(c, r, "node1", "put", "remote", "local", opts)
		if err != nil {
			t.Fatalf("newApproval: %v", err)
		}
		oldConsole := console
		console = &lockedBuffer{}
		t.Cleanup(func() { console = oldConsole })

		start := make(chan struct{})
		invalidSeen := make(chan struct{})
		stop := make(chan struct{})
		var once sync.Once
		markInvalid := func() { once.Do(func() { close(invalidSeen) }) }
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for {
					if verr := ap.validateFor("put", "remote", "local", opts); verr != nil {
						markInvalid()
						return
					}
					select {
					case <-stop:
						return
					default:
					}
					runtime.Gosched()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for n := 0; ; n++ {
				if n%2 == 0 {
					r.cmdUse("node2")
				} else {
					r.cmdUse("node1")
				}
				select {
				case <-invalidSeen:
					return
				case <-stop:
					return
				default:
				}
				runtime.Gosched()
			}
		}()
		close(start)
		select {
		case <-invalidSeen:
		case <-time.After(5 * time.Second):
			close(stop)
			wg.Wait()
			t.Fatal("validator never observed a target switch")
		}
		close(stop)
		wg.Wait()
		// Switching away and back must still invalidate the approval frozen at
		// creation (epoch, not current string equality).
		r.cmdUse("node1")
		if err := ap.validateFor("put", "remote", "local", opts); err == nil {
			t.Fatal("approval valid again after switching away and back")
		}
	})

	t.Run("ensureAgent auto-switch concurrently with validateFor", func(t *testing.T) {
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		c.setAgents([]wa.AgentInfo{{ID: "node2"}})
		r := &replState{c: c, ed: &lineEditor{raw: true, active: true, out: io.Discard, prompt: "> "}}
		ap, err := newApproval(c, r, "node1", "put", "remote", "local", opts)
		if err != nil {
			t.Fatalf("newApproval: %v", err)
		}
		start := make(chan struct{})
		invalidSeen := make(chan struct{})
		stop := make(chan struct{})
		var once sync.Once
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for {
					if verr := ap.validateFor("put", "remote", "local", opts); verr != nil {
						once.Do(func() { close(invalidSeen) })
						return
					}
					select {
					case <-stop:
						return
					default:
					}
					runtime.Gosched()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			// node1 is offline and node2 is the only online agent: ensureAgent
			// performs the auto-switch write to the target field/epoch.
			r.ensureAgent()
		}()
		close(start)
		select {
		case <-invalidSeen:
		case <-time.After(5 * time.Second):
			close(stop)
			wg.Wait()
			t.Fatal("validator never observed ensureAgent target switch")
		}
		close(stop)
		wg.Wait()
		if err := ap.validateFor("put", "remote", "local", opts); err == nil {
			t.Fatal("approval still valid after ensureAgent auto-switch")
		}
	})

	t.Run("concurrent background validate calls are race free", func(t *testing.T) {
		c := &ctl{cur: "node1", doneCh: make(chan struct{}), routes: map[string]*routeEnt{}}
		r := &replState{c: c}
		ap, err := newApproval(c, r, "node1", "get", "remote", "local", opts)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for n := 0; n < 50; n++ {
					if verr := ap.validateFor("get", "remote", "local", opts); verr != nil {
						t.Errorf("approval unexpectedly invalid with stable target: %v", verr)
					}
				}
			}()
		}
		close(start)
		wg.Wait()
	})
}
