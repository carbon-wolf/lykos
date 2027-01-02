package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type urelayFakeSession struct {
	candsCalls atomic.Int32
	punchCalls atomic.Int32
	setupCalls atomic.Int32
	joinCalls  atomic.Int32
	closeCalls atomic.Int32
	startCalls atomic.Int32
}

func (s *urelayFakeSession) StartHandshake() ([]byte, error) {
	s.startCalls.Add(1)
	return []byte("m1"), nil
}
func (s *urelayFakeSession) HandshakeStep([]byte) ([]byte, error) { return []byte("m3"), nil }
func (s *urelayFakeSession) Cands(string) []wa.P2PCand {
	s.candsCalls.Add(1)
	return []wa.P2PCand{{Kind: 1, Addr: "127.0.0.1:9"}}
}
func (s *urelayFakeSession) Punch([]wa.P2PCand, time.Duration) (*net.UDPAddr, error) {
	s.punchCalls.Add(1)
	return nil, errors.New("direct probe must not run under --urelay")
}
func (s *urelayFakeSession) CancelPunch() {}
func (s *urelayFakeSession) SetupRelay(string, []byte, byte, string) error {
	s.setupCalls.Add(1)
	return nil
}
func (s *urelayFakeSession) UpdateRelayTicket(string) error { return nil }
func (s *urelayFakeSession) JoinRelay(time.Duration) error {
	s.joinCalls.Add(1)
	return nil
}
func (s *urelayFakeSession) Close() { s.closeCalls.Add(1) }

// TestP2PURelaySkipsCandidatesAndDirectProbe covers a capable node: the
// controller verifies relay-only support before dispatching init, carries the
// marker in State, waits for the handshake confirmation without requiring cand,
// and uses only relay setup/join before the data phase.
func TestP2PURelaySkipsCandidatesAndDirectProbe(t *testing.T) {
	for _, gzip := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "gzip"}[gzip], func(t *testing.T) {
			h := newN11TestHub(t)
			sess := &urelayFakeSession{}
			var transferMode atomic.Value
			done := make(chan error, 1)
			go func() {
				_, err := h.Ctl.p2pRun("agent-1", p2pOp{
					op: "put", policy: pathPolicy{URelayOnly: true}, gzip: gzip,
					budget: h.Ctl.deadlineBudget(3 * time.Second),
					ctx:    context.Background(), session: sess,
				}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
					transferMode.Store(mode)
					return p2pRes{Mode: mode, Size: 1, SHA256: "x"}, nil
				})
				done <- err
			}()
			var frames []wa.Msg
			for {
				select {
				case m := <-h.Sent:
					frames = append(frames, m)
					switch {
					case m.T == "ping":
						if m.State != wa.P2PRelayOnlyProbe {
							t.Fatalf("capability probe State=%q", m.State)
						}
						h.Route(wa.Msg{T: "pong", ID: m.ID, State: wa.P2PRelayOnlyCapability})
					case m.T == "p2p" && m.Cmd == "init":
						want := wa.P2PInitState(gzip, true)
						if m.State != want {
							t.Fatalf("init State=%q, want %q", m.State, want)
						}
						// A capable node only needs to confirm the handshake. No
						// candidate frame is sent by either side.
						h.Route(wa.Msg{T: "p2p", ID: m.ID, Cmd: "ack", D: "ack"})
					case m.T == "p2p" && m.Cmd == "relay":
						h.Route(wa.Msg{T: "p2p", ID: m.ID, Cmd: "relay_ticket", D: strings.Repeat("T", wa.RelayTicketSize)})
					}
				case err := <-done:
					if err != nil {
						t.Fatalf("relay-only p2pRun failed: %v", err)
					}
					if got, _ := transferMode.Load().(string); got != "udp-relay" {
						t.Fatalf("transfer mode=%q, want udp-relay", got)
					}
					if sess.candsCalls.Load() != 0 || sess.punchCalls.Load() != 0 {
						t.Fatalf("--urelay called Cands=%d Punch=%d; want zero", sess.candsCalls.Load(), sess.punchCalls.Load())
					}
					if sess.setupCalls.Load() != 1 || sess.joinCalls.Load() != 1 {
						t.Fatalf("relay setup=%d join=%d, want 1/1", sess.setupCalls.Load(), sess.joinCalls.Load())
					}
					var sawPing, sawInit, sawRelay bool
					for _, m := range frames {
						if m.T == "p2p" && m.Cmd == "cand" {
							t.Fatalf("--urelay sent cand frame: %+v", m)
						}
						switch {
						case m.T == "ping":
							sawPing = true
						case m.T == "p2p" && m.Cmd == "init":
							sawInit = true
						case m.T == "p2p" && m.Cmd == "relay":
							sawRelay = true
						}
					}
					if !sawPing || !sawInit || !sawRelay {
						t.Fatalf("missing frames: ping=%v init=%v relay=%v (%+v)", sawPing, sawInit, sawRelay, frames)
					}
					return
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for relay-only p2pRun")
				}
			}
		})
	}
}

// TestP2PURelayRefusesLegacyNodeBeforeDispatch covers an old node that ignores
// the probe and returns pong without the capability marker. The operation must
// be refused before init/socket work; this is not a transient network error
// and therefore must not silently fall back to another path.
func TestP2PURelayRefusesLegacyNodeBeforeDispatch(t *testing.T) {
	h := newN11TestHub(t)
	sess := &urelayFakeSession{}
	done := make(chan error, 1)
	go func() {
		_, err := h.Ctl.p2pRun("agent-1", p2pOp{
			op: "put", policy: pathPolicy{URelayOnly: true},
			budget: h.Ctl.deadlineBudget(3 * time.Second),
			ctx:    context.Background(), session: sess,
		}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
			t.Error("transfer must not run without relay-only capability")
			return p2pRes{}, nil
		})
		done <- err
	}()
	m := h.Next(t, "relay-only capability probe")
	if m.T != "ping" || m.State != wa.P2PRelayOnlyProbe {
		t.Fatalf("first frame=%+v, want relay-only ping probe", m)
	}
	h.Route(wa.Msg{T: "pong", ID: m.ID}) // legacy node: no State capability
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("p2pRun did not reject legacy node")
	}
	if err == nil || !strings.Contains(err.Error(), "relay-only P2P capability") {
		t.Fatalf("legacy node error=%v, want explicit capability refusal", err)
	}
	state, _, code := p2pErrorDetails(err)
	if state != p2pStateNotStarted || code != "urelay-unsupported" {
		t.Fatalf("legacy node state=%s code=%q, want not-started/urelay-unsupported", state, code)
	}
	if sess.startCalls.Load() != 0 || sess.candsCalls.Load() != 0 || sess.punchCalls.Load() != 0 {
		t.Fatalf("legacy-node refusal still touched session: start=%d cands=%d punch=%d", sess.startCalls.Load(), sess.candsCalls.Load(), sess.punchCalls.Load())
	}
	var pe *p2pError
	if !errors.As(err, &pe) || pe.Kind != failureProtocol {
		t.Fatalf("legacy-node error kind=%v, want failureProtocol", pe)
	}
	if downloadCanFallback(err) {
		t.Fatal("capability absence must not trigger WSS download fallback")
	}
	plan := putPlan{nextPath: writePathWSS, tried: map[writePath]bool{writePathP2P: true}}
	budget := retryBudget{Remaining: 1, SourceUnchanged: true, LinkUnchanged: true, ApprovalOK: true}
	if dec := decidePut(plan, p2pPutAttemptFacts(err), budget); dec.nextPath != "" || dec.conclusion != putResultNotCommitted {
		t.Fatalf("capability refusal put decision=%+v, want not-committed/no automatic path change", dec)
	}
	h.AssertNoExtraFrames(t)
	if h.Count("p2p") != 0 {
		t.Fatalf("refusal sent %d p2p frame(s)", h.Count("p2p"))
	}
}

// TestP2PURelayProbeTimeoutAndLateReply ensures a slow capability probe yields
// a definite pre-dispatch timeout and that a late pong cannot later create an
// operation-bearing init or resurrect the request.
func TestP2PURelayProbeTimeoutAndLateReply(t *testing.T) {
	h := newN11TestHub(t)
	clk := newFakeBudgetClock()
	h.Ctl.budgetClk = clk
	sess := &urelayFakeSession{}
	done := make(chan error, 1)
	go func() {
		_, err := h.Ctl.p2pRun("agent-1", p2pOp{
			op: "get", policy: pathPolicy{URelayOnly: true},
			budget: h.Ctl.deadlineBudget(3 * time.Second),
			ctx:    context.Background(), session: sess,
		}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
			return p2pRes{}, errors.New("transfer must not start")
		})
		done <- err
	}()
	m := h.Next(t, "relay-only probe")
	if m.T != "ping" {
		t.Fatalf("first frame=%+v", m)
	}
	clk.Advance(urelayCapabilityProbeTimeout + time.Millisecond)
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("p2pRun did not return after capability probe timeout")
	}
	if err == nil || !errors.Is(err, errTimeout) {
		t.Fatalf("probe timeout error=%v, want errTimeout", err)
	}
	state, _, code := p2pErrorDetails(err)
	if state != p2pStateNotStarted || code != "urelay-probe-timeout" {
		t.Fatalf("probe timeout state=%s code=%q", state, code)
	}
	var pe *p2pError
	if !errors.As(err, &pe) || pe.Kind != failureNetwork {
		t.Fatalf("probe timeout kind=%v, want failureNetwork (documented pre-dispatch WSS fallback)", pe)
	}
	if !downloadCanFallback(err) {
		t.Fatal("pre-dispatch probe timeout must keep the documented WSS download fallback")
	}
	if sess.startCalls.Load() != 0 || sess.candsCalls.Load() != 0 || sess.punchCalls.Load() != 0 ||
		sess.setupCalls.Load() != 0 || sess.joinCalls.Load() != 0 {
		t.Fatalf("timed-out probe started transport work: %+v", sess)
	}
	before := h.Ctl.droppedFrameCount()
	h.Route(wa.Msg{T: "pong", ID: m.ID, State: wa.P2PRelayOnlyCapability})
	h.Route(wa.Msg{T: "pong", ID: m.ID, State: wa.P2PRelayOnlyCapability})
	if got := h.Ctl.droppedFrameCount() - before; got != 2 {
		t.Fatalf("late pong frames counted %d drops, want 2", got)
	}
	if h.Ctl.activeRequestCount() != 0 {
		t.Fatalf("late pong recreated or left %d active subscription(s)", h.Ctl.activeRequestCount())
	}
	h.AssertNoExtraFrames(t)
	if h.Count("p2p") != 0 {
		t.Fatalf("timed-out probe sent %d p2p frame(s)", h.Count("p2p"))
	}
}

func TestP2PURelayProbeGuardAndCancelAreNonRetryable(t *testing.T) {
	t.Run("guard refusal before any frame", func(t *testing.T) {
		h := newN11TestHub(t)
		sess := &urelayFakeSession{}
		guardErr := errors.New("approval invalid: target switched")
		_, err := h.Ctl.p2pRun("agent-1", p2pOp{
			op: "put", policy: pathPolicy{URelayOnly: true},
			budget: h.Ctl.deadlineBudget(3 * time.Second), ctx: context.Background(),
			session: sess, guard: func() error { return guardErr },
		}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
			t.Fatal("transfer ran after guard refusal")
			return p2pRes{}, nil
		})
		if !errors.Is(err, guardErr) {
			t.Fatalf("guard refusal error=%v, want wrapped guard error", err)
		}
		state, _, code := p2pErrorDetails(err)
		var pe *p2pError
		if state != p2pStateNotStarted || code != "urelay-probe" || !errors.As(err, &pe) || pe.Kind != failureProtocol {
			t.Fatalf("guard refusal state=%s code=%q kind=%v, want not-started/urelay-probe/protocol", state, code, pe.Kind)
		}
		if sess.startCalls.Load() != 0 || sess.candsCalls.Load() != 0 || sess.punchCalls.Load() != 0 {
			t.Fatalf("guard refusal touched session: start=%d cands=%d punch=%d", sess.startCalls.Load(), sess.candsCalls.Load(), sess.punchCalls.Load())
		}
		h.AssertNoExtraFrames(t)
	})

	t.Run("cancel during capability wait", func(t *testing.T) {
		h := newN11TestHub(t)
		sess := &urelayFakeSession{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := h.Ctl.p2pRun("agent-1", p2pOp{
				op: "get", policy: pathPolicy{URelayOnly: true},
				budget: h.Ctl.deadlineBudget(3 * time.Second), ctx: ctx, session: sess,
			}, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
				return p2pRes{}, errors.New("transfer must not run")
			})
			done <- err
		}()
		m := h.Next(t, "relay-only probe")
		if m.T != "ping" {
			t.Fatalf("probe frame=%+v", m)
		}
		cancel()
		var err error
		select {
		case err = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled probe did not return")
		}
		state, _, code := p2pErrorDetails(err)
		var pe *p2pError
		if err == nil || !errors.As(err, &pe) || state != p2pStateNotStarted || code != "cancelled" || pe.Kind != failureCancel {
			t.Fatalf("cancelled probe err=%v state=%s code=%q, want not-started/cancelled/cancel", err, state, code)
		}
		if downloadCanFallback(err) {
			t.Fatal("cancelled probe must not allow WSS fallback")
		}
		if sess.startCalls.Load() != 0 || sess.candsCalls.Load() != 0 || sess.punchCalls.Load() != 0 {
			t.Fatalf("cancelled probe touched session: start=%d cands=%d punch=%d", sess.startCalls.Load(), sess.candsCalls.Load(), sess.punchCalls.Load())
		}
	})
}

func TestP2PStateMarkerOnlyOnInitNotReusedFile(t *testing.T) {
	op := p2pOp{op: "put", gzip: true, policy: pathPolicy{URelayOnly: true}}
	initMsg := op.msg("agent-1", "id", "init", "m1")
	if got, want := initMsg.State, wa.P2PInitState(true, true); got != want {
		t.Fatalf("init State=%q, want %q", got, want)
	}
	fileMsg := op.msg("agent-1", "id", "file", "")
	if fileMsg.State != "gz" {
		t.Fatalf("reused file State=%q, want legacy \"gz\"", fileMsg.State)
	}
	// Auto mode must not send the relay-only marker at all.
	auto := p2pOp{op: "put", gzip: true}
	if got := auto.msg("agent-1", "id", "init", "m1").State; got != "gz" {
		t.Fatalf("auto init State=%q, want \"gz\"", got)
	}
}
