package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const urelayCapabilityProbeTimeout = 3 * time.Second

var errURelayCapability = errors.New("target does not advertise relay-only P2P capability (--urelay requires a node that skips candidate collection and direct probing); no P2P operation was dispatched")

// urelayProbeRouteError is a hub/routing rejection of the capability probe.
type urelayProbeRouteError struct{ msg string }

func (e *urelayProbeRouteError) Error() string {
	return "relay-only capability probe rejected: " + e.msg
}

// probeGuardError wraps a dispatch guard refusal (approval or target
// invalidation) so callers can distinguish it from transport failures.
type probeGuardError struct{ err error }

func (e *probeGuardError) Error() string {
	return "relay-only capability probe refused: " + e.err.Error()
}
func (e *probeGuardError) Unwrap() error { return e.err }

// probeURelayNode verifies that the target node honours relay-only P2P setup
// before any operation-bearing p2p init or UDP socket exists. It uses the
// existing read-only ping/pong pair and carries its request/response in State,
// which old hubs already forward unchanged. An old node answers with an empty
// State, so capability absence becomes an explicit pre-dispatch failure
// instead of silently collecting candidates or probing direct paths.
func (c *ctl) probeURelayNode(ctx context.Context, budget waitBudget, agentID string, guard func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	phase := budget.capped(urelayCapabilityProbeTimeout)
	if phase.expired() {
		return errTimeout
	}
	id := c.nextRequestID("u")
	sub, oerr := c.openRequest(id, agentID, "pong", "err")
	if oerr != nil {
		return fmt.Errorf("open relay-only capability probe: %w", oerr)
	}
	defer sub.release()
	if _, serr := c.writeGuarded(ctx, phase, &wa.Msg{
		T: "ping", Agent: agentID, ID: id, State: wa.P2PRelayOnlyProbe,
	}, guard); serr != nil {
		if errors.Is(serr, errBudgetExpired) {
			return errTimeout
		}
		if putWaitCancelled(ctx, serr) {
			return serr
		}
		if guard != nil {
			if gerr := guard(); gerr != nil {
				return &probeGuardError{err: gerr}
			}
		}
		return fmt.Errorf("send relay-only capability probe: %w", serr)
	}
	timer, stopTimer := phase.after()
	defer stopTimer()
	for {
		changed := sub.changedChan()
		m, ok, rerr := sub.tryRecv()
		if rerr != nil {
			return rerr
		}
		if ok {
			switch m.T {
			case "err":
				return &urelayProbeRouteError{msg: m.Msg}
			case "pong":
				if wa.P2PRelayOnlyCapable(m.State) {
					return nil
				}
				return errURelayCapability
			}
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if phase.expired() {
			return errTimeout
		}
		if c.doneClosed() {
			return errConnClosed
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.doneCh:
			return errConnClosed
		case <-timer:
			return errTimeout
		}
	}
}
