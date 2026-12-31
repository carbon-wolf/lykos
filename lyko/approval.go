package main

import (
	"errors"
	"fmt"
	"strings"
)

// approval freezes everything a later execution must still match: the exact
// agent ID, the connection instance/generation, the action, source/target and
// destination paths, the operation options and (for sync --delete) the full
// deterministic plan identity (version, agent, roots, stored and computed
// digests). Background REPL work validates this object before dispatch and
// never substitutes the current c.cur for the bound agent.
//
// The plan's own validateApprovedSyncPlan remains the authoritative digest /
// root / item checker during execution; this object adds independent checks
// for agent equality, connection generation, current REPL target, options and
// plan identity, so neither a digest alone nor an agent string alone is treated
// as authorization.
type approval struct {
	conn *ctl
	repl *replState // non-nil for REPL-originated approvals

	agent  string
	action string
	remote string
	local  string
	opts   xferOpts // DeletePlan excluded; compared separately below
	// targetEpoch is the REPL target epoch frozen at approval creation. Background
	// validation compares this atomic epoch and never reads mutable c.cur.
	targetEpoch uint64
	nodeEpoch   uint64

	plan                 *syncPlan
	planVersion          int
	planAgent            string
	planRemote           string
	planLocal            string
	planDigest           string
	planStoredPlanSHA256 string
}

func freezeApprovalOpts(o xferOpts) xferOpts {
	o.DeletePlan = nil
	return o
}

// newApproval captures a read-only approval snapshot. It never dials, sends or
// writes files.
func newApproval(c *ctl, repl *replState, agentID, action, remote, local string, opts xferOpts) (*approval, error) {
	if c == nil {
		return nil, errors.New("approval requires a live connection instance")
	}
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("approval requires a non-empty agent ID")
	}
	if strings.TrimSpace(action) == "" {
		return nil, errors.New("approval requires an action")
	}
	if err := opts.Path.validate(); err != nil {
		return nil, err
	}
	ap := &approval{
		conn: c, repl: repl, nodeEpoch: c.observedEpoch(agentID), agent: agentID, action: action,
		remote: remote, local: local, opts: freezeApprovalOpts(opts),
	}
	if repl != nil {
		now := c.currentAgent()
		if now != agentID {
			return nil, fmt.Errorf("approval target %q does not match current target %q", agentID, now)
		}
		ap.targetEpoch = c.targetEpochValue()
	}
	if p := opts.DeletePlan; p != nil {
		ap.plan = p
		ap.planVersion = p.Version
		ap.planAgent = p.Agent
		ap.planRemote = p.RemoteRoot
		ap.planLocal = p.LocalRoot
		ap.planDigest = p.digest()
		ap.planStoredPlanSHA256 = p.PlanSHA256
	}
	return ap, nil
}

// validate checks the frozen identity against the live connection generation,
// current REPL target, current options and current plan contents. Any switch
// of node/connection/target/options/plan invalidates the approval before any
// network or filesystem work occurs.
func (a *approval) validate(currentOpts xferOpts) error {
	if a == nil {
		return errors.New("approval is missing")
	}
	return a.validateFor(a.action, a.remote, a.local, currentOpts)
}

// validateFor additionally binds the action and source/target paths supplied by
// the execution site. A background task passes its frozen locals here; it never
// reads the mutable REPL c.cur as a target.
func (a *approval) validateFor(action, remote, local string, currentOpts xferOpts) error {
	if a == nil {
		return errors.New("approval is missing")
	}
	if action != a.action {
		return fmt.Errorf("approval invalid: action changed from %q to %q", a.action, action)
	}
	if remote != a.remote || local != a.local {
		return errors.New("approval invalid: source/target path changed after approval")
	}
	if a.conn == nil {
		return errors.New("approval connection is missing")
	}
	if a.conn.observedEpoch(a.agent) != a.nodeEpoch {
		return errors.New("approval invalid: node session changed; re-approve required")
	}
	if a.repl != nil {
		cur := a.repl.getC()
		if cur != a.conn {
			return errors.New("approval invalid: connection generation changed (reconnected); re-approve required")
		}
	}
	if freezeApprovalOpts(currentOpts) != a.opts {
		return errors.New("approval invalid: operation options changed after approval; re-approve required")
	}
	if a.repl != nil {
		// Never read mutable c.cur from background work: the epoch is advanced
		// under ctl.targetMu by use/ensureAgent/startup. Switching away and back
		// still changes the epoch, so the old approval stays invalid.
		if a.conn.targetEpochValue() != a.targetEpoch {
			return fmt.Errorf("approval invalid: target changed after approval (epoch %d -> %d); re-approve required", a.targetEpoch, a.conn.targetEpochValue())
		}
	}
	if a.plan == nil {
		if currentOpts.DeletePlan != nil {
			return errors.New("approval invalid: unexpected delete plan for a non-plan approval")
		}
		return nil
	}
	p := currentOpts.DeletePlan
	if p == nil {
		return errors.New("approval invalid: approved delete plan is missing")
	}
	if p != a.plan {
		return errors.New("approval invalid: delete plan was replaced after approval")
	}
	if p.Version != a.planVersion || p.Agent != a.planAgent || p.RemoteRoot != a.planRemote || p.LocalRoot != a.planLocal {
		return errors.New("approval invalid: delete plan identity changed after approval")
	}
	if p.Agent == "" || p.Agent != a.agent {
		return fmt.Errorf("approval invalid: delete plan agent %q does not match bound target %q", p.Agent, a.agent)
	}
	if p.PlanSHA256 != a.planStoredPlanSHA256 || p.digest() != a.planDigest {
		return errors.New("approval invalid: delete plan digest changed after approval; re-plan required")
	}
	// Existing validator independently checks version/root/agent/digest/items.
	if _, err := validateApprovedSyncPlan(p, a.agent, a.remote, a.local); err != nil {
		return fmt.Errorf("approval invalid: %w", err)
	}
	return nil
}
