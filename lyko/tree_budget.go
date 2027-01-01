package main

import (
	"time"
)

// tarBudgetStop is the cooperative cancellation/expiry check used at local
// tar read/write boundaries. It never partially reports a file as succeeded.
var tarBudgetStop = treeBudgetStopped

func treeBudgetStopped(b waitBudget) bool {
	return !b.valid() || b.expired()
}

// treeLegacyTimeout derives the remaining allowance for legacy hook signatures.
// The production tree paths pass waitBudget directly; this adapter is only for
// existing test seams and callers that still accept a duration.
func treeLegacyTimeout(b waitBudget, fallback time.Duration) time.Duration {
	switch b.kind {
	case budgetDeadline:
		return b.remaining()
	case budgetUnlimited:
		return fallback
	default:
		return 0
	}
}

// treeDispatchBlocked is checked immediately before every new tree file
// dispatch. Budget expiry is reported separately from cancellation so callers
// can keep the exit code and JSON result unambiguous.
func treeDispatchBlocked(c *ctl, b waitBudget) (blocked, timedOut bool) {
	if !b.valid() || b.expired() {
		return true, true
	}
	if syncCancelled(c) {
		return true, false
	}
	return false, false
}

// treeListDirWithin keeps the existing getTreeListDir test seam while the
// production implementation uses the tree's exact absolute budget.
func treeListDirWithin(c *ctl, agentID, remoteDir string, timeout time.Duration, budget waitBudget) (*lsOut, int) {
	if getTreeListDir == nil {
		return c.listDirWithin(agentID, remoteDir, true, budget)
	}
	if !budget.valid() || budget.expired() {
		return &lsOut{Agent: agentID, Error: errTimeout.Error()}, exitTimeout
	}
	return getTreeListDir(c, agentID, remoteDir, treeLegacyTimeout(budget, timeout))
}
