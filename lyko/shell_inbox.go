package main

import (
	"errors"
	"fmt"

	wa "github.com/carbon-wolf/lykos/common"
)

const (
	// shellInboxMaxMsgs matches the old shared-channel backlog capacity so short
	// bursts keep working. The difference is that this inbox is private to one
	// session and an overflow becomes an explicit, recorded failure instead of a
	// silently discarded exit frame.
	shellInboxMaxMsgs = 4096
	// shellInboxMaxBytes bounds total queued output by encoded message size. It
	// is deliberately per session (not per connection), so an output flood can
	// only fill its own inbox and never blocks the shared connection read loop.
	shellInboxMaxBytes = 32 << 20
)

// openShellInbox creates the raw shell's owned, bounded request subscription.
// Shell output, errors and the terminal shell_exit share one FIFO, so accepted
// frames keep their wire order and the exit can never be displaced by unrelated
// connection traffic. The ID must be allocated with nextRequestID so frames
// arriving after closure are counted as drops instead of recreating a legacy
// route or leaking into the shared REPL channel.
func (c *ctl) openShellInbox(id, agentID string) (*request, error) {
	return c.openRequestWithLimits(id, agentID, shellInboxMaxMsgs, shellInboxMaxBytes, "sout", "shell_exit")
}

// drainShellInbox consumes all currently queued frames of the active raw shell
// session. Only the goroutine that owns local input calls it, preserving the
// request's single-consumer contract and output-before-exit ordering. Any
// sticky failure (queue overflow or byte limit) ends the session explicitly.
func (r *replState) drainShellInbox(c *ctl, sub *request) int {
	if sub == nil {
		return 0
	}
	consumed := 0
	for r.shellOn && r.shellSub == sub {
		m, ok, err := sub.tryRecv()
		if err != nil {
			if errors.Is(err, errRequestReleased) {
				return consumed
			}
			r.failShellInbox(c, err)
			return consumed
		}
		if !ok {
			return consumed
		}
		consumed++
		r.asyncMsg(*m)
	}
	return consumed
}

// failShellInbox ends a session whose response queue could not preserve the
// stream. The operator, recording and audit all receive the same explicit
// outcome: output incomplete and remote exit status unknown. This path never
// reports a clean remote exit.
func (r *replState) failShellInbox(c *ctl, cause error) {
	if r == nil || !r.shellOn {
		return
	}
	agentID, sid := r.ptyAgentID(), r.shellID
	detail := fmt.Sprintf("raw shell response queue overflow: output incomplete and exit status unknown: %v", cause)
	if c != nil && sid != "" {
		if err := c.send(&wa.Msg{T: "shell_stop", Agent: agentID, ID: sid}); err != nil {
			detail += "; shell_stop send failed: " + RedactForOutput(err.Error())
		}
	}
	r.ptyEndClean = false
	fmt.Fprintln(console, "\n[raw shell ended: output incomplete; response queue overflow; exit status unknown]")
	r.finishRawShellReportResult("output_overflow", detail, false)
	if r.ed != nil {
		r.ed.SetPrompt(r.prompt())
	}
}
