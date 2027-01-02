package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"golang.org/x/term"
)

// ptyDetachByte is Ctrl-] — a local escape that detaches from the full PTY
// shell and terminates the remote session. Everything else (including Ctrl-C,
// Ctrl-D, Ctrl-Z, arrows, Tab and paste) is forwarded verbatim.
const ptyDetachByte = 0x1d

// agentSupportsPTY reports whether the target advertises litenode's PTY shell
// protocol. Older Windows nodes never interpret PTY input as raw bytes.
func agentSupportsPTY(a *wa.AgentInfo) bool {
	if a == nil {
		return false
	}
	v := a.Ver
	if v == wa.WindowsPTYVersion {
		return true
	}
	if !strings.HasPrefix(v, "litenode/") {
		return false
	}
	v = strings.TrimPrefix(v, "litenode/")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	var ver [3]uint64
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return false
		}
		ver[i] = n
	}
	return ver[0] > 0 || ver[1] >= 5
}

// canPTYPassthrough reports whether the line editor owns an interactive raw
// stdin byte pump (real terminal, AGCTL_PLAIN unset). Without it the caller
// must stay in the legacy line shell.
func (r *replState) canPTYPassthrough() bool {
	return r.ed != nil && r.ed.raw && r.ed.inCh != nil
}

// ptyTerminalSizeFn is a test seam; production reads the local terminal size.
var ptyTerminalSizeFn = func() (cols, rows int, ok bool) {
	w, h, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

func (r *replState) ptyTerminalSize() (cols, rows int, ok bool) {
	return ptyTerminalSizeFn()
}

// ptyWrite writes terminal bytes verbatim to the local terminal, bypassing the
// line editor's newline normalization and prompt redraw machinery.
func (r *replState) ptyWrite(s string) {
	if s == "" {
		return
	}
	var out io.Writer = console
	if r.ed != nil && r.ed.out != nil {
		out = r.ed.out
	}
	_, _ = io.WriteString(out, s)
}

// writePTYReset restores the local terminal modes an application may have left
// behind when the PTY session is killed locally (SGR, cursor visibility and the
// alternate screen). It is harmless after a normal remote exit.
func (r *replState) writePTYReset() {
	r.ptyWrite("\x1b[0m\x1b[?25h\x1b[?1049l")
}

// restoreREPLScreen is used after a clean shell exit or local detach: reset the
// terminal modes, clear the visible screen but preserve user scrollback,
// home the cursor and redraw the same REPL banner shown at startup. The next
// lineEditor.ReadLine then draws the prompt at the top of a clean screen.
func (r *replState) restoreREPLScreen() {
	r.ptyWrite("\x1b[0m\x1b[?25h\x1b[?1049l\x1b[2J\x1b[H")
	printREPLBanner(console)
}

func (r *replState) ptyAgentID() string {
	if r.shellRec != nil && r.shellRec.agent != "" {
		return r.shellRec.agent
	}
	if c := r.getC(); c != nil {
		return c.currentAgent()
	}
	return ""
}

// splitPTYDetach separates bytes before a local detach key (Ctrl-]). Bytes
// after the detach key are intentionally discarded because the session ends.
func splitPTYDetach(data []byte) (before []byte, detach bool) {
	if idx := bytes.IndexByte(data, ptyDetachByte); idx >= 0 {
		return data[:idx], true
	}
	return data, false
}

// Refuse stale input, including a disconnect/reconnect under the same ID.
// Even a stop frame must not be sent to the replacement node.
func (r *replState) ptySessionCurrent(c *ctl) bool {
	if !r.shellOn || !r.shellPTY {
		return false
	}
	id := r.ptyAgentID()
	if c == nil || c != r.getC() || c.currentAgent() != id ||
		c.targetEpochValue() != r.ptyTargetEpoch || c.observedEpoch(id) != r.ptyNodeEpoch {
		r.finishRawShellReportResult("agent_changed", "PTY target changed", false)
		fmt.Fprintln(console, "[PTY target changed; session closed]")
		return false
	}
	return true
}

// Terminal input can be split at any byte and password prompts may have no
// echo. Pattern matching individual keystrokes cannot protect the recording.
const ptyInputMask = "[PTY input redacted]"

func (r *replState) sendPTYInput(c *ctl, data []byte) {
	if len(data) == 0 || !r.ptySessionCurrent(c) {
		return
	}
	entry := clientAuditEntry{Source: replShellAuditSource, Agent: r.ptyAgentID(), Action: "shell_input", Target: ptyInputMask,
		Session: r.shellID, GateTier: rawShellTier, GateRule: shellRecordModePTY}
	rec := r.shellRec
	if rec == nil {
		r.abortRawShell("record_error", fmt.Errorf("session recording unavailable"), entry)
		return
	}
	entry.Recording = rec.Path()
	dec := gateDecision{Tier: entry.GateTier, Rule: entry.GateRule}
	if err := rec.recordInput(ptyInputMask, dec, "unsafe_send"); err != nil {
		r.abortRawShell("record_error", fmt.Errorf("record input: %w", err), entry)
		return
	}
	if err := c.send(&wa.Msg{T: "sin", Agent: entry.Agent, ID: r.shellID, D: string(data)}); err != nil {
		r.abortRawShell("send_error", fmt.Errorf("send sin: %w", err), entry)
		return
	}
	entry.Decision = "unsafe_send"
	entry.OK = true
	activeAudit.Log(entry)
}

func (r *replState) sendPTYResize(c *ctl, cols, rows int) {
	if cols <= 0 || rows <= 0 || !r.ptySessionCurrent(c) {
		return
	}
	if err := c.send(&wa.Msg{T: "sin", Agent: r.ptyAgentID(), ID: r.shellID, State: "resize", D: fmt.Sprintf("%d,%d", cols, rows)}); err != nil {
		r.abortRawShell("send_error", fmt.Errorf("resize terminal: %w", err), clientAuditEntry{Action: "shell_resize"})
	}
}

// detachPTYShell is the local Ctrl-] path: stop the remote PTY session, close
// the recording/audit, and leave the screen in a usable state.
func (r *replState) detachPTYShell(c *ctl) {
	if !r.ptySessionCurrent(c) {
		return
	}
	agentID := r.ptyAgentID()
	sid := r.shellID
	ok := true
	errText := "left PTY shell"
	if c != nil && sid != "" {
		if err := c.send(&wa.Msg{T: "shell_stop", Agent: agentID, ID: sid}); err != nil {
			ok = false
			errText = "left PTY shell; shell_stop send failed: " + err.Error()
		}
	}
	r.ptyEndClean = ok
	r.finishRawShellReportResult("local_quit", errText, ok)
	if !ok {
		r.ptyWrite("\r\n[left PTY shell; shell_stop send failed]\r\n")
	}
}

// runPTYShell is the REPL's full-terminal pass-through loop. The local terminal
// is already in raw mode (the line editor owns the raw stdin pump); this loop
// forwards every byte except Ctrl-] to the remote PTY, renders remote output
// verbatim, and polls the local window size to send TIOCSWINSZ-equivalent
// resize updates.
func (r *replState) runPTYShell() {
	c := r.getC()
	if !r.ptySessionCurrent(c) {
		return
	}
	if !r.canPTYPassthrough() {
		r.finishRawShellOnREPLExit("input_error", "PTY input channel unavailable")
		fmt.Fprintln(console, "\n[PTY shell input unavailable]")
		return
	}
	lastCols, lastRows, haveSize := r.ptyTerminalSize()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	defer func() {
		if r.ptyEndClean {
			r.restoreREPLScreen()
		} else {
			r.writePTYReset()
		}
	}()
	for r.shellOn && r.shellPTY && !r.quit {
		var shellWake <-chan struct{}
		shellSub := r.shellSub
		if c != nil && shellSub != nil {
			// Snapshot before draining so a frame delivered during the drain
			// closes this wake channel rather than being missed by the select.
			shellWake = shellSub.changedChan()
			r.drainShellInbox(c, shellSub)
			if !r.shellOn || !r.shellPTY || r.shellSub != shellSub {
				// Remote exit, error, overflow or target loss ended this session.
				continue
			}
		}
		select {
		case b, ok := <-r.ed.inCh:
			// Prefer frames already received from the session over new local
			// input, so a queued remote exit/error is reported before bytes can
			// still be sent into an ended shell.
			if c != nil && r.shellSub != nil {
				shellSub = r.shellSub
				r.drainShellInbox(c, shellSub)
				if !r.shellOn || !r.shellPTY || r.shellSub != shellSub {
					continue
				}
			}
			if !ok {
				if r.ptySessionCurrent(c) {
					r.finishRawShellOnREPLExit("input_closed", "stdin closed")
				}
				return
			}
			buf := []byte{b}
			// Coalesce bytes already queued (paste / fast typing) into one frame.
		drain:
			for len(buf) < 4096 {
				select {
				case nb, ok := <-r.ed.inCh:
					if !ok {
						break drain
					}
					buf = append(buf, nb)
				default:
					break drain
				}
			}
			before, detach := splitPTYDetach(buf)
			if len(before) > 0 {
				r.sendPTYInput(c, before)
				if !r.shellOn {
					return
				}
			}
			if detach {
				r.detachPTYShell(c)
				return
			}
		case m, ok := <-c.msgCh:
			if !ok {
				// Deliver any terminal already queued behind final output before
				// reporting the closed connection generation.
				if r.shellOn && r.shellSub != nil {
					r.drainShellInbox(c, r.shellSub)
					if !r.shellOn {
						continue
					}
				}
				r.finishRawShellReportResult("connection_closed", "connection closed", false)
				return
			}
			if r.ptySessionCurrent(c) {
				r.asyncMsg(m)
			}
		case <-shellWake:
		case <-ticker.C:
			if !r.ptySessionCurrent(c) {
				return
			}
			if cols, rows, ok := r.ptyTerminalSize(); ok {
				if !haveSize || cols != lastCols || rows != lastRows {
					lastCols, lastRows, haveSize = cols, rows, true
					r.sendPTYResize(c, cols, rows)
				}
			}
		}
	}
}
