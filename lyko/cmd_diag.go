package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type msgOut struct {
	OK      bool   `json:"ok"`
	Agent   string `json:"agent,omitempty"`
	Message string `json:"message,omitempty"`
	RttMs   int64  `json:"rttMs,omitempty"`
	Text    string `json:"text,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (c *ctl) doPingJSON(agentID string, timeout time.Duration) (*msgOut, int) {
	id := c.nextRequestID("n")
	start := time.Now()
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "pong", "err")
	if oerr != nil {
		return &msgOut{Agent: agentID, Error: "request could not be registered: " + oerr.Error()}, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "ping", Agent: agentID, ID: id}); serr != nil {
		return &msgOut{Agent: agentID, Error: "send ping: " + serr.Error()}, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		return &msgOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &msgOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	return &msgOut{OK: true, Agent: agentID, RttMs: time.Since(start).Milliseconds()}, exitOK
}

func (c *ctl) doElevateJSON(agentID string, timeout time.Duration) (*msgOut, int) {
	id := c.nextRequestID("u")
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "msg", "err")
	if oerr != nil {
		return &msgOut{Agent: agentID, Error: "request could not be registered: " + oerr.Error()}, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "elevate", Agent: agentID, ID: id}); serr != nil {
		return &msgOut{Agent: agentID, Error: "send elevate: " + serr.Error()}, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		return &msgOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &msgOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	return &msgOut{OK: true, Agent: agentID, Message: m.Msg}, exitOK
}

// doBye 通知目标 lykod 优雅停止并退出，同时确认它从在线列表消失。
func (c *ctl) doBye(agentID string) (*msgOut, int) {
	id := c.nextRequestID("b")
	budget := c.deadlineBudget(3 * time.Second)
	sub, oerr := c.openRequest(id, agentID, "msg", "err")
	if oerr != nil {
		return &msgOut{Agent: agentID, Error: "request could not be registered: " + oerr.Error()}, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "bye", Agent: agentID, ID: id}); serr != nil {
		return &msgOut{Agent: agentID, Error: "send bye: " + serr.Error()}, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil && !errors.Is(err, errTimeout) {
		return &msgOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m != nil && m.T == "err" {
		return &msgOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.awaitAgents(1500 * time.Millisecond)
		if c.agentByID(agentID) == nil {
			return &msgOut{OK: true, Agent: agentID, Message: "agent stopped and went offline"}, exitOK
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return &msgOut{Agent: agentID, Error: "agent is still online after stop (another instance may share this id)"}, exitFailed
}

func (c *ctl) waitAgent(id string, timeout time.Duration) (*wa.AgentInfo, error) {
	if a := c.agentByID(id); a != nil {
		return a, nil
	}
	if id == "" {
		if list := c.agentSnapshot(); len(list) > 0 {
			a := list[0]
			return &a, nil
		}
	}
	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	for {
		select {
		case m := <-c.agCh:

			if m.T == "agents" {
				// routeMsg already applied this notification in receive order.
				if a := c.agentByID(id); a != nil {
					return a, nil
				}
				if id == "" {
					if list := c.agentSnapshot(); len(list) > 0 {
						a := list[0]
						return &a, nil
					}
				}
			}
		case <-tk.C:
			if _, serr := c.writeTracked(c.deadlineBudget(2*time.Second), &wa.Msg{T: "list"}); serr != nil {
				return nil, fmt.Errorf("send list: %w", serr)
			}
		case <-c.doneCh:
			return nil, errConnClosed
		case <-dl:
			return nil, errTimeout
		}
	}
}

// ---------- sysinfo ----------

type sysinfoOut struct {
	OK      bool            `json:"ok"`
	Agent   string          `json:"agent"`
	Sysinfo json.RawMessage `json:"sysinfo,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func (c *ctl) sysinfo(agentID string, timeout time.Duration) (*sysinfoOut, int) {
	res := &sysinfoOut{Agent: agentID}
	id := c.nextRequestID("i")
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "sysinfo", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "sysinfo", Agent: agentID, ID: id}); serr != nil {
		res.Error = "send sysinfo: " + serr.Error()
		return res, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	res.OK = true
	res.Sysinfo = json.RawMessage(m.D)
	return res, exitOK
}

// ---------- screenshot ----------

type shotOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Path  string `json:"path,omitempty"`
	Size  int64  `json:"size,omitempty"`
	Error string `json:"error,omitempty"`
}

func (c *ctl) screenshot(agentID, outPath string, timeout time.Duration) (*shotOut, int) {
	return c.screenshotWithOps(agentID, outPath, timeout, wa.DefaultFileCommitOps())
}

// screenshotWithOps receives a screenshot through one exclusive FileCommit
// stage and only replaces the target after ordered sync+close and actual
// size+SHA verification. The screenshot protocol has no SHA256 field today, so
// fbegin.OK, fend.OK, declared/actual lengths, base64 decoding, write errors and
// the locally computed whole-file SHA are all enforced before replacement; if a
// future node sends fend.SHA256 it is cross-checked as well.
func (c *ctl) screenshotWithOps(agentID, outPath string, timeout time.Duration, ops wa.FileCommitOps) (*shotOut, int) {
	defName := fmt.Sprintf("screenshot-%s-%s.png", agentID, time.Now().Format("20060102-150405"))
	localPath := outPath
	if localPath == "" {
		localPath = defName
	} else if fi, err := os.Stat(localPath); err == nil && fi.IsDir() {
		localPath = filepath.Join(localPath, defName)
	}
	res := &shotOut{Agent: agentID, Path: localPath}
	fc := wa.NewFileCommitter(ops)
	stage, perr := fc.NewStageWithBaseline(localPath, wa.FileSnapshot{})
	if perr != nil {
		res.Error = "prepare local file: " + perr.Error()
		return res, exitFailed
	}
	reportedCleanup := false
	fail := func(msg string, code int) (*shotOut, int) {
		if aerr := stage.Abort(); aerr != nil && !reportedCleanup {
			msg += "; cleanup failed: " + aerr.Error()
		}
		res.Error = msg
		return res, code
	}
	id := c.nextRequestID("sc")
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "fbegin", "fchunk", "fend", "err")
	if oerr != nil {
		_ = stage.Abort()
		return &shotOut{Agent: agentID, Path: localPath, Error: "request could not be registered: " + oerr.Error()}, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "screenshot", Agent: agentID, ID: id}); serr != nil {
		_ = stage.Abort()
		return &shotOut{Agent: agentID, Path: localPath, Error: "send screenshot: " + serr.Error()}, errCode(serr)
	}
	h := sha256.New()
	started, gotEnd := false, false
	declaredSize := int64(-1)
	var received int64
	for {
		m, merr := sub.next(budget)
		if merr != nil {
			if errors.Is(merr, errTimeout) || budget.expired() {
				return fail("timeout after "+timeout.String(), exitTimeout)
			}
			if errors.Is(merr, errConnClosed) {
				return fail("connection closed", exitNoAgent)
			}
			return fail("screenshot response stream failed: "+merr.Error(), exitFailed)
		}
		switch m.T {
		case "fbegin":
			if started || gotEnd {
				return fail("protocol error: duplicate screenshot fbegin", exitFailed)
			}
			if !m.OK {
				return fail("remote reported screenshot fbegin OK=false", exitFailed)
			}
			if m.Size < 0 {
				return fail("protocol error: negative screenshot size", exitFailed)
			}
			declaredSize = m.Size
			started = true
		case "fchunk":
			if !started || gotEnd {
				return fail("protocol error: screenshot chunk before fbegin or after fend", exitFailed)
			}
			b, derr := base64.StdEncoding.DecodeString(m.D)
			if derr != nil {
				return fail("invalid screenshot chunk encoding: "+derr.Error(), exitFailed)
			}
			if len(b) == 0 {
				return fail("protocol error: empty screenshot chunk", exitFailed)
			}
			if m.Size > 0 && m.Size != int64(len(b)) {
				return fail(fmt.Sprintf("screenshot chunk size mismatch: field=%d decoded=%d", m.Size, len(b)), exitFailed)
			}
			if received+int64(len(b)) > declaredSize {
				return fail(fmt.Sprintf("screenshot chunk exceeds declared size %d (received %d + %d)", declaredSize, received, len(b)), exitFailed)
			}
			n, werr := stage.Write(b)
			if werr != nil {
				return fail("write local temp: "+werr.Error(), exitFailed)
			}
			if n != len(b) {
				return fail(fmt.Sprintf("short write to local temp: wrote %d of %d bytes", n, len(b)), exitFailed)
			}
			_, _ = h.Write(b)
			received += int64(len(b))
		case "fend":
			if gotEnd {
				return fail("protocol error: duplicate screenshot fend", exitFailed)
			}
			if !started {
				return fail("protocol error: screenshot fend before fbegin", exitFailed)
			}
			if !m.OK {
				return fail("remote reported screenshot fend OK=false", exitFailed)
			}
			gotEnd = true
			if m.Size != declaredSize {
				return fail(fmt.Sprintf("screenshot length mismatch: fbegin=%d fend=%d", declaredSize, m.Size), exitFailed)
			}
			if received != declaredSize {
				return fail(fmt.Sprintf("truncated screenshot: received %d of %d bytes", received, declaredSize), exitFailed)
			}
			computed := hex.EncodeToString(h.Sum(nil))
			if endSum := strings.ToLower(strings.TrimSpace(m.SHA256)); endSum != "" && endSum != computed {
				return fail("screenshot sha256 mismatch: remote="+endSum+" local="+computed, exitFailed)
			}
			cres := stage.Commit(wa.CommitExpectation{WantSize: declaredSize, WantSHA: computed})
			if cres.Outcome != wa.CommitCommitted {
				cerr := commitResultError(cres)
				reportedCleanup = true
				if cres.Outcome == wa.CommitConflict {
					return fail("refusing to replace local file: "+cerr.Error(), exitFailed)
				}
				return fail("commit local file: "+cerr.Error(), exitFailed)
			}
			res.OK = true
			res.Size = cres.Size
			return res, exitOK
		case "err":
			return fail(m.Msg, exitFailed)
		}
	}
}

// ---------- clipboard ----------

type clipOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Text  string `json:"text,omitempty"`
	Error string `json:"error,omitempty"`
}

func (c *ctl) clipOp(agentID, op, text string, timeout time.Duration) (*clipOut, int) {
	res := &clipOut{Agent: agentID}
	id := c.nextRequestID("cl")
	budget := c.budgetFrom(timeout, true)
	sub, oerr := c.openRequest(id, agentID, "clip", "err")
	if oerr != nil {
		res.Error = "request could not be registered: " + oerr.Error()
		return res, exitFailed
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "clip", Agent: agentID, ID: id, D: op, Cmd: text}); serr != nil {
		res.Error = "send clip: " + serr.Error()
		return res, errCode(serr)
	}
	m, err := sub.next(budget)
	if err != nil {
		res.Error = err.Error()
		return res, errCode(err)
	}
	if m.T == "err" {
		res.Error = m.Msg
		return res, exitFailed
	}
	res.OK = true
	if op == "get" {
		res.Text = m.D
	}
	return res, exitOK
}
