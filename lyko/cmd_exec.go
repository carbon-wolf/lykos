package main

import (
	"encoding/base64"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// appendLimited 把 s 追加进 b，最多保留 max 字节；超限时 trunc=true。
func appendLimited(b *strings.Builder, s string, max int, trunc *bool) {
	if max <= 0 {
		b.WriteString(s)
		return
	}
	if b.Len() >= max {
		*trunc = true
		return
	}
	if room := max - b.Len(); len(s) > room {
		b.WriteString(s[:room])
		*trunc = true
	} else {
		b.WriteString(s)
	}
}

type execOut struct {
	OK        bool   `json:"ok"`
	Agent     string `json:"agent"`
	Exit      *int   `json:"exit,omitempty"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated,omitempty"`
	ElapsedMs int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
}

func (c *ctl) doExecJSON(agentID, cmd string, timeout time.Duration, maxOut int) (*execOut, int) {
	id := c.nextID("e")
	res := &execOut{Agent: agentID}
	start := time.Now()
	c.send(&wa.Msg{T: "exec", Agent: agentID, ID: id, Cmd: cmd})
	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	var sb, eb strings.Builder
	trunc := false
	finish := func(code int) (*execOut, int) {
		res.Stdout, res.Stderr = sb.String(), eb.String()
		res.Truncated = trunc
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, code
	}
	subCh := c.subscribe(id)
	defer c.unsubscribe(id)
	for {
		select {
		case m := <-subCh:
			{
				// 单通道消息
			}
			if m.T == "agents" {
				c.setAgents(m.List)
				continue
			}
			switch m.T {
			case "out":
				appendLimited(&sb, m.D, maxOut, &trunc)
			case "eout":
				appendLimited(&eb, m.E, maxOut, &trunc)
			case "err":
				res.Error = m.Msg
				return finish(exitFailed)
			case "exit":
				code := m.Code
				res.Exit = &code
				res.OK = true
				return finish(exitOK)
			}
		case <-c.doneCh:
			res.Error = "connection closed"
			return finish(exitNoAgent)
		case <-dl:
			c.send(&wa.Msg{T: "kill", Agent: agentID, ID: id})
			res.Error = "timeout after " + timeout.String() + " (command killed)"
			return finish(exitTimeout)
		}
	}
}

// ---------- 异步 job ----------

type jobStartOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Job   string `json:"job,omitempty"`
	State string `json:"state,omitempty"`
	Msg   string `json:"message,omitempty"`
	Error string `json:"error,omitempty"`
}

func (c *ctl) execAsync(agentID, cmd string) (*jobStartOut, int) {
	id := c.nextID("a")
	c.send(&wa.Msg{T: "exec_async", Agent: agentID, ID: id, Cmd: cmd})
	m, err := c.waitMsg(agentID, id, []string{"job", "err"}, 15*time.Second)
	if err != nil {
		return &jobStartOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &jobStartOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	return &jobStartOut{OK: true, Agent: agentID, Job: m.Job, State: m.State}, exitOK
}

type jobsOut struct {
	OK    bool   `json:"ok"`
	Agent string `json:"agent"`
	Jobs  []jJob `json:"jobs"`
	Error string `json:"error,omitempty"`
}

func (c *ctl) listJobs(agentID string, timeout time.Duration) (*jobsOut, int) {
	id := c.nextID("j")
	c.send(&wa.Msg{T: "jobs", Agent: agentID, ID: id})
	m, err := c.waitMsg(agentID, id, []string{"jobs", "err"}, timeout)
	if err != nil {
		return &jobsOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &jobsOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	jobs := make([]jJob, 0, len(m.Jobs))
	for _, j := range m.Jobs {
		jobs = append(jobs, toJJob(j))
	}
	return &jobsOut{OK: true, Agent: agentID, Jobs: jobs}, exitOK
}

type jobLogOut struct {
	OK        bool   `json:"ok"`
	Agent     string `json:"agent"`
	Job       string `json:"job"`
	State     string `json:"state,omitempty"`
	Exit      *int   `json:"exit,omitempty"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated,omitempty"`
	TotOut    int64  `json:"totOut"`
	TotErr    int64  `json:"totErr"`
	ElapsedMs int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
}

// jobLog 取 job 输出；follow=true 时持续轮询直到 job 结束（或总超时）。
func (c *ctl) jobLog(agentID, jid string, follow bool, overall time.Duration, maxOut int) (*jobLogOut, int) {
	res := &jobLogOut{Agent: agentID, Job: jid}
	start := time.Now()
	var outOff, errOff int64
	var sb, eb strings.Builder
	trunc := false
	var deadline time.Time
	if overall > 0 {
		deadline = start.Add(overall)
	}
	finish := func(code int) (*jobLogOut, int) {
		res.Stdout, res.Stderr = sb.String(), eb.String()
		res.Truncated = trunc
		res.ElapsedMs = time.Since(start).Milliseconds()
		return res, code
	}
	for {
		if !deadline.IsZero() && time.Now().After(deadline) {
			res.Error = "timeout after " + overall.String()
			return finish(exitTimeout)
		}
		wait := 20 * time.Second
		if !deadline.IsZero() {
			if rem := time.Until(deadline); rem < wait {
				wait = rem
			}
		}
		id := c.nextID("q")
		c.send(&wa.Msg{T: "job_poll", Agent: agentID, ID: id, Job: jid, Offset: outOff, Size: errOff})
		m, err := c.waitMsg(agentID, id, []string{"job_data", "err"}, wait)
		if err != nil {
			res.Error = err.Error()
			return finish(errCode(err))
		}
		if m.T == "err" {
			res.Error = m.Msg
			return finish(exitFailed)
		}
		if b, derr := base64.StdEncoding.DecodeString(m.D); derr == nil && len(b) > 0 {
			outOff += int64(len(b))
			appendLimited(&sb, string(b), maxOut, &trunc)
		}
		if b, derr := base64.StdEncoding.DecodeString(m.E); derr == nil && len(b) > 0 {
			errOff += int64(len(b))
			appendLimited(&eb, string(b), maxOut, &trunc)
		}
		res.State = m.State
		code := m.Code
		res.Exit = &code
		res.TotOut, res.TotErr = m.TotOut, m.TotErr
		if m.State != "running" || !follow {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	res.OK = true
	return finish(exitOK)
}

func (c *ctl) jobKill(agentID, jid string, timeout time.Duration) (*jobStartOut, int) {
	id := c.nextID("k")
	c.send(&wa.Msg{T: "job_kill", Agent: agentID, ID: id, Job: jid})
	m, err := c.waitMsg(agentID, id, []string{"job", "err"}, timeout)
	if err != nil {
		return &jobStartOut{Agent: agentID, Job: jid, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &jobStartOut{Agent: agentID, Job: jid, Error: m.Msg}, exitFailed
	}
	return &jobStartOut{OK: true, Agent: agentID, Job: jid, State: m.State, Msg: m.Msg}, exitOK
}
