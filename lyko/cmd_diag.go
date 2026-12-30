package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	id := c.nextID("n")
	start := time.Now()
	c.send(&wa.Msg{T: "ping", Agent: agentID, ID: id})
	m, err := c.waitMsg(agentID, id, []string{"pong", "err"}, timeout)
	if err != nil {
		return &msgOut{Agent: agentID, Error: err.Error()}, errCode(err)
	}
	if m.T == "err" {
		return &msgOut{Agent: agentID, Error: m.Msg}, exitFailed
	}
	return &msgOut{OK: true, Agent: agentID, RttMs: time.Since(start).Milliseconds()}, exitOK
}

func (c *ctl) doElevateJSON(agentID string, timeout time.Duration) (*msgOut, int) {
	id := c.nextID("u")
	c.send(&wa.Msg{T: "elevate", Agent: agentID, ID: id})
	m, err := c.waitMsg(agentID, id, []string{"msg", "err"}, timeout)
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
	id := c.nextID("b")
	c.send(&wa.Msg{T: "bye", Agent: agentID, ID: id})
	m, err := c.waitMsg(agentID, id, []string{"msg", "err"}, 3*time.Second)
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
				c.setAgents(m.List)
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
			c.send(&wa.Msg{T: "list"})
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
	id := c.nextID("i")
	c.send(&wa.Msg{T: "sysinfo", Agent: agentID, ID: id})
	m, err := c.waitMsg(agentID, id, []string{"sysinfo", "err"}, timeout)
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
	defName := fmt.Sprintf("screenshot-%s-%s.png", agentID, time.Now().Format("20060102-150405"))
	localPath := outPath
	if localPath == "" {
		localPath = defName
	} else if fi, err := os.Stat(localPath); err == nil && fi.IsDir() {
		localPath = filepath.Join(localPath, defName)
	}
	res := &shotOut{Agent: agentID, Path: localPath}
	id := c.nextID("sc")
	subCh := c.subscribe(id)
	defer c.unsubscribe(id)
	c.send(&wa.Msg{T: "screenshot", Agent: agentID, ID: id})
	var dl <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		dl = t.C
	}
	var f *os.File
	var size int64
	closeF := func() {
		if f != nil {
			_ = f.Close()
			f = nil
		}
	}
	fail := func(msg string, code int) (*shotOut, int) {
		closeF()
		res.Error = msg
		return res, code
	}
	for {
		select {
		case m := <-subCh:
			// 消息来自专属订阅信箱
			if m.T == "agents" {
				c.setAgents(m.List)
				continue
			}
			if m.ID != id {
				continue
			}
			switch m.T {
			case "fbegin":
				var cerr error
				f, cerr = os.Create(localPath)
				if cerr != nil {
					return fail("create local file: "+cerr.Error(), exitFailed)
				}
			case "fchunk":
				if f != nil {
					if b, derr := base64.StdEncoding.DecodeString(m.D); derr == nil {
						n, _ := f.Write(b)
						size += int64(n)
					}
				}
			case "fend":
				closeF()
				res.OK = true
				res.Size = size
				return res, exitOK
			case "err":
				return fail(m.Msg, exitFailed)
			}
		case <-dl:
			return fail("timeout after "+timeout.String(), exitTimeout)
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
	id := c.nextID("cl")
	c.send(&wa.Msg{T: "clip", Agent: agentID, ID: id, D: op, Cmd: text})
	m, err := c.waitMsg(agentID, id, []string{"clip", "err"}, timeout)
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
