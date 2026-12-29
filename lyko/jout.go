package main

import wa "github.com/carbon-wolf/lykos/common"

// agctl 的输出 DTO：common 里的协议结构体不再带 json 标签（避免标签进入 agent 二进制），
// 控制端自己的 JSON 输出用这里的类型（只存在于 agctl，不在 agent 里）。

type jAgent struct {
	ID            string `json:"id"`
	Host          string `json:"host,omitempty"`
	User          string `json:"user,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Ver           string `json:"ver,omitempty"`
	Elevated      bool   `json:"elevated"`
	Integrity     string `json:"integrity,omitempty"`
	AdminGroup    bool   `json:"adminGroup,omitempty"`
	ElevationType string `json:"elevationType,omitempty"`
	Since         int64  `json:"since,omitempty"`
}

func toJAgent(a wa.AgentInfo) jAgent {
	return jAgent{
		ID: a.ID, Host: a.Host, User: a.User, Arch: a.Arch, Ver: a.Ver,
		Elevated: a.Elevated, Integrity: a.Integrity, AdminGroup: a.AdminGroup,
		ElevationType: a.ElevationType, Since: a.Since,
	}
}

func toJAgents(list []wa.AgentInfo) []jAgent {
	out := make([]jAgent, 0, len(list))
	for _, a := range list {
		out = append(out, toJAgent(a))
	}
	return out
}

type jJob struct {
	Job       string `json:"job"`
	Cmd       string `json:"cmd"`
	State     string `json:"state"`
	Exit      int    `json:"exit"`
	Started   int64  `json:"started"`
	ElapsedMs int64  `json:"elapsedMs"`
	OutBytes  int64  `json:"outBytes"`
	ErrBytes  int64  `json:"errBytes"`
}

func toJJob(j wa.JobInfo) jJob {
	return jJob{
		Job: j.Job, Cmd: j.Cmd, State: j.State, Exit: j.Exit,
		Started: j.Started, ElapsedMs: j.ElapsedMs, OutBytes: j.OutBytes, ErrBytes: j.ErrBytes,
	}
}

type jEntry struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size,omitempty"`
	MTime int64  `json:"mtime,omitempty"`
}

func toJEntries(list []wa.Entry) []jEntry {
	out := make([]jEntry, 0, len(list))
	for _, e := range list {
		out = append(out, jEntry{Name: e.Name, Dir: e.Dir, Size: e.Size, MTime: e.MTime})
	}
	return out
}

// keyInfo 对应 lykohub 的凭据注册表条目（key 只给前缀，不给完整值）。
type keyInfo struct {
	Label  string `json:"label"`
	Role   string `json:"role"`
	Prefix string `json:"prefix"`
	Where  string `json:"where"`
}
