package main

import (
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestN2aUndeliveredWork(t *testing.T) {
	l := n2Setup(t)
	node := makePeer(nil)
	node.managed = true
	node.ownerHub = l.env.h
	node.id = l.agentB.Subject
	node.work = map[string]*registryWork{"wire": {credential: l.ctrl.ID, job: "job", done: make(chan bool, 1)}}
	node.jobs = map[string]string{"job": l.ctrl.Subject}
	src := makePeer(nil)
	src.close()
	if err := node.writeFrame(guardedFrame{source: src, data: wa.EncodeMsg(&wa.Msg{T: "exec_async", ID: "wire", Job: "job"})}); err != nil {
		t.Fatal(err)
	}
	if len(node.work) != 0 || len(node.jobs) != 0 {
		t.Fatal("dropped work still occupies node quota")
	}
}

func TestN2aJobGrantNarrowing(t *testing.T) {
	l := n2Setup(t)
	d := l.state
	g := grant{Credential: l.ctrl.ID, Role: wa.RoleOperator, Nodes: []string{l.agentB.Subject}, Actions: []string{wa.OwnJobs}}
	d.Grants = append(d.Grants, g)
	if err := d.validate(); err == nil {
		t.Fatal("split grants assembled into async execution")
	}
	d.Grants[len(d.Grants)-1].Actions = []string{"exec", wa.OwnJobs}
	if err := l.reg.save(d); err != nil {
		t.Fatal(err)
	}
	b := l.node(t, l.agentB)
	c := connectCtrlRO(t, l.env)
	c.send(&wa.Msg{T: "exec_async", ID: "start", Agent: l.agentB.Subject, ModTime: time.Now().Add(48 * time.Hour).Unix()})
	start := b.next(time.Second)
	if start == nil || start.ModTime != l.ctrl.Expires {
		t.Fatal("node deadline did not come from registry")
	}
	b.send(&wa.Msg{T: "job", ID: start.ID, Job: start.Job, OK: true})
	if m := c.nextNonAgents(time.Second); m == nil || m.Job != start.Job {
		t.Fatal("start")
	}
	c.conn.Close()
	local, err := openRegistry(l.reg.path, l.reg.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	local.data.Grants = local.data.Grants[:len(local.data.Grants)-1]
	if err := local.save(local.data); err != nil {
		t.Fatal(err)
	}
	l.reg.refresh()
	if kill := b.next(time.Second); kill == nil || kill.T != "kill" || kill.ID != start.ID {
		t.Fatal("job survived downgrade to sync-only")
	}
}

func TestN2aOldNodeExecutionDenied(t *testing.T) {
	l := n2Setup(t)
	b := dialClient(t, l.env.srv.URL, "agent", l.agentB.Secret)
	b.send(&wa.Msg{T: "hello", ID: l.agentB.Subject, State: wa.GetCancelCapability})
	if b.nextType("hello_ack", time.Second) == nil {
		t.Fatal("old node")
	}
	c := connectCtrlRO(t, l.env)
	c.send(&wa.Msg{T: "exec", Agent: l.agentB.Subject, ID: "run"})
	if m := c.nextNonAgents(300 * time.Millisecond); m == nil || m.T != "err" {
		t.Fatal("execution accepted without a cleanup capability")
	}
	b.expectQuiet(20 * time.Millisecond)
}

func TestN2aRotationAndOfflineRevocation(t *testing.T) {
	l := n2Setup(t)
	d := l.state
	issue := func(subject string) credential {
		k, err := d.issue("ctrl", subject, "label", time.Now().Add(time.Hour).Unix(), false)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rotated, other, narrow := issue(l.ctrl.Subject), issue(""), issue(l.ctrl.Subject)
	id := l.agentB.Subject
	for _, k := range []credential{l.ctrl, rotated, other, narrow} {
		actions := []string{"exec", "own_jobs"}
		if k == narrow {
			actions = []string{"exec"}
		}
		d.Grants = append(d.Grants, grant{Credential: k.ID, Role: wa.RoleOperator, Nodes: []string{id}, Actions: actions})
	}
	if err := l.reg.save(d); err != nil {
		t.Fatal(err)
	}
	b := l.node(t, l.agentB)
	connect := func(k credential) *wsClient {
		c := dialClient(t, l.env.srv.URL, "ctrl", k.Secret)
		c.send(&wa.Msg{T: "ctrl"})
		if c.nextType("agents", time.Second) == nil {
			t.Fatal("missing snapshot")
		}
		return c
	}
	c := connect(l.ctrl)
	c.send(&wa.Msg{T: "exec_async", ID: "start", Agent: id, User: other.Subject, Job: "spoof"})
	start := b.next(time.Second)
	if start == nil || start.T != "exec_async" || start.User != l.ctrl.Subject || start.Job == "" || start.Job == "spoof" {
		t.Fatal("owner and job id must be issued by hub")
	}
	b.send(&wa.Msg{T: "job", ID: start.ID, Job: start.Job, OK: true, State: "running"})
	if m := c.nextNonAgents(time.Second); m == nil || m.Job != start.Job {
		t.Fatal("missing job")
	}
	c.conn.Close()
	poll := func(c *wsClient) {
		c.send(&wa.Msg{T: "job_poll", ID: "poll", Agent: id, Job: start.Job, User: l.ctrl.Subject})
	}
	for _, k := range []credential{other, narrow} {
		x := connect(k)
		poll(x)
		if m := x.nextNonAgents(time.Second); m == nil || m.T != "err" {
			t.Fatal("foreign or reduced credential read logs")
		}
	}
	x := connect(rotated)
	poll(x)
	ask := b.next(time.Second)
	if ask == nil || ask.T != "job_poll" || ask.User != l.ctrl.Subject {
		t.Fatal("same-subject rotation denied")
	}
	b.send(&wa.Msg{T: "job_data", ID: ask.ID, Job: start.Job, OK: true})
	if m := x.nextNonAgents(time.Second); m == nil || m.T != "job_data" {
		t.Fatal("rotated poll failed")
	}
	admin := connect(l.admin)
	admin.send(&wa.Msg{T: "revoke", ID: "revoke", Msg: l.ctrl.ID})
	kill := b.next(time.Second)
	if kill == nil || kill.T != "kill" || kill.ID != start.ID {
		t.Fatal("offline owner's work not stopped")
	}
	b.send(&wa.Msg{T: wa.RegistryDone, ID: start.ID, Job: "wrong", OK: true})
	if early := admin.nextNonAgents(35 * time.Millisecond); early != nil {
		t.Fatal("incorrect job acknowledged cleanup")
	}
	b.send(&wa.Msg{T: wa.RegistryDone, ID: start.ID, Job: start.Job, OK: true})
	if m := admin.nextNonAgents(2 * time.Second); m == nil || !m.OK || m.State != "registry-v1-persisted-denied-cleanup-confirmed" {
		t.Fatal("missing confirmed cleanup")
	}
	poll(x)
	if m := b.next(time.Second); m == nil || m.T != "job_poll" {
		t.Fatal("terminal logs no longer owned")
	}
}
