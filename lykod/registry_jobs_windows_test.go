package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestN2aManagedDisconnect(t *testing.T) {
	a := newTestAgent(t)
	a.handle(&wa.Msg{T: "hello_ack", ID: a.id, State: wa.RegistryWork, OK: true})
	a.handle(&wa.Msg{T: "exec_async", ID: "op", Job: "job", User: "owner", Cmd: "ping -n 20 127.0.0.1", ModTime: time.Now().Add(time.Minute).Unix()})
	t.Cleanup(a.managed.shutdown)
	if m := recvAgentMsg(t, a, time.Second); m.T != "job" {
		t.Fatal("job not started")
	}
	close(a.wDone)
	done := make(chan struct{})
	go func() { a.managed.shutdown(); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("managed process survived disconnect")
	}
	if len(a.managed.active) != 0 || a.managed.jobs["job"].record.info().State != "killed" {
		t.Fatal("unconfirmed disconnect termination")
	}
}

func TestN2aManagedDownloadCleanup(t *testing.T) {
	a := newTestAgent(t)
	a.readOnly = true
	a.handle(&wa.Msg{T: "hello_ack", ID: a.id, State: wa.RegistryWork, OK: true})
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, make([]byte, 65536), 0600); err != nil {
		t.Fatal(err)
	}
	a.handle(&wa.Msg{T: "get", ID: "download", Path: path, Rate: 1})
	t.Cleanup(func() { a.cancelGet("download") })
	select {
	case <-a.loQ:
	case <-time.After(time.Second):
		t.Fatal("download did not start")
	}
	a.handle(&wa.Msg{T: wa.GetCancel, ID: "download"})
	if m := recvAgentMsg(t, a, 2*time.Second); m.T != wa.RegistryDone || m.ID != "download" || !m.OK {
		t.Fatal("missing download cleanup receipt")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.gets) != 0 {
		t.Fatal("receipt before deregistration")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal("receipt before closing file")
	}
}

func TestN2aManagedDeadline(t *testing.T) {
	a := newTestAgent(t)
	a.handle(&wa.Msg{T: "hello_ack", ID: a.id, State: wa.RegistryWork, OK: true})
	t.Cleanup(a.managed.shutdown)
	a.handle(&wa.Msg{T: "exec", ID: "expired", User: "owner", Cmd: "echo expired", ModTime: time.Now().Unix() - 1})
	if m := recvAgentMsg(t, a, time.Second); m.T != "err" {
		t.Fatal("expired operation started")
	}
	a.handle(&wa.Msg{T: "exec", ID: "expiring", User: "owner", Cmd: "ping -n 20 127.0.0.1", ModTime: time.Now().Add(2 * time.Second).Unix()})
	recvAgentUntil(t, a, 5*time.Second, "node-local termination on expiry", func(m *wa.Msg) bool { return m.T == wa.RegistryDone && m.ID == "expiring" && m.OK })
}

func TestN2aManagedJob(t *testing.T) {
	a := newTestAgent(t)
	a.handle(&wa.Msg{T: "hello_ack", ID: a.id, State: "registry-work-v1", OK: true})
	t.Cleanup(a.managed.shutdown)
	a.handle(&wa.Msg{T: "exec_async", ID: "op", Job: "j_assigned", User: "owner", ModTime: time.Now().Add(time.Minute).Unix(), Cmd: "ping -n 20 127.0.0.1"})
	first := recvAgentMsg(t, a, time.Second)
	if first == nil || first.Job != "j_assigned" {
		t.Fatal("node ignored hub assignment")
	}
	a.handle(&wa.Msg{T: "job_poll", ID: "foreign", Job: first.Job, User: "other"})
	if m := recvAgentMsg(t, a, time.Second); m == nil || m.T != "err" {
		t.Fatal("foreign task exposed")
	}
	a.handle(&wa.Msg{T: "kill", ID: "op"})
	recvAgentUntil(t, a, 4*time.Second, "confirmed process tree cleanup", func(m *wa.Msg) bool { return m.T == "registry_done" && m.ID == "op" && m.Job == first.Job && m.OK })
	a.handle(&wa.Msg{T: "job_poll", ID: "poll", Job: first.Job, User: "owner"})
	if m := recvAgentMsg(t, a, time.Second); m == nil || m.State != "killed" {
		t.Fatal("missing terminal state")
	}
}
