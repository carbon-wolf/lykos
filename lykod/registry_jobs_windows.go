package main

import (
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// A negotiated node connection has its own namespace. No legacy job or
// worker from an earlier hub connection can be looked up through it.
type managedSession struct {
	mu        sync.Mutex
	workers   sync.WaitGroup
	active    map[string]*managedProcess
	jobs      map[string]*ownedJob
	completed []string
}

type ownedJob struct {
	subject string
	process *managedProcess
	record  *job
}

func newManagedSession() *managedSession {
	return &managedSession{active: map[string]*managedProcess{}, jobs: map[string]*ownedJob{}}
}

func (s *managedSession) shutdown() {
	s.mu.Lock()
	for _, p := range s.active {
		p.stop()
	}
	s.mu.Unlock()
	s.workers.Wait()
}

func (s *managedSession) handle(a *agent, m *wa.Msg) bool {
	switch m.T {
	case "exec", "exec_async":
		s.start(a, m)
	case "kill":
		s.mu.Lock()
		proc := s.active[m.ID]
		s.mu.Unlock()
		if proc != nil {
			proc.stop()
			a.send(&wa.Msg{T: "kill", ID: m.ID, OK: true, State: "cancel_requested"})
		} else {
			a.send(&wa.Msg{T: "kill", ID: m.ID, State: "not_found"})
		}
	case "jobs":
		s.mu.Lock()
		var list []wa.JobInfo
		for _, entry := range s.jobs {
			if entry.subject == m.User {
				list = append(list, entry.record.info())
			}
		}
		s.mu.Unlock()
		a.send(&wa.Msg{T: "jobs", ID: m.ID, Jobs: list, OK: true})
	case "job_poll", "job_kill":
		s.mu.Lock()
		entry := s.jobs[m.Job]
		s.mu.Unlock()
		if entry == nil || entry.subject != m.User {
			a.sendErr(m.ID, "e12")
			return true
		}
		if m.T == "job_poll" {
			a.sendJobPage(m, entry.record)
			return true
		}
		entry.process.stop()
		info := entry.record.info()
		msg := "cancel requested"
		if jobTerminalState(info.State) {
			msg = "already " + info.State
		}
		a.send(&wa.Msg{T: "job", Job: m.Job, ID: m.ID, State: info.State, Code: info.Exit, OK: true, Msg: msg})
	case "hello_ack":
		// The Hub cannot replace the namespace without closing this connection.
	default:
		return false
	}
	return true
}

func (s *managedSession) start(a *agent, m *wa.Msg) {
	async := m.T == "exec_async"
	s.mu.Lock()
	invalid := m.User == "" || m.ID == "" || async != (m.Job != "") || s.active[m.ID] != nil || s.jobs[m.Job] != nil || len(s.active) >= 64
	s.mu.Unlock()
	if invalid || m.ModTime <= time.Now().Unix() {
		a.sendErr(m.ID, "invalid or unavailable managed operation")
		a.send(&wa.Msg{T: wa.RegistryDone, ID: m.ID, Job: m.Job})
		return
	}
	// The node's one reader serializes registration, cancellation and shutdown.
	proc, err := launchManaged(m.Cmd)
	if err != nil {
		a.sendErr(m.ID, "managed process creation failed")
		a.send(&wa.Msg{T: wa.RegistryDone, ID: m.ID, Job: m.Job, OK: true})
		return
	}
	expiry := time.AfterFunc(time.Until(time.Unix(m.ModTime, 0)), proc.stop)
	j := &job{id: m.Job, cmd: m.Cmd, state: jobStateRunning, started: time.Now()}
	s.mu.Lock()
	s.active[m.ID] = proc
	if async {
		s.jobs[m.Job] = &ownedJob{m.User, proc, j}
	}
	s.mu.Unlock()
	s.workers.Add(1)
	if async {
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: jobStateRunning, OK: true})
	}
	go func() {
		defer s.workers.Done()
		var streams sync.WaitGroup
		streams.Add(2)
		if async {
			go func() { defer streams.Done(); j.read(proc.out, false) }()
			go func() { defer streams.Done(); j.read(proc.stderr, true) }()
		} else {
			go drain(a, m.ID, proc.out, false, &streams)
			go drain(a, m.ID, proc.stderr, true, &streams)
		}
		code, stopped, confirmed := proc.wait()
		expiry.Stop()
		streams.Wait()
		proc.out.Close()
		proc.stderr.Close()
		s.mu.Lock()
		delete(s.active, m.ID)
		if async {
			state := jobStateExited
			if stopped && confirmed {
				state = jobStateKilled
			}
			j.mu.Lock()
			j.markTerminalLocked(state, code)
			j.mu.Unlock()
			s.completed = append(s.completed, m.Job)
			if len(s.completed) > 64 {
				delete(s.jobs, s.completed[0])
				s.completed = s.completed[1:]
			}
		}
		s.mu.Unlock()
		if !async {
			a.send(&wa.Msg{T: "exit", ID: m.ID, Code: code})
		}
		a.send(&wa.Msg{T: wa.RegistryDone, ID: m.ID, Job: j.id, OK: confirmed})
	}()
}
