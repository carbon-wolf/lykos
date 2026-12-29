//go:build windows

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const jobBufMax = 1 << 20 // 每个流最多保留 1 MiB

// ---------- 同步 exec ----------

func (a *agent) doExec(id, cmdline string) {
	go func() {
		c := exec.Command("cmd.exe", "/d", "/s", "/c", cmdline)
		c.SysProcAttr = hiddenAttr()
		out, _ := c.StdoutPipe()
		errp, _ := c.StderrPipe()
		if err := c.Start(); err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			a.send(&wa.Msg{T: "exit", ID: id, Code: 1})
			return
		}
		a.mu.Lock()
		a.execs[id] = c
		a.mu.Unlock()
		var wg sync.WaitGroup
		wg.Add(2)
		go drain(a, id, out, false, &wg)
		go drain(a, id, errp, true, &wg)
		wg.Wait()
		code := 0
		if err := c.Wait(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		a.mu.Lock()
		delete(a.execs, id)
		a.mu.Unlock()
		a.send(&wa.Msg{T: "exit", ID: id, Code: code})
	}()
}

// killExec 杀掉正在运行的 exec 及其子进程树（taskkill /T）。
func (a *agent) killExec(id string) {
	a.mu.Lock()
	c := a.execs[id]
	a.mu.Unlock()
	killTree(c)
}

func killTree(c *exec.Cmd) {
	if c == nil || c.Process == nil {
		return
	}
	tk := exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(c.Process.Pid))
	tk.SysProcAttr = hiddenAttr()
	_ = tk.Run()
}

func drain(a *agent, id string, r io.Reader, isErr bool, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 8192)
	var pending []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out := toUTF8(&pending, buf[:n])
			if len(out) > 0 {
				if isErr {
					a.send(&wa.Msg{T: "eout", ID: id, E: string(out)})
				} else {
					a.send(&wa.Msg{T: "out", ID: id, D: string(out)})
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// ---------- 交互式 shell ----------

func (a *agent) startShell(id string) {
	c := exec.Command("cmd.exe", "/Q")
	c.SysProcAttr = hiddenAttr()
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	errp, _ := c.StderrPipe()
	if err := c.Start(); err != nil {
		a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		return
	}
	a.mu.Lock()
	a.shells[id] = c
	a.shellIn[id] = in
	a.mu.Unlock()
	rd := func(r io.Reader) {
		buf := make([]byte, 8192)
		var pending []byte
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if out := toUTF8(&pending, buf[:n]); len(out) > 0 {
					a.send(&wa.Msg{T: "sout", ID: id, D: string(out)})
				}
			}
			if err != nil {
				return
			}
		}
	}
	go rd(out)
	go rd(errp)
	go func() {
		_ = c.Wait()
		a.mu.Lock()
		delete(a.shells, id)
		delete(a.shellIn, id)
		a.mu.Unlock()
		a.send(&wa.Msg{T: "shell_exit", ID: id})
	}()
}

func (a *agent) stopShell(id string) {
	a.mu.Lock()
	c := a.shells[id]
	a.mu.Unlock()
	if c != nil && c.Process != nil {
		_ = c.Process.Kill()
	}
}

// ---------- 异步 job ----------

type job struct {
	mu      sync.Mutex
	id      string
	cmd     string
	c       *exec.Cmd
	out     []byte
	errb    []byte
	totOut  int64
	totErr  int64
	state   string // running / exited / killed
	exit    int
	started time.Time
	ended   time.Time
}

func newJobID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "j" + hex.EncodeToString(b)
}

func (j *job) appendOut(s []byte, isErr bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if isErr {
		j.totErr += int64(len(s))
		if room := jobBufMax - len(j.errb); room > 0 {
			if len(s) > room {
				j.errb = append(j.errb, s[:room]...)
			} else {
				j.errb = append(j.errb, s...)
			}
		}
	} else {
		j.totOut += int64(len(s))
		if room := jobBufMax - len(j.out); room > 0 {
			if len(s) > room {
				j.out = append(j.out, s[:room]...)
			} else {
				j.out = append(j.out, s...)
			}
		}
	}
}

func (j *job) read(r io.Reader, isErr bool) {
	buf := make([]byte, 8192)
	var pending []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if out := toUTF8(&pending, buf[:n]); len(out) > 0 {
				j.appendOut(out, isErr)
			}
		}
		if err != nil {
			return
		}
	}
}

func (j *job) info() wa.JobInfo {
	j.mu.Lock()
	defer j.mu.Unlock()
	end := j.ended
	if j.state == "running" {
		end = time.Now()
	}
	return wa.JobInfo{
		Job: j.id, Cmd: j.cmd, State: j.state, Exit: j.exit,
		Started: j.started.Unix(), ElapsedMs: end.Sub(j.started).Milliseconds(),
		OutBytes: j.totOut, ErrBytes: j.totErr,
	}
}

func (a *agent) startJob(cmdline string) *job {
	j := &job{id: newJobID(), cmd: cmdline, state: "running", started: time.Now()}
	c := exec.Command("cmd.exe", "/d", "/s", "/c", cmdline)
	c.SysProcAttr = hiddenAttr()
	out, _ := c.StdoutPipe()
	errp, _ := c.StderrPipe()
	j.c = c
	if err := c.Start(); err != nil {
		j.state = "exited"
		j.exit = 127
		j.ended = time.Now()
		j.errb = []byte(err.Error())
	} else {
		go func() {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); j.read(out, false) }()
			go func() { defer wg.Done(); j.read(errp, true) }()
			wg.Wait()
			code := 0
			if err := c.Wait(); err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				} else {
					code = 1
				}
			}
			j.mu.Lock()
			if j.state == "running" {
				j.state = "exited"
			}
			j.exit = code
			j.ended = time.Now()
			j.mu.Unlock()
		}()
	}
	a.mu.Lock()
	a.jobs[j.id] = j
	// 只保留最近 64 个 job，优先删最早结束的
	if len(a.jobs) > 64 {
		var oldest string
		var ot time.Time
		for id, jj := range a.jobs {
			jj.mu.Lock()
			st, en := jj.state, jj.started
			jj.mu.Unlock()
			if st == "running" {
				continue
			}
			if oldest == "" || en.Before(ot) {
				oldest, ot = id, en
			}
		}
		if oldest != "" {
			delete(a.jobs, oldest)
		}
	}
	a.mu.Unlock()
	return j
}

func (a *agent) findJob(id string) *job {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.jobs[id]
}

func (a *agent) doExecAsync(m *wa.Msg) {
	j := a.startJob(m.Cmd)
	a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: "running", OK: true})
}

func (a *agent) sendJobs(id string) {
	a.mu.Lock()
	list := make([]wa.JobInfo, 0, len(a.jobs))
	for _, j := range a.jobs {
		list = append(list, j.info())
	}
	a.mu.Unlock()
	a.send(&wa.Msg{T: "jobs", ID: id, Jobs: list, OK: true})
}

// doJobPoll: m.Offset = 已取的 stdout 偏移，m.Size = 已取的 stderr 偏移
func (a *agent) doJobPoll(m *wa.Msg) {
	j := a.findJob(m.Job)
	if j == nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e12"})
		return
	}
	outOff, errOff := m.Offset, m.Size
	if outOff < 0 {
		outOff = 0
	}
	if errOff < 0 {
		errOff = 0
	}
	j.mu.Lock()
	var d, e string
	if outOff < int64(len(j.out)) {
		d = base64.StdEncoding.EncodeToString(j.out[outOff:])
	}
	if errOff < int64(len(j.errb)) {
		e = base64.StdEncoding.EncodeToString(j.errb[errOff:])
	}
	rep := &wa.Msg{
		T: "job_data", ID: m.ID, Job: j.id, D: d, E: e,
		State: j.state, Code: j.exit, TotOut: j.totOut, TotErr: j.totErr, Msg: j.cmd, OK: true,
	}
	j.mu.Unlock()
	a.send(rep)
}

func (a *agent) doJobKill(m *wa.Msg) {
	j := a.findJob(m.Job)
	if j == nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e12"})
		return
	}
	j.mu.Lock()
	state := j.state
	c := j.c
	if state == "running" {
		j.state = "killed"
	}
	j.mu.Unlock()
	killTree(c)
	if state != "running" {
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Msg: "ok", OK: true})
		return
	}
	a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: "killed", OK: true})
}
