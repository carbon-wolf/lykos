//go:build windows

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os/exec"
	"strconv"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const jobBufMax = wa.JobStreamLimit // 每个流最多保留 1 MiB

// 测试钩子：生产环境为 nil / 默认实现。测试用它们稳定复现“启动中取消”窗口与 taskkill 失败/阻塞，
// 不依赖 sleep 碰运气。钩子只在测试串行设置，业务路径按值读取。
var (
	execStartHook func() // exec 登记完成后、Start 之前调用
	jobStartHook  func() // job 登记完成后、Start 之前调用
	killTreeFunc  = killTree
)

// errProcessGone 表示目标进程（树）已不存在；taskkill 退出码 128 映射到它。
var errProcessGone = errors.New("process not found")

// ---------- 同步 exec ----------

// execRun 是同步 exec 的登记项：在进程 Start 之前就写入 registry，
// 使启动窗口内到达的 kill 不会丢失；取消结果通过 kill 回执与 exit 终态回传。
type execRun struct {
	cmd             *exec.Cmd
	mu              sync.Mutex
	started         bool // Start 已返回（或已决定跳过启动）
	startedCh       chan struct{}
	cancelRequested bool
	done            bool
}

var execRegistry = struct {
	mu sync.Mutex
	m  map[*agent]map[string]*execRun
}{m: map[*agent]map[string]*execRun{}}

func registerExec(a *agent, id string, run *execRun) {
	execRegistry.mu.Lock()
	if execRegistry.m[a] == nil {
		execRegistry.m[a] = map[string]*execRun{}
	}
	execRegistry.m[a][id] = run
	execRegistry.mu.Unlock()
	a.mu.Lock()
	a.execs[id] = run.cmd
	a.mu.Unlock()
}

func findExecRun(a *agent, id string) *execRun {
	execRegistry.mu.Lock()
	defer execRegistry.mu.Unlock()
	if m := execRegistry.m[a]; m != nil {
		return m[id]
	}
	return nil
}

func removeExec(a *agent, id string, run *execRun) {
	execRegistry.mu.Lock()
	if m := execRegistry.m[a]; m != nil && m[id] == run {
		delete(m, id)
		if len(m) == 0 {
			delete(execRegistry.m, a)
		}
	}
	execRegistry.mu.Unlock()
	a.mu.Lock()
	if a.execs[id] == run.cmd {
		delete(a.execs, id)
	}
	a.mu.Unlock()
}

func (a *agent) doExec(id, cmdline string) {
	c := exec.Command("cmd.exe", "/d", "/s", "/c", cmdline)
	c.SysProcAttr = hiddenAttr()
	out, outErr := c.StdoutPipe()
	errp, errErr := c.StderrPipe()
	run := &execRun{cmd: c, startedCh: make(chan struct{})}
	// 关键：在启动进程之前同步登记，关闭“启动后才登记”的取消窗口。
	registerExec(a, id, run)

	go func() {
		finishEarly := func(code int, errText string) {
			run.mu.Lock()
			run.started = true
			run.done = true
			close(run.startedCh)
			run.mu.Unlock()
			removeExec(a, id, run)
			if errText != "" {
				a.send(&wa.Msg{T: "err", ID: id, Msg: errText})
			}
			a.send(&wa.Msg{T: "exit", ID: id, Code: code})
		}
		if outErr != nil || errErr != nil {
			err := outErr
			if err == nil {
				err = errErr
			}
			finishEarly(1, "create pipe: "+err.Error())
			return
		}
		if hook := execStartHook; hook != nil {
			hook()
		}
		// 取消在登记后、Start 前到达：进程根本不启动，直接回传终态 exit。
		run.mu.Lock()
		if run.cancelRequested {
			run.mu.Unlock()
			finishEarly(1, "")
			return
		}
		run.mu.Unlock()

		if err := c.Start(); err != nil {
			run.mu.Lock()
			run.started = true
			run.done = true
			close(run.startedCh)
			run.mu.Unlock()
			removeExec(a, id, run)
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			a.send(&wa.Msg{T: "exit", ID: id, Code: 1})
			return
		}
		run.mu.Lock()
		run.started = true
		close(run.startedCh)
		needKill := run.cancelRequested
		run.mu.Unlock()
		if needKill {
			// 取消在 Start 期间到达：由本协程补做 taskkill，并把失败结果回传。
			if kerr := killTreeFunc(c); kerr != nil && !errors.Is(kerr, errProcessGone) {
				run.mu.Lock()
				if !run.done {
					run.cancelRequested = false
				}
				run.mu.Unlock()
				a.send(&wa.Msg{T: "kill", ID: id, OK: false, State: "kill_failed", Msg: kerr.Error()})
			}
		}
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
		// 先标终态并清理登记，再发 exit：exit 到达控制端后，重复 kill 只能得到 not_found/already_exited。
		run.mu.Lock()
		run.done = true
		run.mu.Unlock()
		removeExec(a, id, run)
		a.send(&wa.Msg{T: "exit", ID: id, Code: code})
	}()
}

// killExec 处理控制端的取消请求：回传真实取消结果（cancel_requested / already_exited / not_found / kill_failed），
// 进程真正退出的终态由 doExec 的 exit 消息确认。
func (a *agent) killExec(id string) {
	run := findExecRun(a, id)
	if run == nil {
		a.send(&wa.Msg{T: "kill", ID: id, OK: false, State: "not_found", Msg: "no running command for this request (it may have already exited)"})
		return
	}
	run.mu.Lock()
	if run.done {
		run.mu.Unlock()
		a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "already_exited", Msg: "command already exited"})
		return
	}
	if run.cancelRequested {
		run.mu.Unlock()
		a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "cancel_requested", Msg: "cancel already requested"})
		return
	}
	run.cancelRequested = true
	started := run.started
	c := run.cmd
	run.mu.Unlock()

	if !started {
		// 进程尚未 Start：doExec 协程会在 Start 前/后检查 cancelRequested 并结束进程。
		a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "cancel_requested", Msg: "cancel requested"})
		return
	}
	err := killTreeFunc(c)
	if err != nil && !errors.Is(err, errProcessGone) {
		run.mu.Lock()
		if !run.done {
			run.cancelRequested = false
		}
		done := run.done
		run.mu.Unlock()
		if done {
			a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "already_exited", Msg: "command already exited"})
			return
		}
		a.send(&wa.Msg{T: "kill", ID: id, OK: false, State: "kill_failed", Msg: err.Error()})
		return
	}
	if errors.Is(err, errProcessGone) {
		// 进程在 taskkill 之前就已不存在：只能等 doExec 的 exit 确认终态。
		run.mu.Lock()
		done := run.done
		run.mu.Unlock()
		if done {
			a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "already_exited", Msg: "command already exited"})
			return
		}
		a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "cancel_requested", Msg: "cancel requested (process already gone; awaiting exit)"})
		return
	}
	// taskkill 成功：取消已请求，进程退出的终态由 doExec 的 exit 消息确认（可能已经先入队）。
	a.send(&wa.Msg{T: "kill", ID: id, OK: true, State: "cancel_requested", Msg: "cancel requested"})
}

// killTree 杀掉进程及其子进程树（taskkill /T /F），并区分“进程已不存在”（errProcessGone）与真正失败。
func killTree(c *exec.Cmd) error {
	if c == nil || c.Process == nil {
		return errProcessGone
	}
	tk := exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(c.Process.Pid))
	tk.SysProcAttr = hiddenAttr()
	if err := tk.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 128 {
			return errProcessGone
		}
		return err
	}
	return nil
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
	if c == nil || c.Process == nil {
		return
	}
	// shell_stop can arrive while the node stays connected. Once Wait
	// removes the shell, disconnect cleanup cannot find its descendants.
	if err := killTree(c); err != nil && !errors.Is(err, errProcessGone) {
		log.Print("shell_stop: process tree cleanup failed; child processes may remain")
		_ = c.Process.Kill()
	}
}

// ---------- 异步 job ----------

// job 状态：对外仍只暴露 running / exited / killed（兼容旧控制端）；
// starting 是启动窗口的内部状态（对外映射为 running），取消请求期间也保持 running，
// 只有进程真正退出（Wait 返回）或确认从未启动后才进入 exited/killed 终态。
const (
	jobStateStarting = "starting"
	jobStateRunning  = "running"
	jobStateExited   = "exited"
	jobStateKilled   = "killed"
)

type job struct {
	mu      sync.Mutex
	id      string
	cmd     string
	c       *exec.Cmd
	out     []byte
	errb    []byte
	totOut  int64
	totErr  int64
	state   string
	exit    int
	started time.Time
	ended   time.Time
	// 协调字段
	done        chan struct{} // 进入终态时关闭
	startedCh   chan struct{} // 启动尝试结束（或跳过启动）时关闭
	doneClosed  bool
	startClosed bool
	// cancelRequested 表示取消已被受理；cancelApplied 表示 taskkill 成功（或确认从未启动），
	// 终态据此在 killed / exited 间判定。killPending 期间终态等待 taskkill 结论。
	cancelRequested bool
	cancelApplied   bool
	killPending     bool
	killDone        chan struct{}
}

func jobTerminalState(state string) bool {
	return state == jobStateExited || state == jobStateKilled
}

// wireStateLocked 把内部 starting 映射为对外兼容的 running。
func (j *job) wireStateLocked() string {
	if j.state == jobStateStarting {
		return jobStateRunning
	}
	return j.state
}

func (j *job) resolveStartLocked() {
	if j.startedCh != nil && !j.startClosed {
		j.startClosed = true
		close(j.startedCh)
	}
}

func (j *job) markTerminalLocked(state string, code int) {
	if jobTerminalState(j.state) {
		return
	}
	j.state = state
	j.exit = code
	j.ended = time.Now()
	j.resolveStartLocked()
	if j.done != nil && !j.doneClosed {
		j.doneClosed = true
		close(j.done)
	}
}

// beginKillLocked 标记 taskkill 在途；j.wait 在判定终态前会等 killDone，
// 避免把“取消导致终止”与“自然退出”混淆（也避免取消失败被误报为 killed）。
func (j *job) beginKillLocked() chan struct{} {
	kd := make(chan struct{})
	j.killPending = true
	j.killDone = kd
	return kd
}

func (j *job) finishKill(kd chan struct{}, err error) {
	j.mu.Lock()
	if err == nil {
		if !jobTerminalState(j.state) {
			j.cancelApplied = true
		}
	} else if !errors.Is(err, errProcessGone) {
		if !jobTerminalState(j.state) {
			j.cancelRequested = false
		}
	}
	if j.killDone == kd {
		j.killPending = false
		j.killDone = nil
	}
	close(kd)
	j.mu.Unlock()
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
	if !jobTerminalState(j.state) {
		end = time.Now()
	}
	return wa.JobInfo{
		Job: j.id, Cmd: j.cmd, State: j.wireStateLocked(), Exit: j.exit,
		Started: j.started.Unix(), ElapsedMs: end.Sub(j.started).Milliseconds(),
		OutBytes: j.totOut, ErrBytes: j.totErr,
	}
}

// wait 等待输出管道排空与进程退出；终态只在进程真正结束后写入。
func (j *job) wait(c *exec.Cmd, out, errp io.Reader) {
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
	for j.killPending {
		kd := j.killDone
		j.mu.Unlock()
		<-kd
		j.mu.Lock()
	}
	state := jobStateExited
	if j.cancelApplied {
		state = jobStateKilled
	}
	j.markTerminalLocked(state, code)
	j.mu.Unlock()
}

func (a *agent) startJob(cmdline string) *job {
	now := time.Now()
	j := &job{
		id: newJobID(), cmd: cmdline, state: jobStateStarting, started: now,
		done: make(chan struct{}), startedCh: make(chan struct{}),
	}
	c := exec.Command("cmd.exe", "/d", "/s", "/c", cmdline)
	c.SysProcAttr = hiddenAttr()
	out, outErr := c.StdoutPipe()
	errp, errErr := c.StderrPipe()
	j.c = c

	// 关键：先登记再启动，启动窗口内到达的 job_kill / job_poll 能命中该 job。
	a.mu.Lock()
	a.jobs[j.id] = j
	a.pruneJobsLocked()
	a.mu.Unlock()

	if hook := jobStartHook; hook != nil {
		hook()
	}

	j.mu.Lock()
	if j.cancelRequested {
		// 启动前已被取消：不启动进程，直接进入 killed 终态。
		j.cancelApplied = true
		j.resolveStartLocked()
		j.markTerminalLocked(jobStateKilled, 1)
		j.mu.Unlock()
		return j
	}
	j.mu.Unlock()

	if outErr != nil || errErr != nil {
		err := outErr
		if err == nil {
			err = errErr
		}
		j.mu.Lock()
		j.errb = []byte("create pipe: " + err.Error())
		j.resolveStartLocked()
		j.markTerminalLocked(jobStateExited, 127)
		j.mu.Unlock()
		return j
	}
	if err := c.Start(); err != nil {
		j.mu.Lock()
		j.errb = []byte(err.Error())
		j.resolveStartLocked()
		j.markTerminalLocked(jobStateExited, 127)
		j.mu.Unlock()
		return j
	}

	j.mu.Lock()
	j.state = jobStateRunning
	j.resolveStartLocked()
	needKill := j.cancelRequested
	var kd chan struct{}
	if needKill {
		kd = j.beginKillLocked()
	}
	j.mu.Unlock()

	go j.wait(c, out, errp)

	if needKill {
		// 取消在 Start 期间到达：先启动读/等待协程再终止，失败会恢复为可重试的 running。
		err := killTreeFunc(c)
		j.finishKill(kd, err)
	}
	return j
}

// pruneJobsLocked 只保留最近 64 个 job，优先删最早结束的终态 job；调用方需持有 a.mu。
// 运行中/启动中的 job 永远不会被淘汰（ended 为零值也不能参与比较）。
func (a *agent) pruneJobsLocked() {
	if len(a.jobs) <= 64 {
		return
	}
	var oldest string
	var ot time.Time
	for id, jj := range a.jobs {
		jj.mu.Lock()
		terminal := jobTerminalState(jj.state)
		en := jj.ended
		if en.IsZero() {
			en = jj.started
		}
		jj.mu.Unlock()
		if !terminal {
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

func (a *agent) findJob(id string) *job {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.jobs[id]
}

func (a *agent) doExecAsync(m *wa.Msg) {
	j := a.startJob(m.Cmd)
	j.mu.Lock()
	state, terminal, code := j.wireStateLocked(), jobTerminalState(j.state), j.exit
	j.mu.Unlock()
	msg := ""
	if terminal {
		msg = "job " + state
	}
	a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Code: code, Msg: msg, OK: true})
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
	a.sendJobPage(m, j)
}

func (a *agent) sendJobPage(m *wa.Msg, j *job) {
	outOff, errOff := m.Offset, m.Size
	if outOff < 0 {
		outOff = 0
	}
	if errOff < 0 {
		errOff = 0
	}
	j.mu.Lock()
	// Limit the combined payload, including when both streams are full.
	out := j.out[min(outOff, int64(len(j.out))):]
	stderr := j.errb[min(errOff, int64(len(j.errb))):]
	n := min(len(stderr), jobBufMax-len(out))
	rep := &wa.Msg{
		T: "job_data", ID: m.ID, Job: j.id, D: base64.StdEncoding.EncodeToString(out),
		E: base64.StdEncoding.EncodeToString(stderr[:n]), Resume: n < len(stderr),
		State: j.wireStateLocked(), Code: j.exit, TotOut: j.totOut, TotErr: j.totErr, Msg: j.cmd, OK: true,
	}
	j.mu.Unlock()
	// A very long command is optional metadata, never sacrifice log data for it.
	if len(rep.Msg) > wa.MaxWSMessage-len(rep.D)-len(rep.E)-1024 {
		rep.Msg = ""
	}
	a.send(rep)
}

// doJobKill 回传取消结果：
//   - 已退出/已终止：如实回报当前终态（already exited/killed），不重复杀、不误报 killed；
//   - 正在运行：taskkill 成功回执 cancel requested（此时状态仍为 running，终态由 job_poll 确认），
//     失败回 err（cancel failed...）；
//   - 仍在启动窗口：登记取消意图并回执 cancel requested，由 startJob 跳过启动或在 Start 后终止；
//   - 已有取消在途：幂等回执，不重复 taskkill。
func (a *agent) doJobKill(m *wa.Msg) {
	j := a.findJob(m.Job)
	if j == nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e12"})
		return
	}
	j.mu.Lock()
	if jobTerminalState(j.state) {
		state, code := j.state, j.exit
		j.mu.Unlock()
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Code: code, Msg: "already " + state, OK: true})
		return
	}
	if j.cancelRequested {
		state := j.wireStateLocked()
		j.mu.Unlock()
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Msg: "cancel already requested", OK: true})
		return
	}
	j.cancelRequested = true
	started := j.state == jobStateRunning
	var kd chan struct{}
	if started {
		kd = j.beginKillLocked()
	}
	c := j.c
	j.mu.Unlock()

	if !started {
		// 仍在启动窗口：startJob 会在 Start 前/后观察 cancelRequested 并跳过或终止进程。
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: jobStateRunning, Msg: "cancel requested", OK: true})
		return
	}
	err := killTreeFunc(c)
	j.finishKill(kd, err)
	if err != nil && !errors.Is(err, errProcessGone) {
		j.mu.Lock()
		terminal := jobTerminalState(j.state)
		state, code := j.wireStateLocked(), j.exit
		j.mu.Unlock()
		if terminal {
			a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Code: code, Msg: "already " + state, OK: true})
			return
		}
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "cancel failed: " + err.Error() + " (job may still be running)"})
		return
	}
	j.mu.Lock()
	terminal := jobTerminalState(j.state)
	state, code := j.wireStateLocked(), j.exit
	j.mu.Unlock()
	if terminal {
		a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Code: code, Msg: "already " + state, OK: true})
		return
	}
	msg := "cancel requested"
	if errors.Is(err, errProcessGone) {
		msg = "cancel requested (process already gone; awaiting exit)"
	}
	a.send(&wa.Msg{T: "job", ID: m.ID, Job: j.id, State: state, Msg: msg, OK: true})
}
