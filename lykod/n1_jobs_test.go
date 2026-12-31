//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- 测试夹具 ----------

// newTestAgent 构造一个只把 a.send 的消息排入 hiQ 的内存 agent；测试从 hiQ 解码断言。
func newTestAgent(t *testing.T) *agent {
	t.Helper()
	a := &agent{
		shells:  map[string]*exec.Cmd{},
		shellIn: map[string]io.WriteCloser{},
		execs:   map[string]*exec.Cmd{},
		uploads: map[string]*upload{},
		jobs:    map[string]*job{},
		id:      "test-node",
		hiQ:     make(chan []byte, 512),
		loQ:     make(chan []byte, 128),
		wDone:   make(chan struct{}),
		conn:    &websocket.Conn{},
	}
	t.Cleanup(func() {
		// 即使断言失败也回收真实子进程，避免遗留 ping 进程。
		a.mu.Lock()
		execs := make([]*exec.Cmd, 0, len(a.execs))
		for _, c := range a.execs {
			execs = append(execs, c)
		}
		jobs := make([]*job, 0, len(a.jobs))
		for _, j := range a.jobs {
			jobs = append(jobs, j)
		}
		a.mu.Unlock()
		for _, c := range execs {
			_ = killTree(c)
		}
		for _, j := range jobs {
			j.mu.Lock()
			c, terminal := j.c, jobTerminalState(j.state)
			j.mu.Unlock()
			if !terminal && c != nil {
				_ = killTree(c)
			}
		}
	})
	return a
}

func recvAgentMsg(t *testing.T, a *agent, timeout time.Duration) *wa.Msg {
	t.Helper()
	if timeout <= 0 {
		timeout = 100 * time.Millisecond
	}
	select {
	case b := <-a.hiQ:
		m, err := wa.DecodeMsg(b)
		if err != nil {
			t.Fatalf("decode agent message: %v", err)
		}
		return m
	case <-time.After(timeout):
		t.Fatal("timed out waiting for agent message")
		return nil
	}
}

func recvAgentUntil(t *testing.T, a *agent, timeout time.Duration, what string, match func(*wa.Msg) bool) *wa.Msg {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for %s", what)
		}
		m := recvAgentMsg(t, a, rem)
		if match(m) {
			return m
		}
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func withExecStartHook(t *testing.T, fn func()) {
	t.Helper()
	old := execStartHook
	execStartHook = fn
	t.Cleanup(func() { execStartHook = old })
}

func withJobStartHook(t *testing.T, fn func()) {
	t.Helper()
	old := jobStartHook
	jobStartHook = fn
	t.Cleanup(func() { jobStartHook = old })
}

func withKillTree(t *testing.T, fn func(*exec.Cmd) error) {
	t.Helper()
	old := killTreeFunc
	killTreeFunc = fn
	t.Cleanup(func() { killTreeFunc = old })
}

func execCount(a *agent) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.execs)
}

// collectExecUntilExit 收集同步 exec 的消息，返回输出与 exit；发现取消后仍输出标记立即失败。
func collectExecUntilExit(t *testing.T, a *agent, id, forbidden string, timeout time.Duration) (string, int) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var out strings.Builder
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for exec exit (id=%s)", id)
		}
		m := recvAgentMsg(t, a, rem)
		switch m.T {
		case "out":
			if forbidden != "" && strings.Contains(m.D, forbidden) {
				t.Fatalf("cancelled command still executed and produced %q", forbidden)
			}
			out.WriteString(m.D)
		case "eout":
			out.WriteString(m.E)
		case "exit":
			if m.ID != id {
				t.Fatalf("unexpected exit id=%q want %q", m.ID, id)
			}
			return out.String(), m.Code
		case "err":
			t.Logf("exec err (continuing until exit): %s", m.Msg)
		}
	}
}

// collectExecCancel 以任意顺序收集同步 exec 的 kill 回执与终态 exit（taskkill 很快时 exit 可能先到）。
func collectExecCancel(t *testing.T, a *agent, id string, wantKills int, timeout time.Duration) ([]*wa.Msg, *wa.Msg) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var kills []*wa.Msg
	var exit *wa.Msg
	for len(kills) < wantKills || exit == nil {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out collecting exec cancel results: kills=%d want=%d exit=%v (id=%s)", len(kills), wantKills, exit != nil, id)
		}
		m := recvAgentMsg(t, a, rem)
		switch {
		case m.T == "kill" && m.ID == id:
			kills = append(kills, m)
		case m.T == "exit" && m.ID == id:
			exit = m
		case m.T == "out" || m.T == "eout" || m.T == "err":
			// 忽略输出/非致命 err。
		default:
			t.Fatalf("unexpected message while collecting cancel results: %+v", m)
		}
	}
	return kills, exit
}

// checkJobCancelReply 校验运行中 job 的 job_kill 回包：正常是 running + cancel ack；
// 若 taskkill 后进程已极快退出并完成终态判定（allowTerminal），节点可直接回 killed。
func checkJobCancelReply(t *testing.T, m *wa.Msg, id string, allowTerminal bool) {
	t.Helper()
	if m.T != "job" || m.ID != id || !m.OK {
		t.Fatalf("unexpected job_kill reply: %+v", m)
	}
	switch m.State {
	case "running":
		if !strings.Contains(m.Msg, "cancel") {
			t.Fatalf("cancel-requested ack missing message: %+v", m)
		}
	case "killed":
		if !allowTerminal {
			t.Fatalf("concurrent cancel must not claim terminal before taskkill finishes: %+v", m)
		}
		if !strings.Contains(m.Msg, "already killed") {
			t.Fatalf("terminal ack should report already killed: %+v", m)
		}
	default:
		t.Fatalf("job_kill replied state=%q, want running (cancel requested) or verified terminal killed", m.State)
	}
}

// ---------- 同步 exec ----------

func TestDoExecNormalExit(t *testing.T) {
	a := newTestAgent(t)
	a.doExec("e1", "echo hello-n1")
	out, code := collectExecUntilExit(t, a, "e1", "", 15*time.Second)
	if code != 0 {
		t.Fatalf("exit code=%d want 0 (out=%q)", code, out)
	}
	if !strings.Contains(out, "hello-n1") {
		t.Fatalf("output missing marker: %q", out)
	}
	if n := execCount(a); n != 0 {
		t.Fatalf("exec map not cleaned after exit: %d entries", n)
	}
	if run := findExecRun(a, "e1"); run != nil {
		t.Fatalf("exec registry not cleaned after exit")
	}
}

func TestExecCancelDuringStartupWindow(t *testing.T) {
	a := newTestAgent(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	withExecStartHook(t, func() {
		close(entered)
		<-release
	})
	var killCalls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		atomic.AddInt32(&killCalls, 1)
		return realKill(c)
	})

	a.doExec("e1", "echo SHOULD-NOT-RUN")
	waitClosed(t, entered, "execStartHook entered")
	// 进程尚未 Start，取消必须命中已登记的 exec 并回传结果。
	a.killExec("e1")
	km := recvAgentMsg(t, a, 2*time.Second)
	if km.T != "kill" || km.ID != "e1" || !km.OK || km.State != "cancel_requested" {
		t.Fatalf("unexpected startup-cancel ack: %+v", km)
	}
	close(release)

	deadline := time.Now().Add(10 * time.Second)
	var exitCode int
	gotExit := false
	for !gotExit {
		m := recvAgentMsg(t, a, time.Until(deadline))
		switch m.T {
		case "out", "eout":
			text := m.D + m.E
			if strings.Contains(text, "SHOULD-NOT-RUN") {
				t.Fatalf("command started and produced output despite startup cancel: %q", text)
			}
		case "exit":
			if m.ID != "e1" {
				t.Fatalf("unexpected exit id=%q", m.ID)
			}
			exitCode, gotExit = m.Code, true
		}
	}
	if exitCode == 0 {
		t.Fatalf("cancelled-before-start exit code should be non-zero, got %d", exitCode)
	}
	if n := atomic.LoadInt32(&killCalls); n != 0 {
		t.Fatalf("process was started and taskkill called %d times despite cancel-before-start", n)
	}
	if n := execCount(a); n != 0 {
		t.Fatalf("exec map not cleaned after startup cancel: %d entries", n)
	}
}

func TestExecCancelWhileRunningThenAlreadyExited(t *testing.T) {
	a := newTestAgent(t)
	a.doExec("e1", "ping -n 30 127.0.0.1 >nul")
	run := findExecRun(a, "e1")
	if run == nil {
		t.Fatal("exec was not registered synchronously in doExec")
	}
	waitClosed(t, run.startedCh, "exec started")

	a.killExec("e1")
	kills, ex := collectExecCancel(t, a, "e1", 1, 15*time.Second)
	km := kills[0]
	if km.T != "kill" || km.ID != "e1" || !km.OK || km.State != "cancel_requested" {
		t.Fatalf("unexpected running-cancel ack: %+v", km)
	}
	if ex.ID != "e1" {
		t.Fatalf("unexpected exit: %+v", ex)
	}

	// 已退出后的取消不得误报为 killed/cancel_requested。
	a.killExec("e1")
	late := recvAgentMsg(t, a, 2*time.Second)
	if late.T != "kill" || late.ID != "e1" {
		t.Fatalf("unexpected late kill reply: %+v", late)
	}
	if late.State != "not_found" && late.State != "already_exited" {
		t.Fatalf("late cancel on exited exec reported %q (OK=%v), must not claim cancelled", late.State, late.OK)
	}
	if late.OK && late.State != "already_exited" {
		t.Fatalf("not_found must not be OK=true: %+v", late)
	}
	if n := execCount(a); n != 0 {
		t.Fatalf("exec map not cleaned after exit: %d entries", n)
	}
}

func TestExecKillFailureCanRetry(t *testing.T) {
	a := newTestAgent(t)
	var calls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		if atomic.AddInt32(&calls, 1) == 1 {
			return errors.New("access denied (test)")
		}
		return realKill(c)
	})
	a.doExec("e1", "ping -n 30 127.0.0.1 >nul")
	run := findExecRun(a, "e1")
	if run == nil {
		t.Fatal("exec not registered")
	}
	waitClosed(t, run.startedCh, "exec started")

	a.killExec("e1")
	km := recvAgentMsg(t, a, 2*time.Second)
	if km.T != "kill" || km.ID != "e1" || km.OK || km.State != "kill_failed" || !strings.Contains(km.Msg, "access denied") {
		t.Fatalf("unexpected kill-failed reply: %+v", km)
	}
	run.mu.Lock()
	done := run.done
	run.mu.Unlock()
	if done {
		t.Fatal("failed kill must not mark the exec done")
	}

	// 取消失败后应允许重试并真正终止。
	a.killExec("e1")
	kills2, _ := collectExecCancel(t, a, "e1", 1, 15*time.Second)
	km2 := kills2[0]
	if km2.T != "kill" || km2.ID != "e1" || !km2.OK || km2.State != "cancel_requested" {
		t.Fatalf("unexpected retry ack: %+v", km2)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("taskkill calls=%d want 2 (failed + retry)", n)
	}
	if n := execCount(a); n != 0 {
		t.Fatalf("exec map not cleaned: %d", n)
	}
}

func TestExecConcurrentKillSingleTreeKill(t *testing.T) {
	a := newTestAgent(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var calls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		atomic.AddInt32(&calls, 1)
		once.Do(func() { close(entered) })
		<-release
		return realKill(c)
	})
	a.doExec("e1", "ping -n 30 127.0.0.1 >nul")
	run := findExecRun(a, "e1")
	if run == nil {
		t.Fatal("exec not registered")
	}
	waitClosed(t, run.startedCh, "exec started")

	firstDone := make(chan struct{})
	go func() {
		a.killExec("e1")
		close(firstDone)
	}()
	waitClosed(t, entered, "first killTree call")

	// 第二次并发取消应幂等：不重复 taskkill，回传 cancel_requested。
	a.killExec("e1")
	second := recvAgentMsg(t, a, 2*time.Second)
	if second.T != "kill" || second.ID != "e1" || !second.OK || second.State != "cancel_requested" {
		t.Fatalf("unexpected concurrent-kill reply: %+v", second)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("concurrent cancel invoked taskkill %d times, want 1", n)
	}
	close(release)
	<-firstDone
	kills, _ := collectExecCancel(t, a, "e1", 1, 15*time.Second)
	first := kills[0]
	if first.T != "kill" || first.ID != "e1" || !first.OK || first.State != "cancel_requested" {
		t.Fatalf("unexpected first-kill reply: %+v", first)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("taskkill calls=%d want 1", n)
	}
}

// ---------- 异步 job ----------

func TestJobNaturalExitPollAndLateKill(t *testing.T) {
	a := newTestAgent(t)
	var killCalls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		atomic.AddInt32(&killCalls, 1)
		return realKill(c)
	})
	a.doExecAsync(&wa.Msg{ID: "s1", Cmd: "echo hello-job"})
	rep := recvAgentMsg(t, a, 3*time.Second)
	if rep.T != "job" || rep.ID != "s1" || rep.Job == "" {
		t.Fatalf("unexpected exec_async reply: %+v", rep)
	}
	j := a.findJob(rep.Job)
	if j == nil {
		t.Fatalf("job %q not registered", rep.Job)
	}
	waitClosed(t, j.done, "job terminal")

	a.doJobPoll(&wa.Msg{ID: "p1", Job: j.id})
	data := recvAgentMsg(t, a, 2*time.Second)
	if data.T != "job_data" || data.ID != "p1" || data.State != "exited" || data.Code != 0 {
		t.Fatalf("unexpected job_data after natural exit: %+v", data)
	}
	d, derr := base64.StdEncoding.DecodeString(data.D)
	if derr != nil || !strings.Contains(string(d), "hello-job") {
		t.Fatalf("job stdout missing marker: %q (err=%v)", string(d), derr)
	}
	a.sendJobs("l1")
	list := recvAgentMsg(t, a, 2*time.Second)
	if list.T != "jobs" || len(list.Jobs) != 1 || list.Jobs[0].State != "exited" || list.Jobs[0].Exit != 0 {
		t.Fatalf("unexpected jobs list: %+v", list)
	}

	// 已退出的 job 再取消：必须如实回报 exited，且不得调用 taskkill。
	a.doJobKill(&wa.Msg{ID: "k1", Job: j.id})
	kr := recvAgentMsg(t, a, 2*time.Second)
	if kr.T != "job" || kr.ID != "k1" || kr.Job != j.id || kr.State != "exited" || !kr.OK || kr.Code != 0 || !strings.Contains(kr.Msg, "already exited") {
		t.Fatalf("late job kill misreported: %+v", kr)
	}
	if n := atomic.LoadInt32(&killCalls); n != 0 {
		t.Fatalf("late job kill invoked taskkill %d times", n)
	}
}

func TestJobCancelDuringStartupWindow(t *testing.T) {
	a := newTestAgent(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	withJobStartHook(t, func() {
		close(entered)
		<-release
	})
	var killCalls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		atomic.AddInt32(&killCalls, 1)
		return realKill(c)
	})

	started := make(chan struct{})
	go func() {
		a.doExecAsync(&wa.Msg{ID: "s1", Cmd: "echo SHOULD-NOT-RUN"})
		close(started)
	}()
	waitClosed(t, entered, "jobStartHook entered")

	// 启动窗口内 job 必须已经登记，job_kill 才能命中。
	a.mu.Lock()
	var j *job
	for _, jj := range a.jobs {
		j = jj
	}
	a.mu.Unlock()
	if j == nil {
		t.Fatal("job was not registered before Start (startup cancel window still open)")
	}

	a.doJobKill(&wa.Msg{ID: "k1", Job: j.id})
	kr := recvAgentMsg(t, a, 2*time.Second)
	if kr.T != "job" || kr.ID != "k1" || kr.State != "running" || !kr.OK || !strings.Contains(kr.Msg, "cancel") {
		t.Fatalf("unexpected startup job_kill reply: %+v", kr)
	}
	close(release)
	<-started
	sr := recvAgentMsg(t, a, 2*time.Second)
	if sr.T != "job" || sr.ID != "s1" || sr.Job != j.id || sr.State != "killed" {
		t.Fatalf("exec_async reply should report cancelled-before-start as killed: %+v", sr)
	}
	waitClosed(t, j.done, "job terminal after startup cancel")

	a.doJobPoll(&wa.Msg{ID: "p1", Job: j.id})
	data := recvAgentMsg(t, a, 2*time.Second)
	if data.T != "job_data" || data.State != "killed" || data.Code == 0 {
		t.Fatalf("poll after startup cancel should be terminal killed with non-zero exit: %+v", data)
	}
	if n := atomic.LoadInt32(&killCalls); n != 0 {
		t.Fatalf("job was started and taskkill called %d times despite cancel-before-start", n)
	}
}

func TestJobKillConfirmedThenDuplicate(t *testing.T) {
	a := newTestAgent(t)
	a.doExecAsync(&wa.Msg{ID: "s1", Cmd: "ping -n 30 127.0.0.1 >nul"})
	rep := recvAgentMsg(t, a, 3*time.Second)
	if rep.T != "job" || rep.Job == "" {
		t.Fatalf("unexpected exec_async reply: %+v", rep)
	}
	j := a.findJob(rep.Job)
	waitClosed(t, j.startedCh, "job start")

	a.doJobKill(&wa.Msg{ID: "k1", Job: j.id})
	kr := recvAgentMsg(t, a, 2*time.Second)
	checkJobCancelReply(t, kr, "k1", true)
	waitClosed(t, j.done, "job terminal after cancel")

	a.doJobPoll(&wa.Msg{ID: "p1", Job: j.id})
	data := recvAgentMsg(t, a, 2*time.Second)
	if data.T != "job_data" || data.State != "killed" || data.Code == 0 {
		t.Fatalf("poll after confirmed cancel should be terminal killed: %+v", data)
	}

	// 重复取消已终止的 job：不得再杀一次，也不得误报为新取消。
	a.doJobKill(&wa.Msg{ID: "k2", Job: j.id})
	dup := recvAgentMsg(t, a, 2*time.Second)
	if dup.T != "job" || dup.ID != "k2" || !dup.OK || dup.State != "killed" || dup.Code != data.Code || !strings.Contains(dup.Msg, "already killed") {
		t.Fatalf("duplicate job_kill misreported: %+v", dup)
	}
}

func TestJobKillFailureKeepsRunningThenRetry(t *testing.T) {
	a := newTestAgent(t)
	var calls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		if atomic.AddInt32(&calls, 1) == 1 {
			return errors.New("access denied (test)")
		}
		return realKill(c)
	})
	a.doExecAsync(&wa.Msg{ID: "s1", Cmd: "ping -n 30 127.0.0.1 >nul"})
	rep := recvAgentMsg(t, a, 3*time.Second)
	if rep.T != "job" || rep.Job == "" {
		t.Fatalf("unexpected exec_async reply: %+v", rep)
	}
	j := a.findJob(rep.Job)
	waitClosed(t, j.startedCh, "job start")

	a.doJobKill(&wa.Msg{ID: "k1", Job: j.id})
	er := recvAgentMsg(t, a, 2*time.Second)
	if er.T != "err" || er.ID != "k1" || !strings.Contains(er.Msg, "cancel failed") || !strings.Contains(er.Msg, "access denied") {
		t.Fatalf("kill failure should be reported as err with cause: %+v", er)
	}
	j.mu.Lock()
	st, requested, terminal := j.wireStateLocked(), j.cancelRequested, jobTerminalState(j.state)
	j.mu.Unlock()
	if st != "running" || requested || terminal {
		t.Fatalf("failed kill must keep job running and clear cancel flag: state=%s requested=%v terminal=%v", st, requested, terminal)
	}
	a.doJobPoll(&wa.Msg{ID: "p1", Job: j.id})
	data := recvAgentMsg(t, a, 2*time.Second)
	if data.T != "job_data" || data.State != "running" {
		t.Fatalf("job should still be running after failed kill: %+v", data)
	}

	a.doJobKill(&wa.Msg{ID: "k2", Job: j.id})
	kr := recvAgentMsg(t, a, 2*time.Second)
	checkJobCancelReply(t, kr, "k2", true)
	waitClosed(t, j.done, "job terminal after retry")
	a.doJobPoll(&wa.Msg{ID: "p2", Job: j.id})
	data2 := recvAgentMsg(t, a, 2*time.Second)
	if data2.T != "job_data" || data2.State != "killed" {
		t.Fatalf("retry should confirm killed: %+v", data2)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("taskkill calls=%d want 2", n)
	}
}

func TestJobConcurrentKillSingleTreeKill(t *testing.T) {
	a := newTestAgent(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var calls int32
	realKill := killTree
	withKillTree(t, func(c *exec.Cmd) error {
		atomic.AddInt32(&calls, 1)
		once.Do(func() { close(entered) })
		<-release
		return realKill(c)
	})
	a.doExecAsync(&wa.Msg{ID: "s1", Cmd: "ping -n 30 127.0.0.1 >nul"})
	rep := recvAgentMsg(t, a, 3*time.Second)
	if rep.T != "job" || rep.Job == "" {
		t.Fatalf("unexpected exec_async reply: %+v", rep)
	}
	j := a.findJob(rep.Job)
	waitClosed(t, j.startedCh, "job start")

	firstDone := make(chan struct{})
	go func() {
		a.doJobKill(&wa.Msg{ID: "k1", Job: j.id})
		close(firstDone)
	}()
	waitClosed(t, entered, "killTree call")

	a.doJobKill(&wa.Msg{ID: "k2", Job: j.id})
	second := recvAgentMsg(t, a, 2*time.Second)
	checkJobCancelReply(t, second, "k2", false)
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("concurrent job_kill invoked taskkill %d times, want 1", n)
	}
	close(release)
	<-firstDone
	first := recvAgentMsg(t, a, 2*time.Second)
	checkJobCancelReply(t, first, "k1", true)
	waitClosed(t, j.done, "job terminal")
	a.doJobPoll(&wa.Msg{ID: "p1", Job: j.id})
	data := recvAgentMsg(t, a, 2*time.Second)
	if data.T != "job_data" || data.State != "killed" {
		t.Fatalf("concurrent cancel should end killed exactly once: %+v", data)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("taskkill calls=%d want 1", n)
	}
}

func TestJobPruneKeepsActiveAndDropsOldestTerminal(t *testing.T) {
	a := newTestAgent(t)
	now := time.Now()
	for i := 0; i < 64; i++ {
		id := "old-" + strconv.Itoa(i)
		ended := now.Add(-time.Duration(i+1) * time.Minute) // i=63 最早结束
		j := &job{id: id, state: jobStateExited, started: ended.Add(-time.Second), ended: ended, done: make(chan struct{})}
		close(j.done)
		a.jobs[id] = j
	}
	running := &job{id: "run", state: jobStateRunning, started: now, done: make(chan struct{})}
	starting := &job{id: "start", state: jobStateStarting, started: now, done: make(chan struct{})}
	a.jobs[running.id] = running
	a.jobs[starting.id] = starting
	if len(a.jobs) != 66 {
		t.Fatalf("setup len=%d want 66", len(a.jobs))
	}
	a.mu.Lock()
	a.pruneJobsLocked()
	a.mu.Unlock()
	if len(a.jobs) != 65 {
		t.Fatalf("len after prune=%d want 65", len(a.jobs))
	}
	if _, ok := a.jobs["old-63"]; ok {
		t.Fatal("oldest terminal job should be pruned")
	}
	if _, ok := a.jobs["old-0"]; !ok {
		t.Fatal("newest terminal job must be kept")
	}
	if _, ok := a.jobs["run"]; !ok {
		t.Fatal("running job must never be pruned")
	}
	if _, ok := a.jobs["start"]; !ok {
		t.Fatal("starting job must never be pruned")
	}
}

func TestJobUnknownStillE12(t *testing.T) {
	a := newTestAgent(t)
	a.doJobPoll(&wa.Msg{ID: "p1", Job: "missing"})
	if m := recvAgentMsg(t, a, time.Second); m.T != "err" || m.ID != "p1" || m.Msg != "e12" {
		t.Fatalf("unknown job poll should keep err e12, got %+v", m)
	}
	a.doJobKill(&wa.Msg{ID: "k1", Job: "missing"})
	if m := recvAgentMsg(t, a, time.Second); m.T != "err" || m.ID != "k1" || m.Msg != "e12" {
		t.Fatalf("unknown job kill should keep err e12, got %+v", m)
	}
}
