//go:build windows

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

const n1DisconnectHelperEnv = "LYKOD_N1_DISCONNECT_HELPER"

func n1HelperEnvVars(mode string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, n1DisconnectHelperEnv+"=") ||
			strings.HasPrefix(kv, "LYKOD_N1_DISCONNECT_HELPER_MODE=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		n1DisconnectHelperEnv+"=1",
		"LYKOD_N1_DISCONNECT_HELPER_MODE="+mode,
	)
}

// TestN1DisconnectHelperProcess 只在被断线测试以子进程方式拉起时工作：
// parent 模式再启动一个 child 进程并打印 child 的 PID（形成 cmd.exe → parent → child 三代进程树）。
func TestN1DisconnectHelperProcess(t *testing.T) {
	if os.Getenv(n1DisconnectHelperEnv) == "" {
		return
	}
	switch os.Getenv("LYKOD_N1_DISCONNECT_HELPER_MODE") {
	case "parent":
		cmd := exec.Command(os.Args[0], "-test.run=TestN1DisconnectHelperProcess")
		cmd.Env = n1HelperEnvVars("child")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		fmt.Printf("N1_HELPER_PARENT_PID=%d\n", os.Getpid())
		if err := cmd.Start(); err != nil {
			fmt.Printf("N1_HELPER_START_ERROR=%v\n", err)
			os.Exit(3)
		}
		fmt.Printf("N1_GRANDCHILD_PID=%d\n", cmd.Process.Pid)
		_ = os.Stdout.Sync()
		_ = cmd.Wait()
		os.Exit(0)
	case "child":
		fmt.Printf("N1_HELPER_CHILD_STARTED=%d\n", os.Getpid())
		_ = os.Stdout.Sync()
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	default:
		os.Exit(0)
	}
}

// n1ShortPath 返回不含空格的 8.3 短路径（路径本身无空格时原样返回）。
// 节点用 exec.Command("cmd.exe", "/d", "/s", "/c", cmdline) 启动命令，Go 的参数转义会让
// cmdline 内的双引号在 cmd.exe 中变成字面量，因此测试命令行里不能给可执行路径加引号。
func n1ShortPath(path string) string {
	if !strings.Contains(path, " ") {
		return path
	}
	longp, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, 1024)
	n, err := syscall.GetShortPathName(longp, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		return path
	}
	return syscall.UTF16ToString(buf[:n])
}

// n1HelperCmdline 通过 cmd.exe 的 set && 语法设置环境变量后启动 parent helper。
func n1HelperCmdline() string {
	return "set " + n1DisconnectHelperEnv + "=1&& set LYKOD_N1_DISCONNECT_HELPER_MODE=parent&& " +
		n1ShortPath(os.Args[0]) + " -test.run=TestN1DisconnectHelperProcess"
}

func n1ExtractPID(text, key string) (int, bool) {
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		// 交互 shell 的输出带 cmd 提示符前缀（C:\...>N1_HELPER_PARENT_PID=...），不能要求行首匹配。
		idx := strings.Index(ln, key+"=")
		if idx < 0 {
			continue
		}
		fields := strings.Fields(ln[idx+len(key)+1:])
		if len(fields) == 0 {
			continue
		}
		digits := strings.TrimRightFunc(fields[0], func(r rune) bool { return r < '0' || r > '9' })
		pid, err := strconv.Atoi(digits)
		if err == nil && pid > 0 {
			return pid, true
		}
	}
	return 0, false
}

// n1PidAlive 用 OpenProcess + GetExitCodeProcess 判断本机 PID 是否仍存活。
func n1PidAlive(pid int) bool {
	h, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func n1WaitPidGone(t *testing.T, pid int, what string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for n1PidAlive(pid) {
		if time.Now().After(deadline) {
			_ = exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run()
			t.Fatalf("%s pid %d still alive after %s (process tree not cleaned up)", what, pid, timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func n1KillPID(pid int) {
	if pid <= 0 {
		return
	}
	_ = exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run()
}

// n1DisconnectServer 是本地 WS 假 hub：记录节点发来的消息，并允许测试写入服务端消息。
type n1DisconnectServer struct {
	srv   *httptest.Server
	conns chan *websocket.Conn
	recv  chan *wa.Msg
}

func n1StartDisconnectServer(t *testing.T) *n1DisconnectServer {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ds := &n1DisconnectServer{
		conns: make(chan *websocket.Conn, 2),
		recv:  make(chan *wa.Msg, 256),
	}
	ds.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		ds.conns <- c
		for {
			_, data, rerr := c.ReadMessage()
			if rerr != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			select {
			case ds.recv <- m:
			default:
			}
		}
	}))
	t.Cleanup(ds.srv.Close)
	return ds
}

func (ds *n1DisconnectServer) accept(t *testing.T) *websocket.Conn {
	t.Helper()
	select {
	case c := <-ds.conns:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("node did not connect to local ws hub")
		return nil
	}
}

func (ds *n1DisconnectServer) waitMsg(t *testing.T, timeout time.Duration, what string, match func(*wa.Msg) bool) *wa.Msg {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case m := <-ds.recv:
			if match(m) {
				return m
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
			return nil
		}
	}
}

func (ds *n1DisconnectServer) send(t *testing.T, c *websocket.Conn, m *wa.Msg) {
	t.Helper()
	if err := c.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(m)); err != nil {
		t.Fatalf("send %s to node: %v", m.T, err)
	}
}

func n1CollectOutputUntilPIDs(t *testing.T, ds *n1DisconnectServer, outType string, timeout time.Duration) (string, int, int) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var text strings.Builder
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for helper PIDs in node output: %q", text.String())
		}
		select {
		case m := <-ds.recv:
			switch m.T {
			case outType:
				text.WriteString(m.D)
			case "eout", "err":
				text.WriteString(m.E + m.Msg)
			}
			s := text.String()
			pp, pok := n1ExtractPID(s, "N1_HELPER_PARENT_PID")
			cp, cok := n1ExtractPID(s, "N1_GRANDCHILD_PID")
			if pok && cok {
				return s, pp, cp
			}
		case <-time.After(rem):
			// 断言失败时兜底杀掉已解析出的 helper，避免遗留睡眠进程/测试二进制占用。
			s := text.String()
			if pp, ok := n1ExtractPID(s, "N1_HELPER_PARENT_PID"); ok {
				n1KillPID(pp)
			}
			if cp, ok := n1ExtractPID(s, "N1_GRANDCHILD_PID"); ok {
				n1KillPID(cp)
			}
			t.Fatalf("timed out waiting for helper PIDs in node output: %q", text.String())
		}
	}
}

func n1RunReturnsWithin(t *testing.T, errCh <-chan error, what string, timeout time.Duration) {
	t.Helper()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatalf("%s: run() returned nil error after disconnect", what)
		}
	case <-time.After(timeout):
		t.Fatalf("%s: run() did not return after disconnect within %s", what, timeout)
	}
}

// TestN1DisconnectKillsExecProcessTree 驱动真实 lykod.run()：exec 命令经 cmd.exe 启动
// parent helper 再启动 child helper（三代进程树）。控制面断线后 cleanup 必须用 killTree
// 清理整棵进程树（仅 Process.Kill 会留下祖父/孙进程），并让 exec 登记与 waiter 协程回收。
func TestN1DisconnectKillsExecProcessTree(t *testing.T) {
	ds := n1StartDisconnectServer(t)
	a := n1Agent()
	a.id = "node-test"
	wsURL := "ws" + strings.TrimPrefix(ds.srv.URL, "http")
	errCh := make(chan error, 1)
	go func() { errCh <- a.run([]string{wsURL}, "", "", "", "", true, nil) }()

	sc := ds.accept(t)
	ds.waitMsg(t, 10*time.Second, "hello", func(m *wa.Msg) bool { return m.T == "hello" })
	cleanupDone := false
	t.Cleanup(func() {
		if !cleanupDone {
			_ = sc.Close()
		}
	})
	ds.send(t, sc, &wa.Msg{T: "exec", ID: "exec-tree", Cmd: n1HelperCmdline()})

	_, parentPID, childPID := n1CollectOutputUntilPIDs(t, ds, "out", 30*time.Second)
	cleanupDone = true
	t.Cleanup(func() {
		// 断言失败时兜底清理，避免留下睡眠中的 helper 进程。
		n1KillPID(parentPID)
		n1KillPID(childPID)
	})

	// 模拟控制面 abrupt disconnect（不发送 kill 消息）。
	_ = sc.Close()
	n1RunReturnsWithin(t, errCh, "exec disconnect", 10*time.Second)

	n1WaitPidGone(t, childPID, "grandchild helper", 15*time.Second)
	n1WaitPidGone(t, parentPID, "parent helper", 15*time.Second)
	// doExec waiter 协程应在管道关闭后退出并回收 exec 登记（无 goroutine/表项泄漏）。
	deadline := time.Now().Add(10 * time.Second)
	for findExecRun(a, "exec-tree") != nil {
		if time.Now().After(deadline) {
			t.Fatal("exec registry entry leaked after disconnect cleanup")
		}
		time.Sleep(20 * time.Millisecond)
	}
	a.mu.Lock()
	n := len(a.execs)
	a.mu.Unlock()
	if n != 0 {
		t.Fatalf("execs map not empty after disconnect: %d", n)
	}
}

// TestN1DisconnectKillsShellProcessTree 验证交互 shell 断线清理同样使用 killTree。
func TestN1DisconnectKillsShellProcessTree(t *testing.T) {
	n1CheckShellProcessTree(t, false)
}

// On controller loss the hub sends shell_stop while the node stays connected.
// Verify descendants before closing the node connection can mask a leak.
func TestR1ControllerStopKillsShellProcessTree(t *testing.T) {
	n1CheckShellProcessTree(t, true)
}

func n1CheckShellProcessTree(t *testing.T, stopOnly bool) {
	t.Helper()
	ds := n1StartDisconnectServer(t)
	a := n1Agent()
	a.id = "node-test"
	wsURL := "ws" + strings.TrimPrefix(ds.srv.URL, "http")
	errCh := make(chan error, 1)
	go func() { errCh <- a.run([]string{wsURL}, "", "", "", "", true, nil) }()

	sc := ds.accept(t)
	ds.waitMsg(t, 10*time.Second, "hello", func(m *wa.Msg) bool { return m.T == "hello" })
	cleanupDone := false
	t.Cleanup(func() {
		if !cleanupDone {
			_ = sc.Close()
		}
	})
	ds.send(t, sc, &wa.Msg{T: "shell_start", ID: "sh-tree"})
	ds.send(t, sc, &wa.Msg{T: "sin", ID: "sh-tree", D: n1HelperCmdline()})

	_, parentPID, childPID := n1CollectOutputUntilPIDs(t, ds, "sout", 30*time.Second)
	cleanupDone = true
	t.Cleanup(func() {
		n1KillPID(parentPID)
		n1KillPID(childPID)
	})

	if stopOnly {
		defer func() {
			_ = sc.Close()
			n1RunReturnsWithin(t, errCh, "after shell stop", 10*time.Second)
		}()
		ds.send(t, sc, &wa.Msg{T: "shell_stop", ID: "sh-tree"})
		ds.waitMsg(t, 10*time.Second, "shell_exit", func(m *wa.Msg) bool { return m.T == "shell_exit" && m.ID == "sh-tree" })
		n1WaitPidGone(t, childPID, "stopped shell grandchild", 3*time.Second)
		n1WaitPidGone(t, parentPID, "stopped shell parent", 3*time.Second)
		return
	}

	_ = sc.Close()
	n1RunReturnsWithin(t, errCh, "shell disconnect", 10*time.Second)

	n1WaitPidGone(t, childPID, "shell grandchild helper", 15*time.Second)
	n1WaitPidGone(t, parentPID, "shell parent helper", 15*time.Second)
	a.mu.Lock()
	shells, shellIns := len(a.shells), len(a.shellIn)
	a.mu.Unlock()
	if shells != 0 || shellIns != 0 {
		t.Fatalf("shell maps not empty after disconnect: shells=%d shellIn=%d", shells, shellIns)
	}
}
