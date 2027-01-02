//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

const agentVer = "3.0"

var (
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
	procOpenProcessToken     = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation  = advapi32.NewProc("GetTokenInformation")
	procCreateWellKnownSid   = advapi32.NewProc("CreateWellKnownSid")
	procCheckTokenMembership = advapi32.NewProc("CheckTokenMembership")
	procConvertSidToString   = advapi32.NewProc("ConvertSidToStringSidW")
	procRegGetValueW         = advapi32.NewProc("RegGetValueW")
	procLocalFree            = kernel32.NewProc("LocalFree")
	procMultiByteToWideChar  = kernel32.NewProc("MultiByteToWideChar")
)

// ---------- 编码 ----------

// utf8State 检查 b 是否是 UTF-8：ok=false 表示中间有非法字节（大概率是 GBK）；
// 若只是末尾停在某个多字节字符中间，ok=true, needMore=true, n 为完整前缀长度。
func utf8State(b []byte) (n int, needMore, ok bool) {
	i := 0
	for i < len(b) {
		r, sz := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && sz == 1 {
			if incompleteUTF8Tail(b[i:]) {
				return i, true, true
			}
			return 0, false, false
		}
		i += sz
	}
	return i, false, true
}

func incompleteUTF8Tail(b []byte) bool {
	if len(b) == 0 || len(b) >= 4 {
		return false
	}
	exp := 0
	switch c := b[0]; {
	case c >= 0xC2 && c <= 0xDF:
		exp = 2
	case c >= 0xE0 && c <= 0xEF:
		exp = 3
	case c >= 0xF0 && c <= 0xF4:
		exp = 4
	default:
		return false
	}
	if len(b) >= exp {
		return false
	}
	for _, c := range b[1:] {
		if c&0xC0 != 0x80 {
			return false
		}
	}
	return true
}

// gbkCompleteLen 返回 b 中最长的、以完整双字节字符结尾的前缀长度。
func gbkCompleteLen(b []byte) int {
	i := 0
	for i < len(b) {
		c := b[i]
		if c < 0x80 {
			i++
			continue
		}
		if c >= 0x81 && c <= 0xFE {
			if i+1 >= len(b) {
				return i
			}
			i += 2
			continue
		}
		i++
	}
	return i
}

// 把命令输出转成 UTF-8：是 UTF-8 就原样通过，否则按系统 ANSI 代码页（简中=GBK）解码。
// pending 保存分块边界上不完整的那个字符，等下一块拼上再解。
func toUTF8(pending *[]byte, chunk []byte) []byte {
	data := append(*pending, chunk...)
	*pending = nil
	if n, needMore, ok := utf8State(data); ok {
		if needMore {
			*pending = append([]byte(nil), data[n:]...)
		}
		return data[:n]
	}
	cut := gbkCompleteLen(data)
	if cut < len(data) {
		*pending = append([]byte(nil), data[cut:]...)
		data = data[:cut]
	}
	if len(data) == 0 {
		return nil
	}
	n, _, _ := procMultiByteToWideChar.Call(0 /* CP_ACP */, 0, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0, 0)
	if n == 0 {
		return data
	}
	w := make([]uint16, n)
	n2, _, _ := procMultiByteToWideChar.Call(0, 0, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&w[0])), uintptr(n))
	if n2 == 0 {
		return data
	}
	return []byte(string(utf16.Decode(w[:n2])))
}

// ---------- 令牌/权限 ----------

type tokState struct {
	Elevated   bool
	Integrity  string
	AdminGroup bool
	ElevType   string // default / full / limited
}

// tokenState 读取当前进程令牌：是否已提权、完整性级别、是否属于管理员组。
func tokenState() tokState {
	st := tokState{Integrity: "unknown"}
	h, _ := syscall.GetCurrentProcess()
	var tok syscall.Handle
	r, _, _ := procOpenProcessToken.Call(uintptr(h), 0x0008 /* TOKEN_QUERY */, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return st
	}
	defer syscall.CloseHandle(tok)

	// TokenElevation = 20
	var elev, n uint32
	r, _, _ = procGetTokenInformation.Call(uintptr(tok), 20, uintptr(unsafe.Pointer(&elev)), 4, uintptr(unsafe.Pointer(&n)))
	if r != 0 {
		st.Elevated = elev != 0
	}

	// TokenElevationType = 18: 1 default / 2 full / 3 limited
	var et, en uint32
	r, _, _ = procGetTokenInformation.Call(uintptr(tok), 18, uintptr(unsafe.Pointer(&et)), 4, uintptr(unsafe.Pointer(&en)))
	if r != 0 {
		switch et {
		case 1:
			st.ElevType = "default"
		case 2:
			st.ElevType = "full"
		case 3:
			st.ElevType = "limited"
		}
	}

	// TokenIntegrityLevel = 25 -> TOKEN_MANDATORY_LABEL { PSID; DWORD }
	// 把 SID 转成字符串 "S-1-16-8192" 取最后一段作为完整性 RID。
	buf := make([]byte, 256)
	r, _, _ = procGetTokenInformation.Call(uintptr(tok), 25, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)))
	if r != 0 && n >= 8 {
		sid := *(*uintptr)(unsafe.Pointer(&buf[0]))
		if sid != 0 {
			var sp *uint16
			ok, _, _ := procConvertSidToString.Call(sid, uintptr(unsafe.Pointer(&sp)))
			if ok != 0 && sp != nil {
				sidStr := syscall.UTF16ToString((*[1 << 15]uint16)(unsafe.Pointer(sp))[:])
				procLocalFree.Call(uintptr(unsafe.Pointer(sp)))
				if i := strings.LastIndexByte(sidStr, '-'); i >= 0 {
					if rid, perr := strconv.ParseUint(sidStr[i+1:], 10, 32); perr == nil {
						switch {
						case rid >= 0x5000:
							st.Integrity = "protected"
						case rid >= 0x4000:
							st.Integrity = "system"
						case rid >= 0x3000:
							st.Integrity = "high"
						case rid >= 0x2000:
							st.Integrity = "medium"
						case rid >= 0x1000:
							st.Integrity = "low"
						default:
							st.Integrity = "untrusted"
						}
					}
				}
			}
		}
	}

	// 是否属于 Administrators 组（WinBuiltinAdministratorsSid = 26）
	sidBuf := make([]byte, 64)
	sz := uint32(len(sidBuf))
	r, _, _ = procCreateWellKnownSid.Call(26, 0, uintptr(unsafe.Pointer(&sidBuf[0])), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		var member int32
		r2, _, _ := procCheckTokenMembership.Call(0, uintptr(unsafe.Pointer(&sidBuf[0])), uintptr(unsafe.Pointer(&member)))
		if r2 != 0 && member != 0 {
			st.AdminGroup = true
		}
	}
	// 过滤后的管理员令牌里 Administrators 是 deny-only，CheckTokenMembership 会返回
	// false，但 elevationType=limited 本身就说明用户在管理员组里。
	if st.ElevType == "limited" {
		st.AdminGroup = true
	}
	return st
}

func regDWORD(sub, name string) (uint32, bool) {
	subp, _ := syscall.UTF16PtrFromString(sub)
	namep, _ := syscall.UTF16PtrFromString(name)
	var v, sz uint32 = 0, 4
	// HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD = 0x10
	r, _, _ := procRegGetValueW.Call(0x80000002, uintptr(unsafe.Pointer(subp)), uintptr(unsafe.Pointer(namep)), 0x10, 0, uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return 0, false
	}
	return v, true
}

func regString(sub, name string) string {
	subp, _ := syscall.UTF16PtrFromString(sub)
	namep, _ := syscall.UTF16PtrFromString(name)
	buf := make([]uint16, 512)
	sz := uint32(len(buf) * 2)
	// RRF_RT_REG_SZ = 0x2
	r, _, _ := procRegGetValueW.Call(0x80000002, uintptr(unsafe.Pointer(subp)), uintptr(unsafe.Pointer(namep)), 0x2, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func regHKCUDWORD(sub, name string) (uint32, bool) {
	subp, _ := syscall.UTF16PtrFromString(sub)
	namep, _ := syscall.UTF16PtrFromString(name)
	var v, sz uint32 = 0, 4
	// HKEY_CURRENT_USER = 0x80000001
	r, _, _ := procRegGetValueW.Call(0x80000001, uintptr(unsafe.Pointer(subp)), uintptr(unsafe.Pointer(namep)), 0x10, 0, uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return 0, false
	}
	return v, true
}

func regHKCUString(sub, name string) string {
	subp, _ := syscall.UTF16PtrFromString(sub)
	namep, _ := syscall.UTF16PtrFromString(name)
	buf := make([]uint16, 512)
	sz := uint32(len(buf) * 2)
	r, _, _ := procRegGetValueW.Call(0x80000001, uintptr(unsafe.Pointer(subp)), uintptr(unsafe.Pointer(namep)), 0x2, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if r != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// canSilentElevate 判断 runas 是否会静默提权而不弹 UAC：仅当 UAC 关闭，
// 或策略为“提权不提示”(ConsentPromptBehaviorAdmin=0) 时成立。
func canSilentElevate() bool {
	const ps = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	if v, ok := regDWORD(ps, "EnableLUA"); ok && v == 0 {
		return true
	}
	if v, ok := regDWORD(ps, "ConsentPromptBehaviorAdmin"); ok && v == 0 {
		return true
	}
	return false
}

func buildParams(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\"") {
			a = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

func runasSelf(args string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	var par uintptr
	if strings.TrimSpace(args) != "" {
		p, _ := syscall.UTF16PtrFromString(args)
		par = uintptr(unsafe.Pointer(p))
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), par, 0, 1)
	return r > 32
}

func hiddenAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}

// ---------- agent ----------

type upload struct {
	f    uploadFile
	p    string
	pw   *io.PipeWriter // tarput 流式解包用
	pr   *io.PipeReader // tarput 读端，失败/断线/闲置时关闭以终止解包协程
	done chan error
	h    hash.Hash // tarput 线上字节 sha256

	// mu 保护以下上传状态（handleChunk/handleFend 与回收协程并发访问）。
	mu         sync.Mutex
	total      int64  // 已写入暂存的字节数（续传时含已保留前缀）；tarput 为线字节数
	stage      string // 同目录唯一暂存文件（普通上传）或隔离暂存目录（tarput）
	expected   string // 期望的最终整文件/整 tar 线字节 sha256（空=对端未提供）
	expectSize int64
	expectSet  bool
	baseline   wa.FileSnapshot // put 开始时由共享 FileCommit 捕获的目标基线（含摘要）；提交时比较
	lastActive time.Time
	closed     bool
	failed     bool
}

type agent struct {
	managed   *managedSession
	gets      map[string]*getRun
	conn      *websocket.Conn
	mu        sync.Mutex
	consoles  map[string]*winConsole
	shells    map[string]*exec.Cmd
	shellIn   map[string]io.WriteCloser
	execs     map[string]*exec.Cmd
	uploads   map[string]*upload
	jobs      map[string]*job
	id        string
	host      string
	stunAddr  string
	readOnly  bool
	noShell   bool
	p2p       map[string]*p2pSess
	committer *wa.FileCommitter // 唯一 FileCommit 实例（普通文件暂存/校验/提交/清理）；测试注入 FileCommitOps
	hiQ       chan []byte
	loQ       chan []byte
	wDone     chan struct{}
}

func (a *agent) stunServer() string {
	return a.stunAddr
}

// send 只入队不做 socket I/O：控制/信令帧走高优先级队列 hiQ，
// 只有大体积 fchunk 走低优先级队列 loQ（队列满则给调用方背压）。
// 写协程永远先排空 hiQ 再写 loQ，大文件传输期间 ping/exec/p2p 信令不会被饿住。
// send 返回是否成功入队；连接/写协程已结束时返回 false，供文件发送/接收路径及时终止。
func (a *agent) send(m *wa.Msg) bool {
	b := wa.EncodeMsg(m)
	a.mu.Lock()
	conn, hi, lo, wd := a.conn, a.hiQ, a.loQ, a.wDone
	a.mu.Unlock()
	if conn == nil || wd == nil {
		return false
	}
	// 写协程已结束（连接断开）：不再入队，让文件发送/接收路径及时终止。
	select {
	case <-wd:
		return false
	default:
	}
	// 文件流（fbegin/fchunk/fend）与 vframe/pfdata 大数据走同一个 FIFO 低优先级队列，
	// 否则 fend 走 hiQ 会插队到 fchunk 前面导致接收方校验失败；其余控制信令走 hiQ。
	q := hi
	if m.T == "fbegin" || m.T == "fchunk" || m.T == "fend" || m.T == "vframe" || m.T == "pfdata" {
		q = lo
	}
	select {
	case q <- b:
		return true
	case <-wd:
		return false
	}
}

func runWriter(c *websocket.Conn, hi, lo chan []byte, done chan struct{}) {
	write := func(b []byte) bool {
		_ = c.SetWriteDeadline(time.Now().Add(20 * time.Second))
		return c.WriteMessage(websocket.BinaryMessage, b) == nil
	}
	for {
		// 优先排空高优先级队列
		for {
			select {
			case b := <-hi:
				if !write(b) {
					_ = c.Close()
					return
				}
			default:
				goto hiDrained
			}
		}
	hiDrained:
		select {
		case <-done:
			return
		case b := <-hi:
			if !write(b) {
				_ = c.Close()
				return
			}
		case b := <-lo:
			// 写 lo 前再瞄一眼 hi，减少控制帧延迟
			select {
			case hb := <-hi:
				if !write(hb) {
					_ = c.Close()
					return
				}
			default:
			}
			if !write(b) {
				_ = c.Close()
				return
			}
		}
	}
}

func (a *agent) doElevate(id string) {
	st := tokenState()
	if st.Elevated {
		a.send(&wa.Msg{T: "msg", ID: id, Msg: "already elevated"})
		return
	}
	params := buildParams(os.Args[1:])
	if st.AdminGroup && canSilentElevate() {
		if runasSelf(params) {
			a.send(&wa.Msg{T: "msg", ID: id, Msg: "elevating"})
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}
	}
	if runasSelf(params) {
		a.send(&wa.Msg{T: "msg", ID: id, Msg: "uac prompt accepted; restarting elevated"})
		time.Sleep(400 * time.Millisecond)
		os.Exit(0)
	}
	a.send(&wa.Msg{T: "msg", ID: id, Msg: "elevation declined or unavailable"})
}

func logAgentPanic(where string, r any) {
	defer func() { _ = recover() }()
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "lykod_panic.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "\n=== %s %s panic: %v ===\n%s\n", time.Now().Format(time.RFC3339), where, r, string(debug.Stack()))
}

func safeAgentGo(where string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logAgentPanic(where, r)
			}
		}()
		fn()
	}()
}

// isMutating 采用 fail-closed 只读白名单：未列入 common.ReadOnlyAllowed 的消息
// （含未知类型、pf/vnc/pfdata/pfend、clip 写入、p2p 上传等）一律视为变更操作。
func (a *agent) isMutating(m *wa.Msg) bool {
	return !wa.ReadOnlyAllowed(m)
}

func (a *agent) blocksShell(m *wa.Msg) bool {
	return a.noShell && (m.T == "shell_start" || m.T == "sin")
}

func (a *agent) handle(m *wa.Msg) {
	defer func() {
		if r := recover(); r != nil {
			logAgentPanic("handle:"+m.T, r)
		}
	}()
	if a.readOnly && a.isMutating(m) {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "agent is running in read-only mode"})
		if a.managed != nil && (m.T == "exec" || m.T == "exec_async") {
			a.send(&wa.Msg{T: wa.RegistryDone, ID: m.ID, Job: m.Job, OK: true})
		}
		return
	}
	if a.blocksShell(m) {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "interactive shell is disabled on this agent (-no-shell / allowShell=false)"})
		return
	}
	if a.managed != nil && a.managed.handle(a, m) {
		return
	}
	switch m.T {
	// 进程
	case "exec":
		a.doExec(m.ID, m.Cmd)
	case "kill":
		a.killExec(m.ID)
	case "exec_async":
		a.doExecAsync(m)
	case "jobs":
		a.sendJobs(m.ID)
	case "job_poll":
		a.doJobPoll(m)
	case "job_kill":
		a.doJobKill(m)
	// 交互式 shell
	case "shell_start":
		switch m.State {
		case "pty":
			a.startConsole(m.ID, m.D)
		case "":
			a.startShell(m.ID)
		default:
			a.sendErr(m.ID, "unknown terminal mode")
		}
	case "sin":
		if a.consoleInput(m) {
			return
		}
		a.mu.Lock()
		w := a.shellIn[m.ID]
		a.mu.Unlock()
		if w != nil {
			line := m.D
			if !strings.HasSuffix(line, "\n") {
				line += "\r\n"
			}
			_, _ = io.WriteString(w, line)
		}
	case "shell_stop":
		if !a.stopConsole(m.ID) {
			a.stopShell(m.ID)
		}
	// 文件
	case "get":
		a.doGet(m)
	case wa.GetCancel:
		a.cancelGet(m.ID)
	case "put":
		a.handlePut(m)
	case "tar":
		a.doTarGet(m)
	case "tarput":
		a.handleTarPut(m)
	case "fchunk":
		a.handleChunk(m.ID, m.D)
	case "fend":
		a.handleFend(m)
	case "chtimes":
		a.doChtimes(m)
	case "p2p":
		a.handleP2P(m)
	case "ls":
		go a.doLs(m)
	case "stat":
		go a.doStat(m)
	// 更新
	case "update_stage":
		a.doUpdateStage(m)
	case "update_apply":
		a.doUpdateApply(m)
	// 诊断
	case "sysinfo":
		a.doSysInfo(m.ID)
	case "screenshot":
		a.doScreenshot(m.ID)
	case "clip":
		a.doClip(m)
	case "vnc":
		a.handleVnc(m)
	case "vin":
		a.handleVin(m)
	case "pf", "pfend":
		a.handlePf(m)
	case "pfdata":
		a.handlePfData(m)
	// 其它
	case "elevate":
		a.doElevate(m.ID)
	case "bye":
		a.send(&wa.Msg{T: "msg", ID: m.ID, Msg: "ok"})
		time.Sleep(200 * time.Millisecond)
		onAgentShutdown()
		os.Exit(0)
	case "ping":
		reply := &wa.Msg{T: "pong", ID: m.ID}
		if m.State == wa.P2PRelayOnlyProbe {
			reply.State = wa.P2PRelayOnlyCapability
		}
		a.send(reply)
	case "hello_ack":
		if m.Agent == "" && m.OK && m.ID == a.id && m.State == wa.RegistryWork {
			a.managed = newManagedSession()
		}
		// 服务端分配的最终 ID：正常情况下就是自己报的 id；若该 id 已被另一份实例占用，
		// 会被改名为 <id>-2 / <id>-3 …，这里记下来，重连时沿用。
		if m.ID != "" {
			a.id = m.ID
		}
	}
}

// ---------- 连接 ----------

func makeHeader(user, pass, tokKey, role string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	if tokKey != "" {
		h.Set("X-CT-Token", wa.MakeToken(tokKey))
	}
	h.Set("X-CT-Role", role)
	return h
}

// dialWS 逐个尝试入口：每个 URL 先直连各 IP（SNI 仍是 URL 中的域名，证书按域名校验），再走域名。
// 每次尝试都用新的令牌（nonce 一次性，不能复用）。默认校验服务端证书（系统根证书或 caFile）。
func dialWS(urls, ips []string, user, pass, tokKey, caFile string, insecure bool) (*websocket.Conn, error) {
	for _, u := range urls {
		if err := wa.ValidateHubURL(u, insecure); err != nil {
			return nil, err
		}
	}
	tlsCfg, terr := wa.ClientTLSConfig(caFile, insecure)
	if terr != nil {
		return nil, terr
	}
	if insecure {
		log.Printf("WARNING: hub certificate verification disabled (-insecure / LYKOD_INSECURE)")
	}
	hdr := makeHeader(user, pass, tokKey, "agent")

	mk := func(ip string) *websocket.Dialer {
		d := &websocket.Dialer{
			HandshakeTimeout: 12 * time.Second,
			TLSClientConfig:  tlsCfg,
		}
		if ip != "" {
			d.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = "443"
				}
				nd := &net.Dialer{Timeout: 8 * time.Second}
				return nd.DialContext(ctx, network, net.JoinHostPort(ip, port))
			}
		}
		return d
	}

	var lastErr error
	for _, u := range urls {
		for _, ip := range ips {
			if c, _, err := mk(ip).Dial(u, hdr); err == nil {
				return c, nil
			} else {
				lastErr = err
			}
		}
		if c, _, err := mk("").Dial(u, hdr); err == nil {
			return c, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no endpoint")
	}
	return nil, lastErr
}

// startKeepalive 启动心跳：每 25s 发 ping，任何 pong 都会把读超时推到 75s 之后。
func startKeepalive(c *websocket.Conn) func() {
	_ = c.SetReadDeadline(time.Now().Add(75 * time.Second))
	c.SetPongHandler(func(string) error {
		return c.SetReadDeadline(time.Now().Add(75 * time.Second))
	})
	// 大流量占满写锁时，Pong 发送超时属于瞬时拥塞，不能因此断开整条控制连接。
	c.SetPingHandler(func(appData string) error {
		_ = c.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second))
		return nil
	})
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				// Ping 失败不主动 Close：写锁被大消息短暂占用时 WriteControl 会超时，
				// 若对端真死，75s 读超时会负责断开并触发重连。
				_ = c.WriteControl(websocket.PingMessage, nil, time.Now().Add(8*time.Second))
			case <-done:
				return
			}
		}
	}()
	return func() { close(done) }
}

func (a *agent) run(urls []string, user, pass, tokKey, caFile string, insecure bool, ips []string) error {
	c, err := dialWS(urls, ips, user, pass, tokKey, caFile, insecure)
	if err != nil {
		return err
	}
	stop := startKeepalive(c)
	defer stop()
	hiQ := make(chan []byte, 512)
	loQ := make(chan []byte, 256)
	wDone := make(chan struct{})
	go runWriter(c, hiQ, loQ, wDone)
	startUploadJanitor(a)
	a.mu.Lock()
	a.conn = c
	a.hiQ, a.loQ, a.wDone = hiQ, loQ, wDone
	a.mu.Unlock()
	defer func() {
		close(wDone)
		a.mu.Lock()
		a.conn = nil
		a.gets = nil // old workers observe their captured wDone, never the next writer
		a.hiQ, a.loQ, a.wDone = nil, nil, nil
		execs := a.execs
		shells := a.shells
		consoles := a.consoles
		a.consoles = nil
		a.execs = map[string]*exec.Cmd{}
		a.shells = map[string]*exec.Cmd{}
		a.shellIn = map[string]io.WriteCloser{}
		// 注意：P2P UDP 会话（a.p2p）和后台 job 不随 WSS 控制连接断开而销毁！
		// P2P 数据面走独立 UDP 直连/UDP 中继，WSS 重连后信令 done/file 仍可通过新连接收发，
		// 由 agent 侧 75s 空闲 janitor 负责回收闲置 P2P 通道。
		a.mu.Unlock()
		// 断线后关闭全部上传句柄/解包管道并删除暂存文件，避免句柄、临时文件与协程残留。
		if a.managed != nil {
			a.managed.shutdown()
			a.managed = nil
		}
		a.cleanupUploadsOnDisconnect()
		for _, p := range consoles {
			p.stop()
		}
		for _, p := range consoles {
			<-p.done
		}
		// 断线后清掉残留的子进程树与 vnc 会话/端口转发，避免孤儿进程与残留监听堆积。
		// killTree（taskkill /F /T /PID）会连同子进程一起清理；只杀直接进程会留下
		// 继续占用 stdout/stderr 管道的孙进程，导致 exec/shell 的读取协程与等待协程泄漏。
		for _, c := range execs {
			_ = killTree(c)
		}
		for _, c := range shells {
			_ = killTree(c)
		}
		vncStopCurrent()
		pf.closeAll()
	}()
	st := tokenState()
	a.send(&wa.Msg{
		T: "hello", Msg: wa.RegistryWork, State: wa.GetCancelCapability, ID: a.id, Host: a.host, User: os.Getenv("USERNAME"), Arch: "amd64", Ver: a.terminalVersion(),
		OK: st.Elevated, Integrity: st.Integrity, AdminGroup: st.AdminGroup, ElevType: st.ElevType,
	})
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(75 * time.Second))
		if m, derr := wa.DecodeMsg(data); derr == nil {
			a.handle(m)
		}
	}
}

func csv(s string) []string {
	out := make([]string, 0, 2)
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	onAgentInit()
	cfgPath := flag.String("config", "", "path to lykod.json config file")
	urlFlag := flag.String("url", "", "hub WebSocket URL(s), comma-separated")
	ipFlag := flag.String("ip", "", "optional direct IP(s) for TLS SNI dial, comma-separated")
	user := flag.String("user", "", "optional HTTP Basic auth user")
	pass := flag.String("pass", "", "optional HTTP Basic auth password")
	tok := flag.String("tok", "", "hex HMAC authentication key")
	stunFlag := flag.String("stun", "", "STUN/UDP relay address host:port (default: hub host:3478)")
	readOnlyFlag := flag.Bool("read-only", false, "enforce read-only mode (refuse exec/shell/put/update/elevate)")
	noShell := flag.Bool("no-shell", false, "disable interactive raw shell (refuse shell_start/sin) without affecting exec")
	elevFlag := flag.Bool("elevate", false, "prompt UAC to run elevated")
	flag.Bool("no-elevate", false, "deprecated no-op (elevation is opt-in)")
	ttl := flag.Duration("ttl", 0, "optional auto-exit duration")
	idFlag := flag.String("id", "", "agent ID (default: hostname)")
	caCert := flag.String("ca-cert", "", "PEM file with hub certificate / private CA (default: system roots)")
	insecure := flag.Bool("insecure", false, "explicitly skip hub certificate verification and allow plaintext ws:// (debug only)")
	flag.Parse()
	insecureCLISet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "insecure" {
			insecureCLISet = true
		}
	})

	cfg, err := loadCfg(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if cfg != nil {
		if *urlFlag == "" {
			*urlFlag = strings.Join(cfg.URL, ",")
		}
		if *ipFlag == "" {
			*ipFlag = strings.Join(cfg.IP, ",")
		}
		if *user == "" {
			*user = cfg.User
		}
		if *pass == "" {
			*pass = cfg.Pass
		}
		if *tok == "" {
			*tok = cfg.Tok
		}
		if *idFlag == "" {
			*idFlag = cfg.ID
		}
		if *stunFlag == "" {
			*stunFlag = cfg.STUN
		}
		if !*readOnlyFlag && cfg.ReadOnly {
			*readOnlyFlag = true
		}
		if *caCert == "" {
			*caCert = cfg.CACert
		}
		if !insecureCLISet && cfg.Insecure {
			*insecure = true
		}
	}

	maybeAutoElevate(*elevFlag)
	allowShell := resolveAllowShell(cfg, *noShell)

	urls := csv(*urlFlag)
	ips := csv(*ipFlag)
	if len(urls) == 0 {
		log.Fatal("no hub URL configured (use -url, LYKOD_URL, or lykod.json)")
	}

	host, _ := os.Hostname()
	if *idFlag == "" {
		*idFlag = host
	}
	a := &agent{
		shells:    map[string]*exec.Cmd{},
		shellIn:   map[string]io.WriteCloser{},
		execs:     map[string]*exec.Cmd{},
		uploads:   map[string]*upload{},
		jobs:      map[string]*job{},
		committer: newNodeFileCommitter(),
		id:        *idFlag,
		host:      host,
		stunAddr:  deriveSTUNAddr(*stunFlag, ips, urls),
		readOnly:  *readOnlyFlag,
		noShell:   !allowShell,
	}

	if *ttl > 0 {
		time.AfterFunc(*ttl, func() {
			onAgentShutdown()
			os.Exit(0)
		})
	}

	if a.readOnly {
		log.Printf("lykod starting id=%s (read-only mode)", a.id)
	} else if a.noShell {
		log.Printf("lykod starting id=%s (interactive shell disabled)", a.id)
	}
	backoff := 3 * time.Second
	for {
		connectedAt := time.Now()
		err := a.run(urls, *user, *pass, *tok, *caCert, *insecure, ips)
		if err != nil {
			log.Printf("conn: %v (retry %s)", err, backoff)
		}
		// 连接稳定超过 30s 后失联，说明是偶发断网，退避重新从 3s 起算
		if time.Since(connectedAt) > 30*time.Second {
			backoff = 3 * time.Second
		}
		// 退避加 ±25% 抖动，避免固定节奏重连特征
		jb := float64(backoff) * (0.75 + float64(time.Now().UnixNano()%500)/1000.0)
		time.Sleep(time.Duration(jb))
		if backoff < 30*time.Second {
			backoff += 3 * time.Second
		}
	}
}
