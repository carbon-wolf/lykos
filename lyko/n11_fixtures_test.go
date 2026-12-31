package main

import (
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// N1.1 B0 测试夹具（只存在于 *_test.go，不新增/不修改生产代码与生产钩子）。
//
// 目标：给 B2（写预算/投递事实）、B3（订阅生命周期）、B5（回执脚本/精确帧数）、
// B7（替换/删除失败与计数）、B8（删除屏障）提供可按测试实例控制、用屏障而非
// sleep 猜顺序的夹具。独立使用这些夹具的测试必须通过 n11* 类型；对现有生产包级
// 钩子的替换由 n11DiskHookMu 串行化，因此不要把这些测试标记为 t.Parallel，也不要
// 在持有该夹具时再直接改写同一批包级钩子。

// ---------- 1. 可控阻塞写（真正的 *websocket.Conn，底层 net.Conn 在 Write 处设闸） ----------

// n11GateConn 包装真实 TCP 连接：Armed 后下一次 Write 在写出任何字节之前阻塞，
// 直到 Release（放行）或 ReleaseWithError（返回错误，模拟写超时/写失败）。
// SetWriteDeadline 只记录不施加真实超时，保证闸门测试不依赖真实时钟/调度。
type n11GateConn struct {
	net.Conn

	mu            sync.Mutex
	blocked       bool
	entered       chan struct{}
	enteredClosed bool
	wait          chan struct{}
	failErr       error
	writes        int
	lastDeadline  time.Time
	closedOnce    sync.Once
	closedCh      chan struct{}
}

func newN11GateConn(conn net.Conn) *n11GateConn {
	return &n11GateConn{Conn: conn, closedCh: make(chan struct{})}
}

// ArmBlock 让下一次进入底层 Write 的写入在写出字节前阻塞。
func (g *n11GateConn) ArmBlock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.blocked = true
	g.entered = make(chan struct{})
	g.enteredClosed = false
	g.wait = make(chan struct{})
	g.failErr = nil
}

// WaitBlocked 是屏障：等到某次写入确实阻塞在闸门内（失败超时只用于报告测试卡死）。
func (g *n11GateConn) WaitBlocked(t *testing.T, what string) {
	t.Helper()
	g.mu.Lock()
	ch := g.entered
	g.mu.Unlock()
	if ch == nil {
		t.Fatalf("n11 gate: %s: Write was already blocked before ArmBlock", what)
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("n11 gate: %s: no Write entered the gate", what)
	}
}

// Release 放行当前被阻塞的写入（之后新写入正常直通）。
func (g *n11GateConn) Release() { g.releaseWith(nil) }

// ReleaseWithError 放行阻塞的写入但让它返回 err：WriteMessage 会失败并永久污染
// 这条 gorilla 连接（与真实写失败/写超时契约一致），用于验证 writeUncertain。
func (g *n11GateConn) ReleaseWithError(err error) { g.releaseWith(err) }

func (g *n11GateConn) releaseWith(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.blocked {
		return
	}
	g.blocked = false
	g.failErr = err
	close(g.wait)
}

func (g *n11GateConn) Write(p []byte) (int, error) {
	g.mu.Lock()
	g.writes++
	if !g.blocked {
		g.mu.Unlock()
		return g.Conn.Write(p)
	}
	if !g.enteredClosed {
		close(g.entered)
		g.enteredClosed = true
	}
	wait := g.wait
	g.mu.Unlock()
	select {
	case <-wait:
	case <-g.closedCh:
		return 0, net.ErrClosed
	}
	g.mu.Lock()
	err := g.failErr
	g.failErr = nil
	g.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return g.Conn.Write(p)
}

// SetWriteDeadline 记录 gorilla 实际传入的写截止（gorilla 的 write 会用它调用
// 底层 net.Conn.SetWriteDeadline），但不施加真实超时；测试据此断言预算上限。
func (g *n11GateConn) SetWriteDeadline(t time.Time) error {
	g.mu.Lock()
	g.lastDeadline = t
	g.mu.Unlock()
	return nil
}

func (g *n11GateConn) Close() error {
	g.closedOnce.Do(func() { close(g.closedCh) })
	return g.Conn.Close()
}

func (g *n11GateConn) WriteCalls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.writes
}

func (g *n11GateConn) LastWriteDeadline() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastDeadline
}

// ---------- 2. 本地脚本化 hub（真实回环 WebSocket；回执由测试用 c.routeMsg 精确投递） ----------

// n11TestHub 提供控制端 ctl 实例、对端帧通道与按类型计数。读取循环只记录
// 控制端“实际写出的业务/只读帧”，计数在帧进入 Sent 前更新，可用于精确次数断言。
// 与生产一致，读取侧不自动启动 ctl 的读循环；回执/错误/迟到帧由测试调用 Route
// 明确注入，保证顺序与并发由测试屏障控制。
type n11TestHub struct {
	Ctl  *ctl
	Sent chan wa.Msg
	Gate *n11GateConn

	mu      sync.Mutex
	counts  map[string]int
	order   []string
	ln      net.Listener
	srv     *http.Server
	srvConn *websocket.Conn
	closed  bool
}

func newN11TestHub(t *testing.T) *n11TestHub {
	t.Helper()
	return n11NewTestHub(t, false)
}

// newN11GatedTestHub 同上，但底层连接是 n11GateConn，可 ArmBlock 阻塞真实写入。
func newN11GatedTestHub(t *testing.T) *n11TestHub {
	t.Helper()
	return n11NewTestHub(t, true)
}

func n11NewTestHub(t *testing.T, gated bool) *n11TestHub {
	t.Helper()
	h := &n11TestHub{Sent: make(chan wa.Msg, 1024), counts: map[string]int{}}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sc, uerr := up.Upgrade(w, r, nil)
		if uerr != nil {
			return
		}
		h.mu.Lock()
		h.srvConn = sc
		h.mu.Unlock()
		for {
			_, data, rerr := sc.ReadMessage()
			if rerr != nil {
				return
			}
			m, derr := wa.DecodeMsg(data)
			if derr != nil {
				continue
			}
			h.mu.Lock()
			h.counts[m.T]++
			h.order = append(h.order, m.T)
			h.mu.Unlock()
			h.Sent <- *m
		}
	})
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatalf("n11 hub listen: %v", lerr)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	h.ln, h.srv = ln, srv
	addr := ln.Addr().String()

	var cc *websocket.Conn
	var dErr error
	if gated {
		raw, derr := net.Dial("tcp", addr)
		if derr != nil {
			_ = srv.Close()
			_ = ln.Close()
			t.Fatalf("n11 hub dial: %v", derr)
		}
		h.Gate = newN11GateConn(raw)
		u, _ := url.Parse("ws://" + addr + "/")
		cc, _, dErr = websocket.NewClient(h.Gate, u, nil, 4096, 4096)
	} else {
		cc, _, dErr = websocket.DefaultDialer.Dial("ws://"+addr+"/", nil)
	}
	if dErr != nil {
		_ = srv.Close()
		_ = ln.Close()
		t.Fatalf("n11 hub handshake: %v", dErr)
	}
	h.Ctl = &ctl{
		conn:   cc,
		msgCh:  make(chan wa.Msg, 64),
		agCh:   make(chan wa.Msg, 4),
		doneCh: make(chan struct{}),
		routes: map[string]*routeEnt{},
		tag:    "n11",
		paths:  map[string]string{},
		files:  map[string]*os.File{},
	}
	t.Cleanup(func() {
		_ = cc.Close()
		if h.Gate != nil {
			_ = h.Gate.Close()
		}
		h.mu.Lock()
		sc := h.srvConn
		h.closed = true
		h.mu.Unlock()
		if sc != nil {
			_ = sc.Close()
		}
		_ = srv.Close()
		_ = ln.Close()
	})
	return h
}

// Next 等待下一条由 ctl 实际写出的帧（5s 仅为卡死诊断上限，不是逻辑等待）。
func (h *n11TestHub) Next(t *testing.T, what string) wa.Msg {
	t.Helper()
	select {
	case m := <-h.Sent:
		return m
	case <-time.After(5 * time.Second):
		t.Fatalf("n11 hub: timed out waiting for %s", what)
		return wa.Msg{}
	}
}

// Route 把一条 hub→控制端消息按生产路径投递给 ctl.routeMsg（回执、err、迟到帧等）。
func (h *n11TestHub) Route(m wa.Msg) { h.Ctl.routeMsg(m) }

func (h *n11TestHub) Count(typ string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[typ]
}

func (h *n11TestHub) Total() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.order)
}

// AssertNoExtraFrames 用“哨兵帧”证明此前的业务帧已经全部被消费：再发一条 ctrl，
// 若在它之前还出现别的帧就失败。WebSocket 保序，不需要 sleep。
func (h *n11TestHub) AssertNoExtraFrames(t *testing.T) {
	t.Helper()
	if err := h.Ctl.send(&wa.Msg{T: "ctrl"}); err != nil {
		t.Fatalf("n11 hub send sentinel: %v", err)
	}
	for {
		m := h.Next(t, "ctrl sentinel")
		if m.T == "ctrl" {
			return
		}
		t.Fatalf("n11 hub: unexpected frame before sentinel: %+v", m)
	}
}

// Disconnect 模拟连接断开：关闭 doneCh，唤醒等待方；不会关闭 msgCh（避免仍可能
// 投递的 routeMsg 向已关闭通道发送）。重复调用安全。
func (h *n11TestHub) Disconnect() {
	select {
	case <-h.Ctl.doneCh:
	default:
		close(h.Ctl.doneCh)
	}
	if h.Gate != nil {
		_ = h.Gate.Close()
	} else if h.Ctl.conn != nil {
		_ = h.Ctl.conn.Close()
	}
}

// ---------- 3. 替换/删除失败与精确计数（复用现有包级磁盘钩子，串行化安装） ----------

// n11DiskHookMu 串行化所有使用 n11DiskFaults 的测试，避免并行用例改同一批全局
// 钩子。现有测试都没有 t.Parallel；不要把使用本夹具的测试改为并行。
var n11DiskHookMu sync.Mutex

// n11DiskFaultCfg 中 >0 的 FailAt 表示第 N 次调用（1 起）失败；0 表示不注入。
// WriteShortAt 表示第 N 次 Write 只写 len(b)-1 字节且不报错（违反 io.Writer 契约）。
type n11DiskFaultCfg struct {
	CreateFailAt       int
	WriteFailAt        int
	WriteShortAt       int
	SyncFailAt         int
	VerifyFailAt       int
	CloseFailAt        int
	RenameFailAt       int
	RemoveFailAt       int
	TarRenameFailAt    int
	TarRemoveAllFailAt int
	SyncRemoveFailAt   int
}

type n11DiskCalls struct {
	Create, Write, Sync, Verify, Close        int
	Rename, Remove, TarRename, TarRemoveAll   int
	SyncRemove                                int
	RenamePaths, RemovePaths, SyncRemovePaths []string
	Failed                                    []string
}

type n11DiskFaults struct {
	mu          sync.Mutex
	cfg         n11DiskFaultCfg
	calls       n11DiskCalls
	restore     func()
	restoreOnce sync.Once
}

// n11InstallDiskFaults 在现有钩子之上包一层计数/故障注入，t.Cleanup 恢复全部钩子。
// 覆盖：WSS 下载/解包(暂存创建/写/同步/校验/关闭/替换/清理)、tar 暂存替换与清理、
// 目录同步删除（syncRemoveFile）。未覆盖：lyko/p2p.go 与 cmd_files.go:p2pGetSegments
// 里直接调用的 os.Rename/os.Remove/os.CreateTemp（没有生产钩子，B7 接入共享提交后
// 再补；B0 不改生产代码）。
func n11InstallDiskFaults(t *testing.T, cfg n11DiskFaultCfg) *n11DiskFaults {
	t.Helper()
	n11DiskHookMu.Lock()

	oldCreate := wssCreateTemp
	oldWrite := wssWriteFile
	oldSync := wssSyncFile
	oldVerify := wssVerifyTempFile
	oldClose := wssCloseFile
	oldRename := wssRenameFile
	oldRemove := wssRemoveFile
	oldTarRename := tarRenameFile
	oldTarRemoveAll := tarRemoveAll
	oldSyncRemove := syncRemoveFile

	f := &n11DiskFaults{cfg: cfg}

	wssCreateTemp = func(dir, pattern string) (*os.File, error) {
		if f.hit(&f.calls.Create, cfg.CreateFailAt, "wssCreateTemp") {
			return nil, errors.New("n11: injected create failure")
		}
		return oldCreate(dir, pattern)
	}
	wssWriteFile = func(file *os.File, b []byte) (int, error) {
		n := f.hitN(&f.calls.Write)
		if cfg.WriteShortAt > 0 && n == cfg.WriteShortAt {
			if len(b) == 0 {
				return 0, nil
			}
			return file.Write(b[:len(b)-1])
		}
		if cfg.WriteFailAt > 0 && n == cfg.WriteFailAt {
			f.noteFailed("wssWriteFile")
			return 0, errors.New("n11: injected write failure")
		}
		return oldWrite(file, b)
	}
	wssSyncFile = func(file *os.File) error {
		if f.hit(&f.calls.Sync, cfg.SyncFailAt, "wssSyncFile") {
			return errors.New("n11: injected sync failure")
		}
		return oldSync(file)
	}
	wssVerifyTempFile = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
		if f.hit(&f.calls.Verify, cfg.VerifyFailAt, "wssVerifyTempFile") {
			return 0, "", errors.New("n11: injected verify failure")
		}
		return oldVerify(path, wantSize, wantSHA)
	}
	wssCloseFile = func(file *os.File) error {
		if f.hit(&f.calls.Close, cfg.CloseFailAt, "wssCloseFile") {
			_ = oldClose(file)
			return errors.New("n11: injected close failure")
		}
		return oldClose(file)
	}
	wssRenameFile = func(from, to string) error {
		if f.hitPath(&f.calls.Rename, cfg.RenameFailAt, "wssRenameFile", from+" -> "+to, &f.calls.RenamePaths) {
			return errors.New("n11: injected rename failure")
		}
		return oldRename(from, to)
	}
	wssRemoveFile = func(path string) error {
		if f.hitPath(&f.calls.Remove, cfg.RemoveFailAt, "wssRemoveFile", path, &f.calls.RemovePaths) {
			return errors.New("n11: injected remove failure")
		}
		return oldRemove(path)
	}
	tarRenameFile = func(from, to string) error {
		if f.hitPath(&f.calls.TarRename, cfg.TarRenameFailAt, "tarRenameFile", from+" -> "+to, &f.calls.RenamePaths) {
			return errors.New("n11: injected tar rename failure")
		}
		return oldTarRename(from, to)
	}
	tarRemoveAll = func(path string) error {
		if f.hitPath(&f.calls.TarRemoveAll, cfg.TarRemoveAllFailAt, "tarRemoveAll", path, &f.calls.RemovePaths) {
			return errors.New("n11: injected tar remove-all failure")
		}
		return oldTarRemoveAll(path)
	}
	syncRemoveFile = func(path string) error {
		if f.hitPath(&f.calls.SyncRemove, cfg.SyncRemoveFailAt, "syncRemoveFile", path, &f.calls.SyncRemovePaths) {
			return errors.New("n11: injected sync remove failure")
		}
		return oldSyncRemove(path)
	}

	f.restore = func() {
		wssCreateTemp = oldCreate
		wssWriteFile = oldWrite
		wssSyncFile = oldSync
		wssVerifyTempFile = oldVerify
		wssCloseFile = oldClose
		wssRenameFile = oldRename
		wssRemoveFile = oldRemove
		tarRenameFile = oldTarRename
		tarRemoveAll = oldTarRemoveAll
		syncRemoveFile = oldSyncRemove
		n11DiskHookMu.Unlock()
	}
	t.Cleanup(f.Restore)
	return f
}

// Restore 提前恢复钩子并释放 n11DiskHookMu（幂等；t.Cleanup 仍会调用）。
// 同一测试想在多组故障配置间切换时必须先调用它，否则下一次安装会等待互斥锁。
func (f *n11DiskFaults) Restore() {
	f.restoreOnce.Do(func() {
		if f.restore != nil {
			f.restore()
		}
	})
}

func (f *n11DiskFaults) hitN(counter *int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	*counter++
	return *counter
}

func (f *n11DiskFaults) noteFailed(what string) {
	f.mu.Lock()
	f.calls.Failed = append(f.calls.Failed, what)
	f.mu.Unlock()
}

func (f *n11DiskFaults) hit(counter *int, failAt int, what string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	*counter++
	if failAt > 0 && *counter == failAt {
		f.calls.Failed = append(f.calls.Failed, what)
		return true
	}
	return false
}

func (f *n11DiskFaults) hitPath(counter *int, failAt int, what, path string, paths *[]string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	*counter++
	*paths = append(*paths, path)
	if failAt > 0 && *counter == failAt {
		f.calls.Failed = append(f.calls.Failed, what)
		return true
	}
	return false
}

// Calls 返回调用计数与失败明细的快照（切片已复制）。
func (f *n11DiskFaults) Calls() n11DiskCalls {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	out.RenamePaths = append([]string(nil), f.calls.RenamePaths...)
	out.RemovePaths = append([]string(nil), f.calls.RemovePaths...)
	out.SyncRemovePaths = append([]string(nil), f.calls.SyncRemovePaths...)
	out.Failed = append([]string(nil), f.calls.Failed...)
	return out
}

// ---------- 4. 临时目录 / 合成凭据 ----------

type n11Workspace struct {
	Root   string
	Work   string
	Home   string
	Audit  string
	Hist   string
	Config string
	Env    []string
}

// n11NewWorkspace 生成与操作者真实 HOME/配置/审计隔离的临时工作区，并复用
// n1BaseEnv 清掉 LYKO_*/AGCTL_* 环境变量（合成凭据应由调用方通过 n11SyntheticKeyHex
// 或随机字节生成，不得使用真实密钥）。
func n11NewWorkspace(t *testing.T) *n11Workspace {
	t.Helper()
	root := t.TempDir()
	w := &n11Workspace{
		Root:   root,
		Work:   filepath.Join(root, "work"),
		Home:   filepath.Join(root, "home"),
		Audit:  filepath.Join(root, "audit.jsonl"),
		Hist:   filepath.Join(root, "history"),
		Config: filepath.Join(root, "config.json"),
	}
	for _, dir := range []string{w.Work, w.Home} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("n11 workspace mkdir %s: %v", dir, err)
		}
	}
	w.Env = n1BaseEnv(t, w.Home)
	return w
}

// n11SyntheticKeyHex 生成 32 字节合成凭据的 hex（64 字符）；seed 不同则内容不同，
// 但绝不是真实密钥。用于 keysfile / ctrl / agent 测试。
func n11SyntheticKeyHex(seed byte) string {
	var b [32]byte
	for i := range b {
		b[i] = byte(int(seed)*37 + i*7 + 11)
	}
	return hex.EncodeToString(b[:])
}

// ---------- 5. 并发屏障 ----------

// n11Rendezvous 让 n 个协程同时到达后再一起继续，替代 sleep 碰运气。
type n11Rendezvous struct {
	n          int
	mu         sync.Mutex
	arrived    int
	ready      chan struct{}
	readyOnce  sync.Once
	goCh       chan struct{}
	releaseOne sync.Once
}

func newN11Rendezvous(n int) *n11Rendezvous {
	if n < 1 {
		n = 1
	}
	return &n11Rendezvous{n: n, ready: make(chan struct{}), goCh: make(chan struct{})}
}

// Wait 由每个参与协程调用：报到后阻塞到 Release。
func (r *n11Rendezvous) Wait() {
	r.mu.Lock()
	r.arrived++
	if r.arrived == r.n {
		r.readyOnce.Do(func() { close(r.ready) })
	}
	r.mu.Unlock()
	<-r.goCh
}

// WaitReady 由测试主协程调用：阻塞到 n 个参与者全部报到。
func (r *n11Rendezvous) WaitReady(t *testing.T) {
	t.Helper()
	select {
	case <-r.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("n11 rendezvous: timed out waiting for all participants")
	}
}

func (r *n11Rendezvous) Release() {
	r.releaseOne.Do(func() { close(r.goCh) })
}

// ---------- 夹具自检（只验证夹具工作方式，不预设 B2–B8 的最终业务语义） ----------

// TestN11FixtureBlockingWriteFacts 验证：可控阻塞写能让真实 WriteMessage 停在任何
// 字节写出之前；放行后投递事实为 sent 且帧按序到达；写失败返回 uncertain 且对端
// 没有收到该帧；writeTracked 传入的写截止不超过剩余预算。
func TestN11FixtureBlockingWriteFacts(t *testing.T) {
	h := newN11GatedTestHub(t)

	h.Gate.ArmBlock()
	type res struct {
		d   writeDelivery
		err error
	}
	done := make(chan res, 1)
	start := time.Now()
	go func() {
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(10*time.Second), &wa.Msg{T: "put", ID: "bw-1", Agent: "agent-1"})
		done <- res{d, err}
	}()
	h.Gate.WaitBlocked(t, "writeTracked put")
	if n := h.Total(); n != 0 {
		t.Fatalf("hub received %d frames while write was blocked", n)
	}
	if n := h.Gate.WriteCalls(); n == 0 {
		t.Fatal("gate did not observe any Write call")
	}
	if dl := h.Gate.LastWriteDeadline(); dl.IsZero() || dl.Before(time.Now().Add(5*time.Second)) {
		t.Fatalf("write deadline %v does not reflect the remaining 10s budget (started %v)", dl, start)
	}
	h.Gate.Release()
	got := <-done
	if got.err != nil || got.d != writeSent {
		t.Fatalf("blocked write after release: delivery=%s err=%v, want sent", got.d, got.err)
	}
	m := h.Next(t, "put frame")
	if m.T != "put" || m.ID != "bw-1" || m.Agent != "agent-1" {
		t.Fatalf("delivered frame = %+v", m)
	}
	h.AssertNoExtraFrames(t)

	// 写失败（写超时/写错误）必须报告 uncertain，且没有帧到达对端。
	h.Gate.ArmBlock()
	go func() {
		d, err := h.Ctl.writeTracked(h.Ctl.deadlineBudget(10*time.Second), &wa.Msg{T: "put", ID: "bw-2", Agent: "agent-1"})
		done <- res{d, err}
	}()
	h.Gate.WaitBlocked(t, "writeTracked put #2")
	h.Gate.ReleaseWithError(os.ErrDeadlineExceeded)
	got = <-done
	if got.d != writeUncertain || got.err == nil {
		t.Fatalf("failed write: delivery=%s err=%v, want uncertain + error", got.d, got.err)
	}
	if n := h.Count("put"); n != 1 {
		t.Fatalf("failed write reached the hub: put frames=%d, want 1 (only the earlier successful frame)", n)
	}
}

// TestN11FixtureDiskFaultCounts 验证替换失败注入、精确计数、旧文件保留与临时清理，
// 以及 syncRemoveFile 的逐次失败注入（B8 删除屏障将复用同一夹具）。
func TestN11FixtureDiskFaultCounts(t *testing.T) {
	// 1) WSS 下载成功：rename 恰好 1 次，remove 0 次。
	dir := t.TempDir()
	local := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(local, []byte("old-good"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(local, 0o644); err != nil {
		t.Fatal(err)
	}
	msgs := []wa.Msg{n1Begin(4, 0), n1Chunk("abcd", 0, 4), n1End(4, n1SHA("abcd"))}
	faults := n11InstallDiskFaults(t, n11DiskFaultCfg{})
	if _, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...); err != nil || code != exitOK {
		t.Fatalf("download with counting hooks: err=%v code=%d", err, code)
	}
	if got := faults.Calls(); got.Rename != 1 || got.Remove != 0 || len(got.Failed) != 0 {
		t.Fatalf("success path calls = %+v, want rename=1 remove=0 no failures", got)
	}
	n1MustContent(t, local, "abcd")
	faults.Restore()

	// 2) 替换失败：第 1 次 rename 失败，旧文件保留，清理仍调用 1 次 remove。
	if err := os.WriteFile(local, []byte("old-good"), 0o644); err != nil {
		t.Fatal(err)
	}
	faults2 := n11InstallDiskFaults(t, n11DiskFaultCfg{RenameFailAt: 1})
	_, err, code := n1RunDl(t, local, 0, nil, 2*time.Second, nil, msgs...)
	if err == nil || code == exitOK {
		t.Fatal("injected rename failure must fail the download")
	}
	if got := faults2.Calls(); got.Rename != 1 || got.Remove != 1 || len(got.Failed) != 1 || got.Failed[0] != "wssRenameFile" {
		t.Fatalf("rename-failure calls = %+v, want rename=1 remove=1 failed=[wssRenameFile]", got)
	}
	n1MustContent(t, local, "old-good")
	if names := n1DirNames(t, dir); len(names) != 1 {
		t.Fatalf("leftover temp after rename failure: %v", names)
	}
	faults2.Restore()

	// 3) 删除失败注入 + 精确次数：首次失败文件仍在，第二次调用成功删除。
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	faults3 := n11InstallDiskFaults(t, n11DiskFaultCfg{SyncRemoveFailAt: 1})
	if err := syncRemoveFile(victim); err == nil {
		t.Fatal("first syncRemoveFile should be injected to fail")
	}
	if got := faults3.Calls(); got.SyncRemove != 1 || len(got.SyncRemovePaths) != 1 || got.SyncRemovePaths[0] != victim {
		t.Fatalf("sync remove calls = %+v", got)
	}
	if _, serr := os.Stat(victim); serr != nil {
		t.Fatalf("victim disappeared after injected remove failure: %v", serr)
	}
	if err := syncRemoveFile(victim); err != nil {
		t.Fatalf("second syncRemoveFile should succeed, got %v", err)
	}
	if got := faults3.Calls(); got.SyncRemove != 2 {
		t.Fatalf("sync remove calls after retry = %d, want 2", got.SyncRemove)
	}
	if _, serr := os.Stat(victim); !os.IsNotExist(serr) {
		t.Fatalf("victim still exists after successful remove: %v", serr)
	}
}

// TestN11FixtureWorkspaceAndBarrier 验证隔离工作区/合成凭据/并发屏障本身可用。
func TestN11FixtureWorkspaceAndBarrier(t *testing.T) {
	w := n11NewWorkspace(t)
	if fi, err := os.Stat(w.Work); err != nil || !fi.IsDir() {
		t.Fatalf("workspace work dir missing: %v", err)
	}
	keyA, keyB := n11SyntheticKeyHex(1), n11SyntheticKeyHex(2)
	if len(keyA) != 64 || len(keyB) != 64 || keyA == keyB {
		t.Fatalf("synthetic keys invalid/distinct failed: lenA=%d lenB=%d equal=%v", len(keyA), len(keyB), keyA == keyB)
	}
	if !containsEnv(w.Env, "HOME="+w.Home) || !containsEnv(w.Env, "USERPROFILE="+w.Home) {
		t.Fatalf("workspace env not isolated to home %q", w.Home)
	}

	r := newN11Rendezvous(3)
	var wg sync.WaitGroup
	var arrived int
	var mu sync.Mutex
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Wait()
			mu.Lock()
			arrived++
			mu.Unlock()
		}()
	}
	r.WaitReady(t)
	if got := func() int { mu.Lock(); defer mu.Unlock(); return arrived }(); got != 0 {
		t.Fatalf("participants advanced before Release: %d", got)
	}
	r.Release()
	wg.Wait()
	if got := func() int { mu.Lock(); defer mu.Unlock(); return arrived }(); got != 3 {
		t.Fatalf("participants after Release = %d, want 3", got)
	}
}

func containsEnv(env []string, want string) bool {
	for _, kv := range env {
		if kv == want {
			return true
		}
	}
	return false
}
