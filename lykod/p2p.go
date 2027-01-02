package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

type relayReq struct {
	addr   string
	room   []byte
	ticket string
}

// p2pReq 是经 UDP 直连/中继通道执行的一次文件操作参数。
type p2pReq struct {
	op     string // get | put
	path   string
	offset int64
	size   int64 // get：请求的字节数（0=从 offset 到文件尾）；put 不使用
	sha    string
	gzip   bool
}

func reqFromMsg(m *wa.Msg) p2pReq {
	gz, _ := wa.ParseP2PInitState(m.State)
	return p2pReq{op: m.Msg, path: m.Path, offset: m.Offset, size: m.Size, sha: m.SHA256, gzip: m.Gzip || gz}
}

// nodeP2P is the narrow transport seam used by the node's P2P session code.
// Production uses *wa.P2P; tests inject a scripted transport to prove that a
// relay-only session never collects candidates or probes direct paths.
type nodeP2P interface {
	HandshakeStep([]byte) ([]byte, error)
	ConfirmHandshake([]byte) error
	Cands(string) []wa.P2PCand
	Punch([]wa.P2PCand, time.Duration) (*net.UDPAddr, error)
	CancelPunch()
	SetupRelay(string, []byte, byte, string) error
	JoinRelay(time.Duration) error
	SendFileRange(*os.File, int64, int64, func(int64)) error
	RecvStreamTo(io.WriterAt, int64, func(int64)) (int64, error)
	Close()
}

// newP2PTransport is the underlying constructor seam. Tests replace it to
// observe the exact arguments that would reach wa.NewP2P. A relay-only session
// must not pass a STUN server: on Windows newP2PUDPConn probes STUN on every
// physical interface whenever one is supplied.
var newP2PTransport = func(isClient, relayOnly bool, stunServer string) (nodeP2P, error) {
	if relayOnly {
		return wa.NewP2PRelayOnly(isClient)
	}
	return wa.NewP2P(isClient, stunServer)
}

var newNodeP2P = func(relayOnly bool, stunServer string) (nodeP2P, error) {
	if relayOnly {
		// Never hand a STUN endpoint to a relay-only constructor: on Windows
		// newP2PUDPConn probes every physical interface when one is supplied.
		stunServer = ""
	}
	return newP2PTransport(false, relayOnly, stunServer)
}

type p2pSess struct {
	p         nodeP2P
	relayOnly bool // init carried the relay-only marker: no candidates/direct probing
	cands     chan []wa.P2PCand
	relayCh   chan relayReq
	opMu      sync.Mutex // 同一 UDP 通道上的文件流串行执行；不同通道之间完全并行
	lastUse   int64      // 最近一次使用时间的 UnixNano（原子读写）
}

func (s *p2pSess) touch() {
	atomic.StoreInt64(&s.lastUse, time.Now().UnixNano())
}

func (s *p2pSess) idleFor(d time.Duration) bool {
	return time.Since(time.Unix(0, atomic.LoadInt64(&s.lastUse))) > d
}

func p2pSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (a *agent) p2pFailMsgSess(id string, s *p2pSess, msg string) {
	a.mu.Lock()
	cur := a.p2p[id]
	a.mu.Unlock()
	if cur != s {
		return
	}
	a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "err", Msg: msg})
}

func (a *agent) p2pFailSess(id string, s *p2pSess, code string) {
	a.mu.Lock()
	cur := a.p2p[id]
	a.mu.Unlock()
	if cur != s {
		return // 会话已停止或被替换：不报陈旧错误
	}
	a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "err", Msg: code})
}

func (a *agent) removeSession(id string, s *p2pSess) {
	a.mu.Lock()
	if a.p2p[id] == s {
		delete(a.p2p, id)
	}
	a.mu.Unlock()
	s.p.CancelPunch()
	s.p.Close()
}

var p2pJanitorOnce sync.Once

func startP2PJanitor(a *agent) {
	p2pJanitorOnce.Do(func() {
		go func() {
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for range t.C {
				type kv struct {
					id string
					s  *p2pSess
				}
				var victims []kv
				a.mu.Lock()
				for id, s := range a.p2p {
					if s.idleFor(75 * time.Second) {
						delete(a.p2p, id)
						victims = append(victims, kv{id, s})
					}
				}
				a.mu.Unlock()
				for _, v := range victims {
					v.s.p.CancelPunch()
					v.s.p.Close()
				}
			}
		}()
	})
}

func (a *agent) handleP2P(m *wa.Msg) {
	switch m.Cmd {
	case "diag":
		go func(id string, d, e string) {
			p, err := wa.NewP2P(false, a.stunServer())
			if err != nil {
				return
			}
			defer p.Close()
			msg2, herr := p.HandshakeStep([]byte(d))
			if herr != nil {
				return
			}
			cands := p.Cands(a.stunServer())
			stun2, stun2err := wa.StunAddr(p.UDPSocket(), "stun.miwifi.com:3478", 2*time.Second)
			a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "ack", D: string(msg2)})
			a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "diag_cand", D: string(wa.EncodeCands(cands))})
			peerCands := wa.DecodeCands([]byte(e))
			_, perr := p.Punch(peerCands, 5*time.Second)
			rx, valid, src := p.DiagStats()
			summary := fmt.Sprintf("cands=%v stun2=%s(%v) peerCands=%v rx=%d valid=%d src=%v peer=%s err=%v",
				cands, stun2, stun2err, peerCands, rx, valid, src, p.PeerAddr(), perr)
			a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "diag", D: summary})
		}(m.ID, m.D, m.E)
		return
	case "init":
		// 只做轻量注册与密钥派生，立刻回主循环；慢速 STUN 候选收集放到后台 p2pRun 里做。
		// 仅中继会话连构造 socket 时都不带 STUN，避免 Windows 构造阶段的外联探测。
		_, relayOnly := wa.ParseP2PInitState(m.State)
		p, err := newNodeP2P(relayOnly, a.stunServer())
		if err != nil {
			a.send(&wa.Msg{T: "p2p", ID: m.ID, Cmd: "err", Msg: "newp2p"})
			return
		}
		msg2, herr := p.HandshakeStep([]byte(m.D))
		if herr != nil {
			p.Close()
			a.send(&wa.Msg{T: "p2p", ID: m.ID, Cmd: "err", Msg: "handshake"})
			return
		}
		s := &p2pSess{p: p, relayOnly: relayOnly, cands: make(chan []wa.P2PCand, 1), relayCh: make(chan relayReq, 2)}
		s.touch()
		a.mu.Lock()
		if a.p2p == nil {
			a.p2p = map[string]*p2pSess{}
		}
		if old := a.p2p[m.ID]; old != nil {
			old.p.Close()
		}
		a.p2p[m.ID] = s
		a.mu.Unlock()
		startP2PJanitor(a)
		a.send(&wa.Msg{T: "p2p", ID: m.ID, Cmd: "ack", D: string(msg2)})
		safeAgentGo("p2pRun", func() { a.p2pRun(m.ID, reqFromMsg(m), s) })
	case "confirm":
		a.mu.Lock()
		s := a.p2p[m.ID]
		a.mu.Unlock()
		if s != nil {
			s.touch()
			if cerr := s.p.ConfirmHandshake([]byte(m.D)); cerr != nil {
				a.p2pFailSess(m.ID, s, "handshake-confirm")
				a.removeSession(m.ID, s)
			}
		}
	case "cand":
		a.mu.Lock()
		s := a.p2p[m.ID]
		a.mu.Unlock()
		if s != nil && !s.relayOnly {
			s.touch()
			select {
			case s.cands <- wa.DecodeCands([]byte(m.D)):
			default:
			}
		}
	case "relay":
		a.mu.Lock()
		s := a.p2p[m.ID]
		a.mu.Unlock()
		if s != nil {
			s.touch()
			addr := m.E
			if addr == "" {
				addr = a.stunServer()
			}
			select {
			case s.relayCh <- relayReq{addr: addr, room: []byte(m.D), ticket: m.State}:
			default:
			}
			s.p.CancelPunch()
		}
	case "file":
		// 复用已建立的 UDP 直连/中继通道传下一个小文件（不再重新打洞/密钥交换）
		a.mu.Lock()
		s := a.p2p[m.ID]
		a.mu.Unlock()
		if s == nil {
			a.send(&wa.Msg{T: "p2p", ID: m.ID, Cmd: "err", Msg: "no-link"})
			return
		}
		id, req := m.ID, reqFromMsg(m)
		safeAgentGo("p2p-file", func() {
			s.opMu.Lock()
			defer s.opMu.Unlock()
			s.touch()
			if keep := a.runP2POp(id, req, s); !keep {
				a.removeSession(id, s)
			}
			s.touch()
		})
	case "stop":
		a.mu.Lock()
		s := a.p2p[m.ID]
		delete(a.p2p, m.ID)
		a.mu.Unlock()
		if s != nil {
			s.p.CancelPunch()
			s.p.Close()
		}
	}
}

func (a *agent) p2pRun(id string, req p2pReq, s *p2pSess) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.touch()
	defer s.touch()

	if s.relayOnly {
		// The controller confirmed endpoint identity before asking for relay.
		// Do not collect candidates, emit cand, wait for peer candidates or punch:
		// wait only for the ticket-bearing relay request.
		var rreq relayReq
		select {
		case rreq = <-s.relayCh:
		case <-time.After(12 * time.Second):
			a.p2pFailSess(id, s, "relay-wait-timeout")
			a.removeSession(id, s)
			return
		}
		if !a.joinRelaySession(id, s, rreq) {
			a.removeSession(id, s)
			return
		}
		if !a.runP2POp(id, req, s) {
			a.removeSession(id, s)
		}
		return
	}

	cands := s.p.Cands(a.stunServer())
	a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "cand", D: string(wa.EncodeCands(cands))})

	var peerCands []wa.P2PCand
	usedRelay := false
	select {
	case peerCands = <-s.cands:
	case req := <-s.relayCh:
		usedRelay = true
		if err := s.p.SetupRelay(req.addr, req.room, 2, req.ticket); err != nil {
			a.p2pFailSess(id, s, "relay-setup")
			a.removeSession(id, s)
			return
		}
		if err := s.p.JoinRelay(5 * time.Second); err != nil {
			a.p2pFailSess(id, s, "relay-join-a")
			a.removeSession(id, s)
			return
		}
	case <-time.After(12 * time.Second):
		a.p2pFailSess(id, s, "cand-wait-timeout")
		a.removeSession(id, s)
		return
	}

	if !usedRelay {
		if _, err := s.p.Punch(peerCands, 4*time.Second); err != nil {
			if !a.waitRelay(id, s, 6*time.Second) {
				a.removeSession(id, s)
				return
			}
		} else {
			// 打洞刚成功但控制端已切中继：优先服从 relay 请求，避免两端通道不一致
			select {
			case req := <-s.relayCh:
				if !a.joinRelaySession(id, s, req) {
					a.removeSession(id, s)
					return
				}
			default:
			}
		}
	}
	if !a.runP2POp(id, req, s) {
		a.removeSession(id, s)
	}
	// 成功后 s 留在 a.p2p 中，供后续 Cmd:"file" 直接复用（由 janitor 或 stop 回收）
}

func (a *agent) waitRelay(id string, s *p2pSess, timeout time.Duration) bool {
	select {
	case req := <-s.relayCh:
		return a.joinRelaySession(id, s, req)
	default:
	}
	a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "punch_fail"})
	select {
	case req := <-s.relayCh:
		return a.joinRelaySession(id, s, req)
	case <-time.After(timeout):
		a.p2pFailSess(id, s, "relay-wait-timeout")
		return false
	}
}

func (a *agent) joinRelaySession(id string, s *p2pSess, req relayReq) bool {
	if err := s.p.SetupRelay(req.addr, req.room, 2, req.ticket); err != nil {
		a.p2pFailSess(id, s, "relay-setup")
		return false
	}
	if err := s.p.JoinRelay(5 * time.Second); err != nil {
		a.p2pFailSess(id, s, "relay-join-a")
		return false
	}
	return true
}

// p2pRecvFunc 接收一个数据流并写入 w（base 为起始绝对偏移），返回声明的流字节数。
// 生产环境为 s.p.RecvStreamTo；测试注入用于模拟短写/传输错误/传输途中目标被修改。
type p2pRecvFunc func(w io.WriterAt, base int64) (int64, error)

// runP2POp 返回 keepLink：true 表示通道仍健康可继续复用（例如对端文件不存在不影响通道），
// false 表示底层 UDP 流已坏（超时/解密失败），应关闭通道由控制端重建。
func (a *agent) runP2POp(id string, req p2pReq, s *p2pSess) bool {
	switch req.op {
	case "get":
		return a.p2pGet(id, req, s, func(f *os.File, start, length int64) error {
			return s.p.SendFileRange(f, start, length, nil)
		})
	case "put":
		return a.p2pPut(id, req, s, func(w io.WriterAt, base int64) (int64, error) {
			return s.p.RecvStreamTo(w, base, nil)
		})
	default:
		a.p2pFailSess(id, s, "bad-op")
		return true
	}
}

// p2pGet 把一个文件/区间经已建立的 UDP 通道发给控制端；读取/哈希/关闭错误绝不伪造 done。
func (a *agent) p2pGet(id string, req p2pReq, s *p2pSess, sendRange func(f *os.File, start, length int64) error) bool {
	st, err := os.Stat(req.path)
	if err != nil || st.IsDir() {
		a.p2pFailSess(id, s, "read-file")
		return true
	}
	full := st.Size()
	start := req.offset
	if start < 0 || start > full {
		a.p2pFailSess(id, s, "bad-offset")
		return true
	}
	length := req.size
	if length <= 0 {
		length = full - start
	} else if start+length > full {
		a.p2pFailSess(id, s, "bad-size")
		return true
	}
	sendPath, sendStart, sendLen := req.path, start, length
	if req.gzip {
		if start != 0 || length != full {
			a.p2pFailSess(id, s, "bad-gzip-range")
			return true
		}
		tf, cerr := os.CreateTemp(os.TempDir(), "lykos-tx-*.gz")
		if cerr != nil {
			a.p2pFailSess(id, s, "gzip-fail")
			return true
		}
		tmp := tf.Name()
		if cerr := tf.Close(); cerr != nil {
			_ = os.Remove(tmp)
			a.p2pFailSess(id, s, "gzip-fail")
			return true
		}
		defer os.Remove(tmp)
		if gerr := gzipFileTo(req.path, tmp); gerr != nil {
			a.p2pFailSess(id, s, "gzip-fail")
			return true
		}
		ti, serr := os.Stat(tmp)
		if serr != nil {
			a.p2pFailSess(id, s, "gzip-fail")
			return true
		}
		sendPath, sendStart, sendLen = tmp, 0, ti.Size()
	}
	f, oerr := os.Open(sendPath)
	if oerr != nil {
		a.p2pFailSess(id, s, "read-file")
		return true
	}
	serr := sendRange(f, sendStart, sendLen)
	cerr := f.Close()
	if serr != nil {
		a.p2pFailMsgSess(id, s, "tx:"+serr.Error())
		return false
	}
	if cerr != nil {
		a.p2pFailSess(id, s, "read-file")
		return true
	}
	doneSHA := ""
	if start+length == full {
		// 整个文件（或续传到文件尾）：回全文件 sha256 供接收端整体校验。
		sha, herr := fileSHA256(req.path)
		if herr != nil {
			a.p2pFailSess(id, s, "hash-fail")
			return true
		}
		doneSHA = sha
	}
	if !a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "done", SHA256: doneSHA, Size: length}) {
		return false
	}
	return true
}

// p2pCommitFailureCode 把共享 FileCommit 的失败结果映射为 P2P 协议错误码（控制端按精确
// 错误码区分冲突/可安全回退的明确失败）。清理诊断由 FileCommit 结果保留并写日志，
// 不改变线上错误码，避免控制端把冲突误判为可由 WSS 回退的失败。
func p2pCommitFailureCode(res wa.CommitResult) string {
	if res.Outcome == wa.CommitUnknown {
		return wa.CommitUnknownCode
	}
	if res.Outcome == wa.CommitConflict || errors.Is(res.Err, wa.ErrCommitConflict) {
		return "target-changed"
	}
	msg := ""
	if res.Err != nil {
		msg = res.Err.Error()
	}
	switch {
	case strings.Contains(msg, "size mismatch on disk"):
		return "size-mismatch"
	case strings.Contains(msg, "sha256 mismatch on disk"):
		return "sha-mismatch"
	case strings.Contains(msg, "rename local file"):
		return "rename-fail"
	case strings.Contains(msg, "sync local temp"), strings.Contains(msg, "close local temp"):
		return "write-file"
	case strings.Contains(msg, "verify local temp"), strings.Contains(msg, "no sha256 evidence"):
		return "hash-fail"
	default:
		return "write-file"
	}
}

// gunzipStageInto 把已接收完成的 gzip 暂存流解压写入共享 FileCommit 的目标暂存 stage；
// 全部读取/CRC/关闭/写入错误都返回给调用方，由调用方 Abort 两个 stage（只清本次暂存）。
func gunzipStageInto(gzPath string, stage *wa.CommitStage, fc *wa.FileCommitter) error {
	in, err := fc.Ops.Open(gzPath)
	if err != nil {
		return err
	}
	zr, err := gzip.NewReader(in)
	if err != nil {
		_ = fc.Ops.Close(in)
		return err
	}
	buf := make([]byte, 64*1024)
	var copyErr error
	for {
		n, rerr := zr.Read(buf)
		if n > 0 {
			if werr := stage.WriteAll(buf[:n]); werr != nil {
				copyErr = werr
				break
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			copyErr = rerr
			break
		}
	}
	zerr := zr.Close()
	ierr := fc.Ops.Close(in)
	if copyErr != nil {
		return copyErr
	}
	if zerr != nil {
		return zerr
	}
	if ierr != nil {
		return ierr
	}
	return nil
}

// p2pPut 经 UDP 通道接收上传：数据只写入同目录唯一 .part/.gz.part 暂存，校验整文件摘要后，
// 复查操作开始时的目标快照（存在/大小/mtime/摘要）；若目标在传输期间被他人改动，
// 拒绝覆盖并保留新版本。只有校验+快照全部通过才原子 rename 覆盖，随后发送 done。
// 任何失败都清理临时文件并保留旧目标。
func (a *agent) p2pPut(id string, req p2pReq, s *p2pSess, recv p2pRecvFunc) bool {
	failSess := func(code string) bool {
		a.p2pFailSess(id, s, code)
		return true
	}
	failMsg := func(code, detail string) bool {
		a.p2pFailMsgSess(id, s, code+":"+detail)
		return true
	}
	fc := a.fc()
	if req.path == "" {
		return failSess("write-file")
	}
	if req.gzip && req.offset != 0 {
		return failSess("bad-gzip-resume")
	}
	if req.sha == "" {
		return failSess("missing-sha")
	}
	if err := fc.Ops.MkdirAll(filepath.Dir(req.path), 0o755); err != nil {
		return failSess("mkdir-fail")
	}
	// 目标初始快照由共享 FileCommit 实例捕获（不存在与读取失败分开，含全量摘要）。
	baseline := fc.Snapshot(req.path, true)
	if !baseline.Known {
		return failSess("snapshot-fail")
	}
	if baseline.Exists && (baseline.IsDir || baseline.IsSymlink || tarIsLinkOrReparse(baseline.Mode) || !baseline.IsRegular) {
		if baseline.IsDir {
			return failSess("target-is-dir")
		}
		return failSess("write-file")
	}
	if baseline.Exists && !baseline.HasSHA {
		return failSess("snapshot-fail")
	}
	if req.offset > 0 && (!baseline.Exists || baseline.Size != req.offset) {
		return failSess("resume-mismatch")
	}
	if req.gzip {
		// gzip 压缩流先写入共享契约的独占 scratch 暂存，再解压写入目标暂存；两者均由
		// FileCommit Abort 按身份清理，绝不使用可预测的固定后缀或删除他人的同名文件。
		scratch, serr := fc.NewScratch(filepath.Dir(req.path), ".lykod-p2p-*.gz.part")
		if serr != nil {
			return failSess("write-file")
		}
		gzF := scratch.File()
		if gzF == nil {
			_ = scratch.Abort()
			return failSess("write-file")
		}
		_, rerr := recv(gzF, 0)
		if rerr != nil {
			if aerr := scratch.Abort(); aerr != nil {
				log.Printf("lykod: p2p put %s gzip scratch cleanup: %v", id, aerr)
			}
			failMsg("rx", rerr.Error())
			return false
		}
		if serr := scratch.Sync(); serr != nil {
			_ = scratch.Abort()
			return failSess("write-file")
		}
		if cerr := scratch.Close(); cerr != nil {
			_ = scratch.Abort()
			return failSess("write-file")
		}
		stage, perr := fc.NewStageWithBaseline(req.path, baseline)
		if perr != nil {
			_ = scratch.Abort()
			return failSess("write-file")
		}
		if gerr := gunzipStageInto(scratch.Path(), stage, fc); gerr != nil {
			_ = stage.Abort()
			_ = scratch.Abort()
			return failSess("gunzip-fail")
		}
		if aerr := scratch.Abort(); aerr != nil {
			_ = stage.Abort()
			return failSess("write-file")
		}
		res := stage.Commit(wa.CommitExpectation{WantSize: -1, WantSHA: req.sha})
		if !res.OK() {
			if res.CleanupErr != nil {
				log.Printf("lykod: p2p put %s commit cleanup: %v", id, res.CleanupErr)
			}
			return failSess(p2pCommitFailureCode(res))
		}
		if !a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "done", SHA256: res.SHA256, Size: res.Size}) {
			return false
		}
		return true
	}
	stage, perr := fc.NewStageWithBaseline(req.path, baseline)
	if perr != nil {
		return failSess("write-file")
	}
	pf := stage.File()
	if pf == nil {
		_ = stage.Abort()
		return failSess("write-file")
	}
	if req.offset > 0 {
		if n, cerr := copyPrefixTo(req.path, pf, req.offset, nil); cerr != nil || n != req.offset {
			_ = stage.Abort()
			return failSess("copy-prefix-fail")
		}
	}
	recvN, rerr := recv(pf, req.offset)
	if rerr != nil {
		if aerr := stage.Abort(); aerr != nil {
			log.Printf("lykod: p2p put %s staged cleanup: %v", id, aerr)
		}
		failMsg("rx", rerr.Error())
		return false
	}
	// 提交唯一入口=FileCommit.Commit：期望实际长度=前缀+接收字节、整文件全量 SHA、目标基线。
	res := stage.Commit(wa.CommitExpectation{WantSize: req.offset + recvN, WantSHA: req.sha})
	if !res.OK() {
		if res.CleanupErr != nil {
			log.Printf("lykod: p2p put %s commit cleanup: %v", id, res.CleanupErr)
		}
		return failSess(p2pCommitFailureCode(res))
	}
	if !a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "done", SHA256: res.SHA256, Size: res.Size}) {
		return false
	}
	return true
}
