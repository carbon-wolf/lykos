package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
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
	return p2pReq{op: m.Msg, path: m.Path, offset: m.Offset, size: m.Size, sha: m.SHA256, gzip: m.Gzip || m.State == "gz"}
}

type p2pSess struct {
	p       *wa.P2P
	cands   chan []wa.P2PCand
	relayCh chan relayReq
	opMu    sync.Mutex // 同一 UDP 通道上的文件流串行执行；不同通道之间完全并行
	lastUse int64      // 最近一次使用时间的 UnixNano（原子读写）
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
		// 只做轻量注册与密钥派生，立刻回主循环；慢速 STUN 候选收集放到后台 p2pRun 里做
		p, err := wa.NewP2P(false, a.stunServer())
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
		s := &p2pSess{p: p, cands: make(chan []wa.P2PCand, 1), relayCh: make(chan relayReq, 2)}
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
		if s != nil {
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

// runP2POp 返回 keepLink：true 表示通道仍健康可继续复用（例如对端文件不存在不影响通道），
// false 表示底层 UDP 流已坏（超时/解密失败），应关闭通道由控制端重建。
func (a *agent) runP2POp(id string, req p2pReq, s *p2pSess) bool {
	switch req.op {
	case "get":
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
			tmp := filepath.Join(os.TempDir(), fmt.Sprintf("wa-tx-%d-%d.gz", os.Getpid(), time.Now().UnixNano()))
			if gerr := gzipFileTo(req.path, tmp); gerr != nil {
				a.p2pFailSess(id, s, "gzip-fail")
				return true
			}
			defer os.Remove(tmp)
			sendPath, sendStart = tmp, 0
			if ti, serr := os.Stat(tmp); serr == nil {
				sendLen = ti.Size()
			} else {
				a.p2pFailSess(id, s, "gzip-fail")
				return true
			}
		}
		f, oerr := os.Open(sendPath)
		if oerr != nil {
			a.p2pFailSess(id, s, "read-file")
			return true
		}
		serr := s.p.SendFileRange(f, sendStart, sendLen, nil)
		_ = f.Close()
		if serr != nil {
			a.p2pFailMsgSess(id, s, "tx:"+serr.Error())
			return false
		}
		doneSHA := ""
		if start+length == full {
			// 整个文件（或续传到文件尾）：回全文件 sha256 供接收端整体校验
			doneSHA, _ = fileSHA256(req.path)
		}
		a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "done", SHA256: doneSHA, Size: length})
		return true
	case "put":
		part := req.path + ".part"
		if err := os.MkdirAll(filepath.Dir(req.path), 0o755); err != nil {
			a.p2pFailSess(id, s, "mkdir-fail")
			return true
		}
		if req.gzip {
			if req.offset != 0 {
				a.p2pFailSess(id, s, "bad-gzip-resume")
				return true
			}
			tmp := req.path + ".gz.part"
			gf, oerr := os.OpenFile(tmp, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
			if oerr != nil {
				a.p2pFailSess(id, s, "write-file")
				return true
			}
			if _, rerr := s.p.RecvStreamTo(gf, 0, nil); rerr != nil {
				_ = gf.Close()
				_ = os.Remove(tmp)
				a.p2pFailMsgSess(id, s, "rx:"+rerr.Error())
				return false
			}
			_ = gf.Close()
			if gerr := gunzipFileTo(tmp, part); gerr != nil {
				_ = os.Remove(tmp)
				_ = os.Remove(part)
				a.p2pFailSess(id, s, "gunzip-fail")
				return true
			}
			_ = os.Remove(tmp)
		} else {
			if req.offset > 0 {
				ost, oerr := os.Stat(req.path)
				if oerr != nil || ost.Size() != req.offset {
					a.p2pFailSess(id, s, "resume-mismatch")
					return true
				}
				if cerr := copyFileTo(req.path, part, 0o644); cerr != nil {
					a.p2pFailSess(id, s, "copy-prefix-fail")
					return true
				}
			}
			f, oerr := os.OpenFile(part, os.O_CREATE|os.O_RDWR, 0o644)
			if oerr != nil {
				a.p2pFailSess(id, s, "write-file")
				return true
			}
			if req.offset == 0 {
				_ = f.Truncate(0)
			}
			if _, rerr := s.p.RecvStreamTo(f, req.offset, nil); rerr != nil {
				_ = f.Close()
				_ = os.Remove(part)
				a.p2pFailMsgSess(id, s, "rx:"+rerr.Error())
				return false
			}
			_ = f.Close()
		}
		sha, herr := fileSHA256(part)
		if herr != nil {
			_ = os.Remove(part)
			a.p2pFailSess(id, s, "hash-fail")
			return true
		}
		if req.sha != "" && sha != req.sha {
			_ = os.Remove(part)
			a.p2pFailSess(id, s, "sha-mismatch")
			return true
		}
		pst, serr := os.Stat(part)
		if serr != nil {
			_ = os.Remove(part)
			a.p2pFailSess(id, s, "write-file")
			return true
		}
		if rerr := os.Rename(part, req.path); rerr != nil {
			_ = os.Remove(part)
			a.p2pFailSess(id, s, "rename-fail")
			return true
		}
		a.send(&wa.Msg{T: "p2p", ID: id, Cmd: "done", SHA256: sha, Size: pst.Size()})
		return true
	default:
		a.p2pFailSess(id, s, "bad-op")
		return true
	}
}
