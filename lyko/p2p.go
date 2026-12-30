package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const (
	punchDuration = 4 * time.Second
)

var (
	activeSTUNAddr string // populated from --stun / LYKO_STUN / config / derived from hub host
	forceURelay    bool   // --urelay：跳过直连打洞，直接走 UDP 中继
	errP2PFallback = errors.New("p2p fallback to wss")
)

func relayServerAddr() string {
	return activeSTUNAddr
}

func p2pNote(err error, localCands []wa.P2PCand) string {
	if err == nil {
		return ""
	}
	for _, c := range localCands {
		if c.Kind == 2 {
			return "punch-timeout (symmetric NAT or UDP blocked)"
		}
	}
	return "no-srflx (local STUN UDP 3478 blocked)"
}

func p2pSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// p2pRes 是一次 UDP 直连/中继传输的结果。
type p2pRes struct {
	SHA256 string
	Size   int64
	Mode   string // direct | udp-relay
	Note   string
}

// p2pOp 是经 UDP 通道执行的一次文件操作。
type p2pOp struct {
	op     string // get | put
	path   string // 远端路径
	offset int64
	size   int64 // get：范围长度（0=从 offset 到文件尾）
	sha    string
	gzip   bool
}

func (op p2pOp) msg(agentID, id, cmd, pub string) *wa.Msg {
	state := ""
	if op.gzip {
		// 不用新加的 Gzip tag：p2p 信令需经 VPS 旧版 ctld 解码再编码转发，未知 tag 会被拒收；
		// 改用 ctld 已认识的 State 字符串字段传递压缩标志。
		state = "gz"
	}
	return &wa.Msg{
		T: "p2p", Agent: agentID, ID: id, Cmd: cmd, Msg: op.op,
		Path: op.path, Offset: op.offset, Size: op.size, SHA256: op.sha, State: state, D: pub,
	}
}

// p2pGetFile 把远端文件（整文件，或 offset>0 续传）下载到 localPath，内部用 localPath+".part" 原子落盘并校验 sha256。
func (c *ctl) p2pGetFile(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	part := localPath + ".part"
	if offset > 0 {
		fi, err := os.Stat(localPath)
		if err != nil || fi.IsDir() || fi.Size() < offset {
			return p2pRes{}, errors.New("local partial missing or too small")
		}
		if err := copyPrefix(localPath, part, offset); err != nil {
			return p2pRes{}, err
		}
	} else {
		f, err := os.Create(part)
		if err != nil {
			return p2pRes{}, err
		}
		_ = f.Close()
	}
	res, err := c.p2pGetRange(agentID, remote, part, offset, 0, gzip, timeout, prog)
	if err != nil {
		_ = os.Remove(part)
		return res, err
	}
	fi, serr := os.Stat(part)
	if serr != nil {
		_ = os.Remove(part)
		return res, serr
	}
	if err := os.Rename(part, localPath); err != nil {
		_ = os.Remove(part)
		return res, err
	}
	res.Size = fi.Size()
	return res, nil
}

// p2pGetRange 下载远端文件的 [offset, offset+length)（length=0 表示到文件尾），
// 按绝对偏移写入已存在的 partPath 文件；不整文件进内存。
func (c *ctl) p2pGetRange(agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	op := p2pOp{op: "get", path: remote, offset: offset, size: length, gzip: gzip}
	return c.p2pRun(agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
		recvPath := partPath
		base := offset
		if gzip {
			recvPath = partPath + ".gz"
			base = 0
		}
		rf, err := os.OpenFile(recvPath, os.O_CREATE|os.O_RDWR, 0644)
		if err != nil {
			return p2pRes{}, err
		}
		if gzip {
			_ = rf.Truncate(0)
		}
		doneMsg, werr := c.waitStreamDone(p, sig, func() error {
			_, rerr := p.RecvStreamTo(rf, base, func(n int64) {
				if prog != nil {
					prog.update(n)
				}
			})
			return rerr
		})
		_ = rf.Close()
		if werr != nil {
			if gzip {
				_ = os.Remove(recvPath)
			}
			return p2pRes{}, werr
		}
		if gzip {
			if gerr := gunzipFileTo(recvPath, partPath); gerr != nil {
				_ = os.Remove(recvPath)
				return p2pRes{}, gerr
			}
			_ = os.Remove(recvPath)
		}
		// done.SHA256 仅在整文件（或续传到文件尾）时由 agent 给出，校验整个 partPath
		if doneMsg.SHA256 != "" && length == 0 {
			sha, herr := sha256File(partPath)
			if herr != nil {
				return p2pRes{}, herr
			}
			if sha != doneMsg.SHA256 {
				return p2pRes{}, errors.New("sha256 mismatch")
			}
		}
		return p2pRes{SHA256: doneMsg.SHA256, Size: doneMsg.Size, Mode: mode}, nil
	})
}

// p2pPutFile 上传本地文件到远端（offset>0 续传、gzip 压缩），由 agent 落 .part 并校验整文件 sha256。
func (c *ctl) p2pPutFile(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	li, err := os.Stat(localPath)
	if err != nil || li.IsDir() {
		return p2pRes{}, errors.New("read local: not a regular file")
	}
	fullSHA, err := sha256File(localPath)
	if err != nil {
		return p2pRes{}, err
	}
	sendPath, sendStart, sendLen := localPath, offset, li.Size()-offset
	if gzip {
		if offset != 0 {
			return p2pRes{}, errors.New("compress cannot combine with resume")
		}
		tmp := localPath + ".tx.gz"
		if gerr := gzipFileTo(localPath, tmp); gerr != nil {
			return p2pRes{}, gerr
		}
		defer os.Remove(tmp)
		ti, serr := os.Stat(tmp)
		if serr != nil {
			return p2pRes{}, serr
		}
		sendPath, sendStart, sendLen = tmp, 0, ti.Size()
	}
	op := p2pOp{op: "put", path: remote, offset: offset, sha: fullSHA, gzip: gzip}
	return c.p2pRun(agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
		f, oerr := os.Open(sendPath)
		if oerr != nil {
			return p2pRes{}, oerr
		}
		doneMsg, werr := c.waitStreamDone(p, sig, func() error {
			return p.SendFileRange(f, sendStart, sendLen, func(n int64) {
				if prog != nil {
					prog.update(n)
				}
			})
		})
		_ = f.Close()
		if werr != nil {
			return p2pRes{}, werr
		}
		if doneMsg.SHA256 != "" && doneMsg.SHA256 != fullSHA {
			return p2pRes{}, errors.New("sha256 mismatch")
		}
		return p2pRes{SHA256: fullSHA, Size: li.Size(), Mode: mode}, nil
	})
}

// p2pRun 优先复用池中已建立的 UDP 通道（Cmd:"file"），否则新建通道：打洞失败/被要求时切 VPS UDP 中继。
// transfer 在通道就绪后执行实际数据流。
func (c *ctl) p2pRun(agentID string, op p2pOp, transfer func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error)) (p2pRes, error) {
	pool := c.getPool()
	if l := pool.lease(agentID); l != nil {
		c.send(op.msg(agentID, l.id, "file", ""))
		res, rerr := transfer(l.p, l.ch, l.mode)
		if rerr == nil {
			res.Mode = l.mode
			res.Note = "reused-channel"
			pool.release(l)
			return res, nil
		}
		pool.drop(l)
	}

	p, err := wa.NewP2P(true, relayServerAddr())
	if err != nil {
		return p2pRes{}, errors.New("p2p-socket-init-fail")
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	id := c.nextID("pp") + hex.EncodeToString(rnd[:])
	// 先订阅再发 init，避免 agent 秒回 ack/cand 时因未订阅而被路由层丢弃（导致误报 e40）
	m1, herr := p.StartHandshake()
	if herr != nil {
		return p2pRes{}, errors.New("p2p-handshake-init")
	}
	sigCh := c.subscribe(id)
	c.send(op.msg(agentID, id, "init", string(m1)))
	keep := false
	defer func() {
		if !keep {
			c.unsubscribe(id)
			c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "stop"})
			p.Close()
		}
	}()

	deadline := time.Now().Add(12 * time.Second)
	var agentCands []wa.P2PCand
	derived, sentCands := false, false
	for !derived || !sentCands {
		wait := time.Until(deadline)
		if wait <= 0 {
			return p2pRes{}, errP2PFallback
		}
		timer := time.NewTimer(wait)
		select {
		case m := <-sigCh:
			timer.Stop()
			switch m.Cmd {
			case "ack":
				if derived {
					break // 重复 ack：握手已完成，忽略
				}
				m3, e := p.HandshakeStep([]byte(m.D))
				if e != nil {
					return p2pRes{}, errP2PFallback
				}
				derived = true
				c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "confirm", D: string(m3)})
			case "cand":
				agentCands = wa.DecodeCands([]byte(m.D))
			case "err":
				return p2pRes{}, errors.New(m.Msg)
			}
			if m.T == "err" {
				return p2pRes{}, errors.New(m.Msg)
			}
			if derived && !sentCands && len(agentCands) > 0 {
				localCands := p.Cands(relayServerAddr())
				c.localP2PCands = localCands
				c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "cand", D: string(wa.EncodeCands(localCands))})
				sentCands = true
			}
		case <-c.doneCh:
			timer.Stop()
			return p2pRes{}, errors.New("connection closed")
		case <-timer.C:
			return p2pRes{}, errP2PFallback
		}
	}

	finishOK := func(res p2pRes, note string) (p2pRes, error) {
		keep = true
		res.Note = note
		lk := &fastLink{p: p, agentID: agentID, id: id, ch: sigCh, mode: res.Mode}
		pool.adopt(lk)
		pool.release(lk)
		return res, nil
	}

	if forceURelay {
		res, rerr := c.p2pSwitchRelay(p, agentID, id, op, sigCh, transfer)
		if rerr != nil {
			return p2pRes{}, rerr
		}
		return finishOK(res, "")
	}

	punchRes := make(chan error, 1)
	go func() {
		_, e := p.Punch(agentCands, punchDuration)
		punchRes <- e
	}()

	for {
		select {
		case e := <-punchRes:
			if e != nil {
				res, rerr := c.p2pSwitchRelay(p, agentID, id, op, sigCh, transfer)
				if rerr != nil {
					return p2pRes{}, rerr
				}
				return finishOK(res, p2pNote(e, c.localP2PCands))
			}
			res, rerr := transfer(p, sigCh, "direct")
			if rerr != nil {
				return p2pRes{}, rerr
			}
			return finishOK(res, "")
		case m := <-sigCh:
			if m.Cmd == "punch_fail" {
				p.CancelPunch()
				<-punchRes
				res, rerr := c.p2pSwitchRelay(p, agentID, id, op, sigCh, transfer)
				if rerr != nil {
					return p2pRes{}, rerr
				}
				return finishOK(res, "agent-punch-fail")
			}
			if m.Cmd == "err" || m.T == "err" {
				return p2pRes{}, errors.New(m.Msg)
			}
		case <-c.doneCh:
			return p2pRes{}, errors.New("connection closed")
		}
	}
}

// waitRelayTicket 向 hub 申请当前房间的短期 UDP 中继票据，并等待 hub 经 p2p 信令回复。
func (c *ctl) waitRelayTicket(agentID, id, room, relayAddr string, sig <-chan wa.Msg) (string, error) {
	if err := c.send(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "relay", D: room, E: relayAddr}); err != nil {
		return "", err
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-sig:
			if !ok {
				return "", errors.New("connection closed")
			}
			if m.T == "err" {
				return "", errors.New(m.Msg)
			}
			if m.T == "p2p" && m.Cmd == "relay_ticket" {
				if len(m.D) != wa.RelayTicketSize {
					return "", errors.New("relay-ticket-invalid")
				}
				return m.D, nil
			}
		case <-c.doneCh:
			return "", errors.New("connection closed")
		case <-timer.C:
			return "", errors.New("relay-ticket-timeout")
		}
	}
}

func (c *ctl) p2pSwitchRelay(p *wa.P2P, agentID, id string, op p2pOp, sig <-chan wa.Msg, transfer func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error)) (p2pRes, error) {
	room := make([]byte, 16)
	_, _ = rand.Read(room)
	relayAddr := relayServerAddr()
	p.CancelPunch()

	setup := false
	var lastErr error = errors.New("relay-join-timeout")
	for attempt := 0; attempt < 3; attempt++ {
		ticket, err := c.waitRelayTicket(agentID, id, string(room), relayAddr, sig)
		if err != nil {
			return p2pRes{}, err
		}
		if !setup {
			if err := p.SetupRelay(relayAddr, room, 1, ticket); err != nil {
				return p2pRes{}, fmt.Errorf("relay-setup: %v", err)
			}
			setup = true
		} else if err := p.UpdateRelayTicket(ticket); err != nil {
			return p2pRes{}, fmt.Errorf("relay-ticket: %v", err)
		}
		if err := p.JoinRelay(5 * time.Second); err == nil {
			return transfer(p, sig, "udp-relay")
		}
		lastErr = errors.New("relay-join-timeout")
	}
	return p2pRes{}, lastErr
}

// waitStreamDone 并发执行数据流并等待 agent 的 done/err 信令（两者先后到达都处理，不丢 done）。
func (c *ctl) waitStreamDone(p *wa.P2P, sig <-chan wa.Msg, streamFn func() error) (*wa.Msg, error) {
	sch := make(chan error, 1)
	go func() { sch <- streamFn() }()
	var streamDone, gotDone bool
	var doneMsg *wa.Msg
	timer := time.NewTimer(30 * time.Minute)
	defer timer.Stop()
	for !(streamDone && gotDone) {
		sigCh := sig
		if gotDone {
			sigCh = nil
		}
		select {
		case err := <-sch:
			if err != nil {
				return nil, err
			}
			streamDone = true
		case m, ok := <-sigCh:
			if !ok {
				return nil, errors.New("sig closed")
			}
			if m.Cmd == "err" || m.T == "err" {
				return nil, errors.New(m.Msg)
			}
			if m.Cmd == "done" {
				gotDone = true
				doneMsg = &m
			}
		case <-c.doneCh:
			return nil, errors.New("connection closed")
		case <-timer.C:
			return nil, errors.New("stream/done timeout")
		}
	}
	return doneMsg, nil
}
