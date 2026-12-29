//go:build windows

package main

import (
	"encoding/base64"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- pf 端口转发 ----------
// 数据面走 WSS 按 connID 多路复用（pfdata），控制信令走 pf 消息。
// TCP 不能丢包：发送方向用 512KB 滑动窗口 + 累计 ACK（pf Cmd:"ack", Offset=累计已收字节）背压；
// 接收方向经 inbox chan 交给写协程，chan 满说明对端消费不动，直接 rst。
// 协议约定（全部复用既有 Msg 字段，不加新字段，旧 ctld 可透明转发）：
//   ctrl→agent: pf Cmd"dial"    ID=connID  Path="host:port"            → agent 拨号，回 pf Cmd"open" (OK/Msg)
//   ctrl→agent: pf Cmd"rlisten" ID=listenID Path="bindAddr"             → agent 监听，回 pf Cmd"open"
//   agent→ctrl: pf Cmd"rconn"   ID=childConnID E=listenID              → 反向监听有新连接
//   ctrl→agent: pf Cmd"rstop"   ID=listenID                            → 关闭反向监听
//   双向:       pfdata          ID=connID Offset=块起始序号 D=b64(≤48KB)
//   接收方→发送方: pf Cmd"ack"   ID=connID Offset=累计已收字节
//   双向:       pfend           ID=connID Cmd"eof"|Cmd"rst"

const (
	pfWindow   = 512 * 1024 // 每连接在途字节窗口
	pfMaxChunk = 48 * 1024  // 单条 pfdata 上限（ctld 队列铁律）
	pfInboxCap = 128        // 接收 inbox 条数（≈6MB 缓冲，满即 rst）
)

type pfConn struct {
	id     string
	c      net.Conn
	inbox  chan []byte
	closeM sync.Once
	ackCh  chan struct{} // 收到 ack 时触发，解除发送窗口阻塞
	// 发送方向流控
	fcMu      sync.Mutex
	sent      int64 // 已发送累计
	ackedOff  int64 // 对端累计确认
	closed    bool
}

func (pc *pfConn) close() {
	pc.closeM.Do(func() {
		pc.fcMu.Lock()
		pc.closed = true
		pc.fcMu.Unlock()
		if pc.c != nil {
			_ = pc.c.Close()
		}
		close(pc.ackCh) // 唤醒可能在等窗口的发送泵
		pf.del(pc.id)
	})
}

type pfState struct {
	mu        sync.Mutex
	conns     map[string]*pfConn
	listeners map[string]net.Listener
}

var pf = &pfState{conns: map[string]*pfConn{}, listeners: map[string]net.Listener{}}

func (s *pfState) get(id string) *pfConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[id]
}

func (s *pfState) put(pc *pfConn) {
	s.mu.Lock()
	s.conns[pc.id] = pc
	s.mu.Unlock()
}

func (s *pfState) del(id string) {
	s.mu.Lock()
	delete(s.conns, id)
	s.mu.Unlock()
}

func (s *pfState) closeAll() {
	s.mu.Lock()
	conns := make([]*pfConn, 0, len(s.conns))
	for _, pc := range s.conns {
		conns = append(conns, pc)
	}
	s.conns = map[string]*pfConn{}
	lis := make([]net.Listener, 0, len(s.listeners))
	for _, l := range s.listeners {
		lis = append(lis, l)
	}
	s.listeners = map[string]net.Listener{}
	s.mu.Unlock()
	for _, pc := range conns {
		pc.close()
	}
	for _, l := range lis {
		_ = l.Close()
	}
}

// handlePf 只做分发，阻塞逻辑全部进 goroutine（handle 在 WSS 读循环里同步调用）。
func (a *agent) handlePf(m *wa.Msg) {
	go a.doPf(m)
}

func (a *agent) doPf(m *wa.Msg) {
	switch m.Cmd {
	case "dial":
		a.pfDial(m.ID, m.Path)
	case "rlisten":
		a.pfListen(m.ID, m.Path)
	case "rstop":
		pf.mu.Lock()
		l := pf.listeners[m.ID]
		delete(pf.listeners, m.ID)
		pf.mu.Unlock()
		if l != nil {
			_ = l.Close()
		}
	case "ack":
		if pc := pf.get(m.ID); pc != nil {
			pc.fcMu.Lock()
			if m.Offset > pc.ackedOff {
				pc.ackedOff = m.Offset
			}
			pc.fcMu.Unlock()
			select {
			case pc.ackCh <- struct{}{}:
			default:
			}
		}
	case "eof", "rst":
		if pc := pf.get(m.ID); pc != nil {
			pc.close()
		}
	}
}

func (a *agent) pfReply(id, cmd string, ok bool, errMsg string) {
	a.send(&wa.Msg{T: "pf", ID: id, Cmd: cmd, OK: ok, Msg: errMsg})
}

func (a *agent) pfDial(id, target string) {
	c, err := net.DialTimeout("tcp", target, 8*time.Second)
	if err != nil {
		a.pfReply(id, "open", false, "dial "+target+": "+err.Error())
		return
	}
	a.pfNewConn(id, c, true)
}

func (a *agent) pfListen(listenID, bindAddr string) {
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	l, err := net.Listen("tcp", bindAddr)
	if err != nil {
		a.pfReply(listenID, "open", false, "listen "+bindAddr+": "+err.Error())
		return
	}
	pf.mu.Lock()
	pf.listeners[listenID] = l
	pf.mu.Unlock()
	a.pfReply(listenID, "open", true, l.Addr().String())
	go func() {
		defer func() {
			_ = l.Close()
			pf.mu.Lock()
			delete(pf.listeners, listenID)
			pf.mu.Unlock()
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			id := "rc" + a.id + "-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(nextPfSeq())
			// 注意：rconn 必须以 listenID 为路由 ID（控制端订阅的是它），子连接 ID 放 Path 传递
			a.send(&wa.Msg{T: "pf", ID: listenID, Cmd: "rconn", Path: id})
			a.pfNewConn(id, c, true)
		}
	}()
}

var pfSeqCounter int64
var pfSeqMu sync.Mutex

func nextPfSeq() int {
	pfSeqMu.Lock()
	defer pfSeqMu.Unlock()
	pfSeqCounter++
	return int(pfSeqCounter)
}

// pfNewConn 建立一条已拨通连接的双向泵。up: 本地→WSS；down: WSS→本地。
func (a *agent) pfNewConn(id string, c net.Conn, notifyOpen bool) {
	pc := &pfConn{
		id:    id,
		c:     c,
		inbox: make(chan []byte, pfInboxCap),
		ackCh: make(chan struct{}, 1),
	}
	pf.put(pc)
	if notifyOpen {
		a.pfReply(id, "open", true, "")
	}

	// down 泵：WSS pfdata → TCP
	go func() {
		defer pc.close()
		var total int64 // 累计已收字节，用于回 ACK
		for {
			select {
			case b := <-pc.inbox:
				_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, err := c.Write(b); err != nil {
					a.send(&wa.Msg{T: "pfend", ID: id, Cmd: "rst"})
					return
				}
				total += int64(len(b))
				a.send(&wa.Msg{T: "pf", ID: id, Cmd: "ack", Offset: total})
			case <-time.After(15 * time.Minute): // 空闲回收
				a.send(&wa.Msg{T: "pfend", ID: id, Cmd: "rst"})
				return
			}
		}
	}()

	// up 泵：TCP → WSS pfdata（滑动窗口背压）
	go func() {
		defer func() {
			a.send(&wa.Msg{T: "pfend", ID: id, Cmd: "eof"})
			pc.close()
		}()
		buf := make([]byte, pfMaxChunk)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				if !a.pfSendData(pc, buf[:n]) {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					a.send(&wa.Msg{T: "pfend", ID: id, Cmd: "rst"})
				}
				return
			}
		}
	}()
}

// pfSendData 发一块数据并遵守窗口；连接已关或对端确认停滞（>90s 无进展）返回 false。
func (a *agent) pfSendData(pc *pfConn, data []byte) bool {
	for {
		pc.fcMu.Lock()
		closed := pc.closed
		off := pc.sent
		stuck := pc.sent-pc.ackedOff > pfWindow
		if !closed && !stuck {
			pc.sent += int64(len(data))
		}
		pc.fcMu.Unlock()
		if closed {
			return false
		}
		if !stuck {
			a.send(&wa.Msg{T: "pfdata", ID: pc.id, Offset: off, D: base64.StdEncoding.EncodeToString(data)})
			return true
		}
		// 窗口满：等 ack；超时说明链路死了
		select {
		case <-pc.ackCh:
		case <-time.After(90 * time.Second):
			pc.close()
			return false
		}
	}
}

// handlePfData 在 WSS 读循环里调用：只做非阻塞入队。
func (a *agent) handlePfData(m *wa.Msg) {
	pc := pf.get(m.ID)
	if pc == nil {
		return // 未知连接（可能刚被本地关闭）：静默丢弃
	}
	raw, err := base64.StdEncoding.DecodeString(m.D)
	if err != nil {
		return
	}
	select {
	case pc.inbox <- raw:
	default:
		// 对端消费不动，血崩保护：rst 整条连接
		a.send(&wa.Msg{T: "pfend", ID: m.ID, Cmd: "rst"})
		pc.close()
	}
}

// pfSendAck 在 down 泵写完一块后回累计确认（由 pfNewConn 内联调用，无需单独函数）。
