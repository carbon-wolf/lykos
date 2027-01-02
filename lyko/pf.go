package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- pf 端口转发（控制端） ----------
// 三种模式：-L 本地端口→agent 拨目标；-R agent 监听→回连本地目标；-D 本地 SOCKS5。
// 数据面：pfdata（≤48KB，Offset=发送累计序号），ACK 用 pf Cmd"ack"（Offset=累计已收字节），
// 双向各 512KB 滑动窗口，TCP 语义不丢包。

const pfCtlWindow = 512 * 1024

// pfTeardownWait bounds the best-effort pfend rst notification after a tunnel
// control-frame send fails. Long-lived PF control frames use c.send's explicit
// finite 10s write budget; any control-frame failure ends the tunnel explicitly
// (both pumps stop, local socket closes) instead of silently dropping data/acks
// and advancing offsets. Local tunnel sockets are not part of the shared WSS
// write lock.
const pfTeardownWait = 2 * time.Second

type pfSpec struct {
	Mode      string // "L" | "R" | "D"
	LocalPort int    // L/D: 本地监听端口
	BindAddr  string // R: agent 侧监听地址
	Target    string // L: agent 侧目标 host:port；R: 本地目标 host:port
}

func parsePfSpec(mode, spec string) (pfSpec, error) {
	parts := strings.Split(spec, ":")
	switch mode {
	case "L", "l":
		// -L 本地端口:目标host:目标port
		if len(parts) != 3 {
			return pfSpec{}, fmt.Errorf("-L 格式应为 本地端口:host:端口，收到 %q", spec)
		}
		lp, err := strconv.Atoi(parts[0])
		if err != nil {
			return pfSpec{}, fmt.Errorf("-L 端口无效: %v", err)
		}
		return pfSpec{Mode: "L", LocalPort: lp, Target: net.JoinHostPort(parts[1], parts[2])}, nil
	case "R", "r":
		// -R 远端绑定端口:本地host:本地port
		if len(parts) != 3 {
			return pfSpec{}, fmt.Errorf("-R 格式应为 远端端口:host:端口，收到 %q", spec)
		}
		rp, err := strconv.Atoi(parts[0])
		if err != nil {
			return pfSpec{}, fmt.Errorf("-R 端口无效: %v", err)
		}
		return pfSpec{Mode: "R", BindAddr: "127.0.0.1:" + strconv.Itoa(rp), Target: net.JoinHostPort(parts[1], parts[2])}, nil
	case "D", "d":
		lp, err := strconv.Atoi(spec)
		if err != nil {
			return pfSpec{}, fmt.Errorf("-D 端口无效: %v", err)
		}
		return pfSpec{Mode: "D", LocalPort: lp}, nil
	}
	return pfSpec{}, fmt.Errorf("未知模式 %q", mode)
}

type pfSess struct {
	c        *ctl
	agentID  string
	specs    []pfSpec
	stop     chan struct{}
	stopOnce sync.Once

	mu        sync.Mutex
	listeners []net.Listener
	lids      map[string]string // listenID -> 本地目标（R 模式）
	statusFn  func(msg string)
	logf      func(string, ...interface{})
}

func newPfSess(c *ctl, aid string, specs []pfSpec) *pfSess {
	return &pfSess{c: c, agentID: aid, specs: specs, stop: make(chan struct{}), lids: map[string]string{}}
}

func (s *pfSess) logError(format string, args ...interface{}) {
	if s != nil && s.logf != nil {
		s.logf(format, args...)
	}
}

func (s *pfSess) close() {
	s.stopOnce.Do(func() {
		close(s.stop)
	})
	s.mu.Lock()
	lis := append([]net.Listener(nil), s.listeners...)
	s.listeners = nil
	s.mu.Unlock()
	for _, l := range lis {
		_ = l.Close()
	}
}

// run 启动全部转发，阻塞直到 stop 或全部 listener 退出。
func (s *pfSess) run(logf func(string, ...interface{})) error {
	s.logf = logf
	var wg sync.WaitGroup
	errs := make(chan error, len(s.specs))
	for _, sp := range s.specs {
		switch sp.Mode {
		case "L":
			addr := "127.0.0.1:" + strconv.Itoa(sp.LocalPort)
			l, err := net.Listen("tcp", addr)
			if err != nil {
				errs <- fmt.Errorf("-L %d: %v", sp.LocalPort, err)
				continue
			}
			s.mu.Lock()
			s.listeners = append(s.listeners, l)
			s.mu.Unlock()
			logf("[pf -L] %s -> %s (agent %s)", addr, sp.Target, s.agentID)
			wg.Add(1)
			go func(l net.Listener, target string) {
				defer wg.Done()
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					go s.forwardDial(conn, target)
				}
			}(l, sp.Target)
		case "D":
			addr := "127.0.0.1:" + strconv.Itoa(sp.LocalPort)
			l, err := net.Listen("tcp", addr)
			if err != nil {
				errs <- fmt.Errorf("-D %d: %v", sp.LocalPort, err)
				continue
			}
			s.mu.Lock()
			s.listeners = append(s.listeners, l)
			s.mu.Unlock()
			logf("[pf -D] SOCKS5 %s (via agent %s)", addr, s.agentID)
			wg.Add(1)
			go func(l net.Listener) {
				defer wg.Done()
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					go s.serveSocks5(conn)
				}
			}(l)
		case "R":
			id := s.c.nextRequestID("rfl")
			inbox, subErr := s.c.openStream(id, s.agentID, "pf")
			if subErr != nil {
				errs <- subErr
				continue
			}
			ch := inbox.frames
			if err := s.c.send(&wa.Msg{T: "pf", Agent: s.agentID, ID: id, Cmd: "rlisten", Path: sp.BindAddr}); err != nil {
				inbox.release()
				s.logError("[pf -R] rlisten not sent: %v; reverse listen not started", err)
				errs <- fmt.Errorf("-R %s: send rlisten: %v", sp.BindAddr, err)
				continue
			}
			s.mu.Lock()
			s.lids[id] = sp.Target
			s.mu.Unlock()
			logf("[pf -R] agent:%s -> %s (agent %s)", sp.BindAddr, sp.Target, s.agentID)
			wg.Add(1)
			go func(id, target string, ch chan wa.Msg) {
				defer wg.Done()
				defer inbox.release()
				for {
					select {
					case <-s.stop:
						return
					case <-s.c.doneCh:
						return
					case m := <-ch:
						if m.T == "err" {
							errs <- fmt.Errorf("reverse listener: %s", RedactForOutput(m.Msg))
							return
						}
						switch m.Cmd {
						case "open":
							if !m.OK {
								errs <- fmt.Errorf("reverse listen: %s", RedactForOutput(m.Msg))
								return
							}
						case "rconn":
							// The reader reserves this child before the announcement.
							child := m.Path
							sub := inbox.sub.takeChild(child)
							if sub == nil {
								errs <- errors.New("missing reverse child subscription")
								return
							}
							go func(child, target string) {
								childInbox := sub.asStream()
								defer childInbox.release()
								conn, err := net.DialTimeout("tcp", target, 8*time.Second)
								if err != nil {
									if perr := s.c.send(&wa.Msg{T: "pfend", Agent: s.agentID, ID: child, Cmd: "rst"}); perr != nil {
										s.logError("[pf -R] child %s dial failed and pfend rst not sent: %v", shortID(child), perr)
									}
									return
								}
								s.pumpConnWith(child, conn, childInbox.frames)
							}(child, target)
						}
					}
				}
			}(id, sp.Target, ch)
		}
	}
	// stop 时通知 agent 清理全部反向监听
	defer func() {
		s.mu.Lock()
		lids := make([]string, 0, len(s.lids))
		for id := range s.lids {
			lids = append(lids, id)
		}
		s.lids = map[string]string{}
		s.mu.Unlock()
		for _, id := range lids {
			if _, err := s.c.writeTracked(s.c.deadlineBudget(pfTeardownWait), &wa.Msg{T: "pf", Agent: s.agentID, ID: id, Cmd: "rstop"}); err != nil {
				s.logError("[pf -R] rstop not sent for %s: %v", shortID(id), err)
			}
		}
	}()
	var runErr error
	select {
	case <-s.stop:
	case <-s.c.doneCh:
		runErr = errConnClosed
	case runErr = <-errs:
	}
	s.close()
	wg.Wait()
	return runErr
}

// forwardDial -L/-D：本地连接 → agent 拨目标
func (s *pfSess) forwardDial(local net.Conn, target string) {
	id := s.c.nextRequestID("pfc")
	inbox, err := s.c.openStream(id, s.agentID, "pf", "pfdata", "pfend")
	if err != nil {
		s.logError("[pf] subscription: %v", err)
		_ = local.Close()
		return
	}
	defer inbox.release()
	ch := inbox.frames
	if err := s.c.send(&wa.Msg{T: "pf", Agent: s.agentID, ID: id, Cmd: "dial", Path: target}); err != nil {
		s.logError("[pf] dial request not sent for %s: %v; closing local connection", shortID(id), err)
		_ = local.Close()
		return
	}
	// 等 open
	opening := time.NewTimer(15 * time.Second)
	defer opening.Stop()
	for {
		select {
		case m := <-ch:
			if m.T == "err" || m.T == "pfend" {
				s.logError("[pf] open failed: %s", RedactForOutput(m.Msg))
				_ = local.Close()
				return
			}
			if m.T == "pf" && m.Cmd == "open" {
				if !m.OK {
					_ = local.Close()
					return
				}
				goto opened
			}
		case <-opening.C:
			_ = local.Close()
			return
		case <-s.c.doneCh:
			_ = local.Close()
			return
		case <-s.stop:
			_ = local.Close()
			return
		}
	}
opened:
	defer local.Close()
	s.pumpConnWith(id, local, ch)
}

// serveSocks5 最小 SOCKS5（无认证，仅 CONNECT）
func (s *pfSess) serveSocks5(local net.Conn) {
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(30 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(local, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(local, methods); err != nil {
		return
	}
	if _, err := local.Write([]byte{5, 0}); err != nil { // 无需认证
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(local, req); err != nil || req[1] != 1 { // 仅 CONNECT
		return
	}
	var target string
	switch req[3] {
	case 1: // IPv4
		b := make([]byte, 6)
		if _, err := io.ReadFull(local, b); err != nil {
			return
		}
		target = fmt.Sprintf("%d.%d.%d.%d:%d", b[0], b[1], b[2], b[3], binary.BigEndian.Uint16(b[4:]))
	case 3: // 域名
		l := make([]byte, 1)
		if _, err := io.ReadFull(local, l); err != nil {
			return
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(local, b); err != nil {
			return
		}
		target = net.JoinHostPort(string(b[:l[0]]), strconv.Itoa(int(binary.BigEndian.Uint16(b[l[0]:]))))
	case 4: // IPv6
		b := make([]byte, 18)
		if _, err := io.ReadFull(local, b); err != nil {
			return
		}
		ip := net.IP(b[:16])
		target = net.JoinHostPort(ip.String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[16:]))))
	default:
		return
	}
	// reply success
	if _, err := local.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = local.SetDeadline(time.Time{})
	s.forwardDial(local, target)
}

func (s *pfSess) pumpConnWith(id string, conn net.Conn, ch chan wa.Msg) {
	done := make(chan struct{})
	var closeOnce sync.Once
	half := func() { closeOnce.Do(func() { close(done); _ = conn.Close() }) }
	var teardownOnce sync.Once
	// teardown stops both pumps immediately and performs one bounded best-effort
	// pfend rst notification. A control-frame send failure is never ignored: the
	// tunnel ends explicitly rather than silently dropping bytes/acks and
	// advancing offsets.
	teardown := func(where string, cause error) {
		half()
		teardownOnce.Do(func() {
			s.logError("[pf] %s: %v; closing tunnel", where, cause)
			tb := s.c.deadlineBudget(pfTeardownWait)
			if _, serr := s.c.writeTracked(tb, &wa.Msg{T: "pfend", Agent: s.agentID, ID: id, Cmd: "rst"}); serr != nil {
				s.logError("[pf] best-effort pfend rst for %s not sent: %v", shortID(id), serr)
			}
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)

	// down: agent pfdata → 本地 TCP；pf ack → 解除上行窗口
	var acked int64 // 上行累计确认（atomic）
	ackCh := make(chan struct{}, 1)
	go func() {
		defer wg.Done()
		defer half()
		var total int64
		for {
			select {
			case <-done:
				return
			case <-s.stop:
				return
			case <-s.c.doneCh:
				return
			case m := <-ch:
				switch m.T {
				case "err":
					teardown("stream", errors.New(RedactForOutput(m.Msg)))
					return
				case "pfdata":
					raw, err := base64.StdEncoding.DecodeString(m.D)
					if err != nil {
						teardown("pfdata decode failed", err)
						return
					}
					_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
					if _, err := conn.Write(raw); err != nil {
						select {
						case <-done:
							return
						default:
						}
						teardown("local tunnel write failed", err)
						return
					}
					total += int64(len(raw))
					if aerr := s.c.send(&wa.Msg{T: "pf", Agent: s.agentID, ID: id, Cmd: "ack", Offset: total}); aerr != nil {
						teardown("pf ack send failed", aerr)
						return
					}
				case "pf":
					if m.Cmd == "ack" {
						if o := atomic.LoadInt64(&acked); m.Offset > o {
							atomic.StoreInt64(&acked, m.Offset)
						}
						select {
						case ackCh <- struct{}{}:
						default:
						}
					}
				case "pfend":
					return // eof/rst 均按关闭处理（v1 全关闭语义）
				}
			}
		}
	}()

	// up: 本地 TCP → agent pfdata（512KB 窗口背压）
	go func() {
		defer wg.Done()
		defer half()
		buf := make([]byte, 48*1024)
		var sent int64
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				for {
					if a := atomic.LoadInt64(&acked); a >= 0 && sent-a > pfCtlWindow {
						select {
						case <-ackCh:
							continue
						case <-done:
							return
						case <-time.After(90 * time.Second):
							teardown("pf send window wait timed out", errors.New("no ack within 90s"))
							return
						}
					}
					break
				}
				if serr := s.c.send(&wa.Msg{T: "pfdata", Agent: s.agentID, ID: id, Offset: sent, D: base64.StdEncoding.EncodeToString(buf[:n])}); serr != nil {
					// 发送失败时绝不累加 sent / 继续以更高 Offset 发送：立即终止双方泵。
					teardown("pfdata send failed", serr)
					return
				}
				sent += int64(n)
			}
			if err != nil {
				if err == io.EOF {
					if serr := s.c.send(&wa.Msg{T: "pfend", Agent: s.agentID, ID: id, Cmd: "eof"}); serr != nil {
						s.logError("[pf] pfend eof for %s not sent: %v", shortID(id), serr)
					}
				} else {
					if serr := s.c.send(&wa.Msg{T: "pfend", Agent: s.agentID, ID: id, Cmd: "rst"}); serr != nil {
						s.logError("[pf] pfend rst for %s not sent: %v", shortID(id), serr)
					}
				}
				return
			}
		}
	}()

	// A slow local reader can block the downstream Write while the other
	// pump blocks in Read. Neither pump can then observe the stop channels.
	select {
	case <-done:
	case <-s.stop:
		half()
	case <-s.c.doneCh:
		half()
	}
	wg.Wait()
}

var errPfSpec = errors.New("bad pf spec")

// pfSessionCleanup 附带导出给 REPL 使用
func (s *pfSess) statusText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := make([]string, 0, len(s.specs))
	for _, sp := range s.specs {
		switch sp.Mode {
		case "L":
			parts = append(parts, fmt.Sprintf("-L %d→%s", sp.LocalPort, sp.Target))
		case "R":
			parts = append(parts, fmt.Sprintf("-R %s→%s", sp.BindAddr, sp.Target))
		case "D":
			parts = append(parts, fmt.Sprintf("-D SOCKS5:%d", sp.LocalPort))
		}
	}
	return strings.Join(parts, " ")
}
