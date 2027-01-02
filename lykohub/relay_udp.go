package main

import (
	"log"
	"net"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// UDP 数据中继（TURN-lite）：与 STUN 共用同一个 UDP socket（如 0.0.0.0:3478）。
// - 客户端与 agent 各自主动向本服务发 JOIN（带 16 字节随机 room id、side 1/2 与
//   由 lykohub 控制面签发的短期 HMAC 票据），服务端校验票据与 room/side 绑定后，
//   记录两端 NAT 映射后的真实公网 ip:port，并定期回 JOIN_ACK（附带对端是否已就位）。
// - 两端互发业务数据报时，直接发给 VPS 的这个 UDP 端口；服务端按来源 ip:port 反查房间，
//   原样转发给同房间另一端的地址。服务端看不到明文（载荷本身是 P2P 通道的 AES-256-GCM 密文）。
// - 安全性：JOIN 必须携带有效且未过期的 HMAC 票据（2 分钟有效期），伪造/过期/错绑
//   room 或 side 的 JOIN 直接丢弃；已绑定同一来源 IP 的既有 side 可用同一 room/side
//   的签名有效但已过期的票据做保活刷新（仅校验 MAC），避免长连接/池化链路在 2 分钟后失效；
//   房间 128 bit 随机且独立；只转发已绑定地址的报文；未配对 40s、空闲 90s、最长 30min 过期；
//   最多 512 个房间；单房与全局令牌桶限流；非控制报文超过 1600 字节直接丢弃（P2P 单包上限 1200B）。

const (
	relayMaxRooms = 512
	relayMaxPkt   = 1600
	// 单房与全局转发带宽上限（字节/秒，1 秒突发）。
	relayRoomBps   = 8 << 20
	relayGlobalBps = 32 << 20
)

type udpRoom struct {
	id        string
	a, b      *net.UDPAddr // side 1 (ctrl) 与 side 2 (agent)
	last      time.Time
	created   time.Time
	roomBytes uint64
	bucket    tokenBucket
}

// tokenBucket 是简单的令牌桶限流器（字节为单位）。
type tokenBucket struct {
	toks  float64
	burst float64
	rate  float64
	last  time.Time
	init  bool
}

func (b *tokenBucket) allow(now time.Time, n float64) bool {
	if b.rate <= 0 || b.burst <= 0 {
		return true // 未配置限流
	}
	if !b.init {
		b.toks = b.burst
		b.last = now
		b.init = true
	}
	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.toks += dt * b.rate
		if b.toks > b.burst {
			b.toks = b.burst
		}
		b.last = now
	}
	if b.toks < n {
		return false
	}
	b.toks -= n
	return true
}

type udpRelay struct {
	mu        sync.Mutex
	rooms     map[string]*udpRoom
	byAddr    map[string]roomSide
	rl        map[string]*ipBucket
	rlLast    time.Time
	conn      *net.UDPConn
	secret    []byte
	now       func() time.Time
	maxRooms  int
	roomBps   float64
	globalBps float64
	global    tokenBucket
}

type ipBucket struct {
	toks float64
	ts   time.Time
}

type roomSide struct {
	r    *udpRoom
	side byte // 1=a, 2=b
}

func newUDPRelay(secret []byte) *udpRelay {
	r := newUDPRelayNoGC(secret)
	go r.gcLoop()
	return r
}

func newUDPRelayNoGC(secret []byte) *udpRelay {
	return &udpRelay{
		rooms:     map[string]*udpRoom{},
		byAddr:    map[string]roomSide{},
		rl:        map[string]*ipBucket{},
		secret:    append([]byte(nil), secret...),
		now:       time.Now,
		maxRooms:  relayMaxRooms,
		roomBps:   relayRoomBps,
		globalBps: relayGlobalBps,
	}
}

func (r *udpRelay) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *udpRelay) allowGlobal(now time.Time, n float64) bool {
	r.global.rate = r.globalBps
	r.global.burst = r.globalBps
	return r.global.allow(now, n)
}

// allowCtrl 对控制报文（STUN / JOIN）按来源 IP 限速：突发 30 个，随后每秒补 15 个。
// 防止被当作反射放大源或刷爆状态表（数据面走房间地址匹配，不在此限）。
func (r *udpRelay) allowCtrl(ra *net.UDPAddr) bool {
	ip := ra.IP.String()
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.rl[ip]
	if b == nil {
		if len(r.rl) > 20000 {
			r.rl = map[string]*ipBucket{}
		}
		r.rl[ip] = &ipBucket{toks: 29, ts: now}
		return true
	}
	dt := now.Sub(b.ts).Seconds()
	if dt > 0 {
		b.toks += dt * 15
		if b.toks > 30 {
			b.toks = 30
		}
		b.ts = now
	}
	if b.toks < 1 {
		return false
	}
	b.toks--
	return true
}

func (r *udpRelay) gcLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for range t.C {
		r.sweepRooms()
	}
}

const relayRoomLifetime = 30 * time.Minute

func (r *udpRelay) sweepRooms() {
	now := r.clock()
	r.mu.Lock()
	for id, rm := range r.rooms {
		idle := now.Sub(rm.last)
		if idle > 90*time.Second || now.Sub(rm.created) >= relayRoomLifetime ||
			(rm.a == nil || rm.b == nil) && now.Sub(rm.created) > 40*time.Second {
			r.dropRoomLocked(rm)
			delete(r.rooms, id)
		}
	}
	for ip, b := range r.rl {
		if now.Sub(b.ts) > 2*time.Minute {
			delete(r.rl, ip)
		}
	}
	r.mu.Unlock()
}

func (r *udpRelay) dropRoomLocked(rm *udpRoom) {
	if rm.a != nil && r.byAddr[rm.a.String()].r == rm {
		delete(r.byAddr, rm.a.String())
	}
	if rm.b != nil && r.byAddr[rm.b.String()].r == rm {
		delete(r.byAddr, rm.b.String())
	}
}

// Enforce the hard lifetime even between sweeps. The caller holds r.mu.
func (r *udpRelay) expireLocked(rm *udpRoom, now time.Time) bool {
	if now.Sub(rm.created) < relayRoomLifetime {
		return false
	}
	r.dropRoomLocked(rm)
	delete(r.rooms, rm.id)
	return true
}

// isRelayControl 判断是否为格式完整的中继控制报文：JOIN 必须携带票据扩展，
// LEAVE 保持 22 字节；旧格式（22 字节 JOIN）与截断/超长报文一律拒绝。
func isRelayControl(b []byte) bool {
	_, _, _, _, ok := wa.ParseRelayControl(b)
	return ok
}

func (r *udpRelay) sendAck(room [16]byte, ra *net.UDPAddr, ready bool) {
	if r.conn == nil {
		return
	}
	_, _ = r.conn.WriteToUDP(wa.RelayAckPacket(room, ready), ra)
}

func (r *udpRelay) handleCtrl(b []byte, ra *net.UDPAddr) {
	cmd, roomArr, side, ticket, ok := wa.ParseRelayControl(b)
	if !ok {
		return
	}
	if cmd == wa.RelayCmdLeave {
		r.mu.Lock()
		key := string(roomArr[:])
		if rm := r.rooms[key]; rm != nil {
			if (rm.a != nil && rm.a.String() == ra.String()) || (rm.b != nil && rm.b.String() == ra.String()) {
				r.dropRoomLocked(rm)
				delete(r.rooms, key)
			}
		}
		r.mu.Unlock()
		return
	}
	if cmd != wa.RelayCmdJoin || (side != 1 && side != 2) {
		return
	}
	roomID := string(roomArr[:])
	now := r.clock()

	r.mu.Lock()
	rm := r.rooms[roomID]
	if rm != nil && r.expireLocked(rm, now) {
		r.mu.Unlock()
		return
	}
	if rm == nil {
		if !wa.VerifyRelayTicket(r.secret, roomArr[:], side, ticket, now) {
			r.mu.Unlock()
			return
		}
		if len(r.rooms) >= r.maxRooms {
			r.mu.Unlock()
			return
		}
		rm = &udpRoom{
			id: roomID, created: now, last: now,
			bucket: tokenBucket{burst: r.roomBps, rate: r.roomBps},
		}
		r.rooms[roomID] = rm
	} else {
		var bound *net.UDPAddr
		if side == 1 {
			bound = rm.a
		} else {
			bound = rm.b
		}
		if bound != nil {
			if !bound.IP.Equal(ra.IP) {
				r.mu.Unlock()
				return
			}
			// 已绑定同一来源 IP 的既有 side 允许用已过期但签名/绑定仍有效的票据保活刷新。
			if !wa.VerifyRelayTicketMAC(r.secret, roomArr[:], side, ticket) {
				r.mu.Unlock()
				return
			}
		} else if !wa.VerifyRelayTicket(r.secret, roomArr[:], side, ticket, now) {
			r.mu.Unlock()
			return
		}
	}
	rm.last = now
	var other *net.UDPAddr
	if side == 1 {
		// 防跨 IP 劫持：该 side 已绑定某公网 IP 后，只接受同一公网 IP 的端口刷新
		if rm.a != nil {
			if !rm.a.IP.Equal(ra.IP) {
				r.mu.Unlock()
				return
			}
			if r.byAddr[rm.a.String()].r == rm {
				delete(r.byAddr, rm.a.String())
			}
		}
		rm.a = ra
		r.byAddr[ra.String()] = roomSide{r: rm, side: 1}
		other = rm.b
	} else {
		if rm.b != nil {
			if !rm.b.IP.Equal(ra.IP) {
				r.mu.Unlock()
				return
			}
			if r.byAddr[rm.b.String()].r == rm {
				delete(r.byAddr, rm.b.String())
			}
		}
		rm.b = ra
		r.byAddr[ra.String()] = roomSide{r: rm, side: 2}
		other = rm.a
	}
	r.mu.Unlock()

	r.sendAck(roomArr, ra, other != nil)
}

// handleData 非 STUN、非中继控制包的报文：若来源属于某个已配对房间则原样转发给对端，
// 并受单房间与全局令牌桶限流（超限直接丢弃，不排队）。
func (r *udpRelay) handleData(b []byte, n int, ra *net.UDPAddr) {
	if n > relayMaxPkt || n == 0 {
		return
	}
	key := ra.String()
	now := r.clock()
	r.mu.Lock()
	rs, ok := r.byAddr[key]
	if !ok {
		r.mu.Unlock()
		return
	}
	rm := rs.r
	if r.expireLocked(rm, now) {
		r.mu.Unlock()
		return
	}
	var dst *net.UDPAddr
	if rs.side == 1 {
		dst = rm.b
	} else {
		dst = rm.a
	}
	if dst == nil || r.byAddr[dst.String()].r != rm {
		r.mu.Unlock()
		return
	}
	sz := float64(n)
	if !rm.bucket.allow(now, sz) || !r.allowGlobal(now, sz) {
		r.mu.Unlock()
		return
	}
	rm.last = now
	rm.roomBytes += uint64(n)
	r.mu.Unlock()

	if r.conn == nil {
		return
	}
	_, err := r.conn.WriteToUDP(b[:n], dst)
	if err != nil {
		log.Printf("udp-relay forward err: %v", err)
	}
}
