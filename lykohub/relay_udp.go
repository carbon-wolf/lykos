package main

import (
	"log"
	"net"
	"sync"
	"time"
)

// UDP 数据中继（TURN-lite）：与 STUN 共用同一个 UDP socket（如 0.0.0.0:3478）。
// - 客户端与 agent 各自主动向本服务发 JOIN（带 16 字节随机 room id 与 side 1/2），
//   服务端据此记录两端 NAT 映射后的真实公网 ip:port，并定期回 JOIN_ACK（附带对端是否已就位）。
// - 两端互发业务数据报时，直接发给 VPS 的这个 UDP 端口；服务端按来源 ip:port 反查房间，
//   原样转发给同房间另一端的地址。服务端看不到明文（载荷本身是 P2P 通道的 AES-256-GCM 密文）。
// - 安全性：room id 为 128 bit 随机数，只转发已绑定地址的报文；未配对 40s、空闲 90s、最长 30min 过期；
//   最多同时 512 个房间；非控制报文超过 1600 字节直接丢弃（P2P 单包上限 1200B）。

const (
	relayCmdJoin    = 1
	relayCmdJoinAck = 2
	relayCmdLeave   = 3
	relayCtrlSize   = 22 // magic(4) + cmd(1) + room(16) + side/flag(1)
	relayMaxRooms   = 512
	relayMaxPkt     = 1600
)

var relayMagic = [4]byte{'W', 'G', 'R', '1'}

type udpRoom struct {
	id        string
	a, b      *net.UDPAddr // side 1 (ctrl) 与 side 2 (agent)
	last      time.Time
	created   time.Time
	roomBytes uint64
}

type udpRelay struct {
	mu      sync.Mutex
	rooms   map[string]*udpRoom
	byAddr  map[string]roomSide
	rl      map[string]*ipBucket
	rlLast  time.Time
	conn    *net.UDPConn
}

type ipBucket struct {
	toks float64
	ts   time.Time
}

type roomSide struct {
	r    *udpRoom
	side byte // 1=a, 2=b
}

func newUDPRelay() *udpRelay {
	r := &udpRelay{
		rooms:  map[string]*udpRoom{},
		byAddr: map[string]roomSide{},
		rl:     map[string]*ipBucket{},
	}
	go r.gcLoop()
	return r
}

// allowCtrl 对控制报文（STUN / JOIN）按来源 IP 限速：突发 30 个，随后每秒补 15 个。
// 防止被当作反射放大源或刷爆状态表（数据面走房间地址匹配，不在此限）。
func (r *udpRelay) allowCtrl(ra *net.UDPAddr) bool {
	ip := ra.IP.String()
	now := time.Now()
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
	b.toks += dt * 15
	if b.toks > 30 {
		b.toks = 30
	}
	b.ts = now
	if b.toks < 1 {
		return false
	}
	b.toks--
	return true
}

func (r *udpRelay) gcLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for now := range t.C {
		r.mu.Lock()
		for id, rm := range r.rooms {
			idle := now.Sub(rm.last)
			if idle > 90*time.Second || now.Sub(rm.created) > 30*time.Minute ||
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
}

func (r *udpRelay) dropRoomLocked(rm *udpRoom) {
	if rm.a != nil {
		delete(r.byAddr, rm.a.String())
	}
	if rm.b != nil {
		delete(r.byAddr, rm.b.String())
	}
}

func isRelayJoin(b []byte) bool {
	return len(b) == relayCtrlSize && b[0] == relayMagic[0] && b[1] == relayMagic[1] &&
		b[2] == relayMagic[2] && b[3] == relayMagic[3]
}

func (r *udpRelay) sendAck(b []byte, ra *net.UDPAddr, ready bool) {
	if r.conn == nil {
		return
	}
	out := make([]byte, relayCtrlSize)
	copy(out, relayMagic[:])
	out[4] = relayCmdJoinAck
	copy(out[5:21], b[5:21])
	if ready {
		out[21] = 1
	}
	_, _ = r.conn.WriteToUDP(out, ra)
}

func (r *udpRelay) handleCtrl(b []byte, ra *net.UDPAddr) {
	cmd := b[4]
	if cmd == relayCmdLeave {
		r.mu.Lock()
		key := string(b[5:21])
		if rm := r.rooms[key]; rm != nil {
			if (rm.a != nil && rm.a.String() == ra.String()) || (rm.b != nil && rm.b.String() == ra.String()) {
				r.dropRoomLocked(rm)
				delete(r.rooms, key)
			}
		}
		r.mu.Unlock()
		return
	}
	if cmd != relayCmdJoin || (b[21] != 1 && b[21] != 2) {
		return
	}
	side := b[21]
	roomID := string(b[5:21])
	var other *net.UDPAddr

	r.mu.Lock()
	rm := r.rooms[roomID]
	if rm == nil {
		if len(r.rooms) >= relayMaxRooms {
			r.mu.Unlock()
			return
		}
		rm = &udpRoom{id: roomID, created: time.Now()}
		r.rooms[roomID] = rm
	}
	rm.last = time.Now()
	if side == 1 {
		// 防跨 IP 劫持：该 side 已绑定某公网 IP 后，只接受同一公网 IP 的端口刷新
		if rm.a != nil && !rm.a.IP.Equal(ra.IP) {
			r.mu.Unlock()
			return
		}
		if rm.a != nil {
			delete(r.byAddr, rm.a.String())
		}
		rm.a = ra
		r.byAddr[ra.String()] = roomSide{r: rm, side: 1}
		other = rm.b
	} else {
		if rm.b != nil && !rm.b.IP.Equal(ra.IP) {
			r.mu.Unlock()
			return
		}
		if rm.b != nil {
			delete(r.byAddr, rm.b.String())
		}
		rm.b = ra
		r.byAddr[ra.String()] = roomSide{r: rm, side: 2}
		other = rm.a
	}
	r.mu.Unlock()

	r.sendAck(b, ra, other != nil)
}

// handleData 非 STUN、非中继控制包的报文：若来源属于某个已配对房间则原样转发给对端。
func (r *udpRelay) handleData(b []byte, n int, ra *net.UDPAddr) {
	if n > relayMaxPkt || n == 0 {
		return
	}
	key := ra.String()
	r.mu.Lock()
	rs, ok := r.byAddr[key]
	if !ok {
		r.mu.Unlock()
		return
	}
	rm := rs.r
	var dst *net.UDPAddr
	if rs.side == 1 {
		dst = rm.b
	} else {
		dst = rm.a
	}
	if dst == nil {
		r.mu.Unlock()
		return
	}
	rm.last = time.Now()
	rm.roomBytes += uint64(n)
	r.mu.Unlock()

	_, err := r.conn.WriteToUDP(b[:n], dst)
	if err != nil {
		log.Printf("udp-relay forward err: %v", err)
	}
}

