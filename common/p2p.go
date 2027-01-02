package common

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// UDP 打洞 + 可靠加密直连通道（仅使用 Go 标准库密码原语）。
// 握手：两端各生成临时 X25519 密钥对，公钥经 lykohub 的 TLS 控制面转发后做 ECDH；
// 所有派生都把固定 prologue 与两端公钥组成的 transcript 作为 HKDF salt，
// 双向各有一个密钥确认 MAC（发起方在收到响应方公钥时立即校验，响应方在收到
// 发起方确认后校验），篡改任何握手消息都会在握手阶段被拒。
// 密钥：crypto/hkdf (HKDF-SHA256) 派生双向 AES-256-GCM 密钥与打洞探测 HMAC 密钥；
// 每个 UDP 报文用由 (tid, seq, type) 决定的独立 nonce 加密，允许乱序与重传。
// 可靠传输（Selective Repeat 滑动窗口）仍是自有实现，失败由上层回落到 WSS 中继。

const (
	p2pMagic     = 0x57475450
	p2pTypeData  = 1
	p2pTypeAck   = 2
	p2pTypeProbe = 3
	p2pTypePAck  = 4
	p2pTypeMeta  = 5
	p2pTypeMAck  = 6

	p2pMTU       = 1200 // 每个 UDP 数据报上限，避免公网分片
	p2pWindow    = 256
	p2pMetaSize  = 8 + 8 + 4     // tid(8) + totalLen(8) + chunks(4)
	p2pDataHdr   = 4 + 1 + 4 + 8 // magic + type + tid(4) + seq(4)
	p2pAckHdr    = 4 + 1 + 4 + 4 + 4
	p2pMaxChunk  = p2pMTU - p2pDataHdr - 16
	p2pMaxChunks = 16 << 20 // 单流最多分片数（约 18GB），防止恶意 total 造成大分配
)

var (
	errP2PTimeout  = errors.New("e40")
	errP2PAuth     = errors.New("e41")
	errP2PBadFrame = errors.New("e42")
)

// virtualIP 过滤常见虚拟/假 IP 段（Clash fake-ip、CGNT/Tailscale、link-local、Multicast）。
func virtualIP(ip net.IP) bool {
	a, b := ip[0], ip[1]
	if a == 198 && b == 18 || a == 100 && b >= 64 && b <= 127 || a == 169 && b == 254 || a >= 224 {
		return true
	}
	return false
}

// P2PCand 是一条候选地址；kind 1=本地内网，2=STUN 映射公网。
type P2PCand struct {
	Kind byte
	Addr string
}

func EncodeCands(list []P2PCand) []byte {
	var b []byte
	if len(list) > 32 {
		list = list[:32]
	}
	b = append(b, byte(len(list)))
	for _, c := range list {
		if len(c.Addr) > 64 {
			c.Addr = c.Addr[:64]
		}
		b = append(b, c.Kind, byte(len(c.Addr)))
		b = append(b, c.Addr...)
	}
	return b
}

func DecodeCands(b []byte) []P2PCand {
	if len(b) < 1 {
		return nil
	}
	n := int(b[0])
	out := make([]P2PCand, 0, n)
	off := 1
	for i := 0; i < n && off+2 <= len(b); i++ {
		kind, l := b[off], int(b[off+1])
		off += 2
		if off+l > len(b) {
			break
		}
		out = append(out, P2PCand{Kind: kind, Addr: string(b[off : off+l])})
		off += l
	}
	return out
}

// StunAddr 向 STUN 服务器发 Binding Request，返回 XOR-MAPPED-ADDRESS（公网 ip:port）。
func StunAddr(conn *net.UDPConn, server string, timeout time.Duration) (string, error) {
	sa, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return "", err
	}
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	if _, err := rand.Read(req[8:20]); err != nil {
		return "", err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.WriteToUDP(req, sa); err != nil {
		return "", err
	}
	buf := make([]byte, 1024)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return "", err
		}
		if n < 20 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112A442 {
			continue
		}
		if binary.BigEndian.Uint16(buf[0:2]) != 0x0101 {
			continue
		}
		off := 20
		for off+4 <= n {
			typ := binary.BigEndian.Uint16(buf[off : off+2])
			l := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
			off += 4
			if off+l > n {
				break
			}
			if (typ == 0x0020 || typ == 0x0001) && l >= 8 && buf[off+1] == 0x01 {
				port := binary.BigEndian.Uint16(buf[off+2 : off+4])
				ip := make(net.IP, 4)
				cookie := uint32(0x2112A442)
				for i := 0; i < 4; i++ {
					if typ == 0x0020 {
						ip[i] = buf[off+4+i] ^ byte((cookie>>uint(24-8*i))&0xff)
					} else {
						ip[i] = buf[off+4+i]
					}
				}
				if typ == 0x0020 {
					port ^= 0x2112
				}
				return net.JoinHostPort(ip.String(), itoa(int(port))), nil
			}
			off += (l + 3) &^ 3
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// LocalCands 枚举本机可用的内网 IPv4 地址（绑定同一 UDP 端口）。
func LocalCands(port int) []P2PCand {
	var out []P2PCand
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := in.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !virtualIP(ip4) {
				out = append(out, P2PCand{Kind: 1, Addr: net.JoinHostPort(ip4.String(), itoa(port))})
			}
		}
	}
	return out
}

// 握手消息格式：[version][32B pubkey] / [version][32B pubkey][32B confirm]。
// 版本字节用于拒绝旧版对端，避免双方静默派生出不同密钥。
const (
	p2pHSVersion    byte = 0x02
	p2pHSMsg1Len         = 1 + 32
	p2pHSMsg2Len         = 1 + 32 + 32
	p2pHSConfirmLen      = 1 + 32
)

var p2pTranscriptPrefix = []byte("lykos-p2p-v2 transcript\x00")

// P2P 是一条直连会话（两端各持一个实例）。
type P2P struct {
	conn     *net.UDPConn
	priv     *ecdh.PrivateKey
	pub      []byte
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	probeKey []byte
	isClient bool

	hsMu         sync.Mutex
	hsSent       bool
	hsFailed     bool
	responderMsg []byte // 响应方缓存的 m2，用于幂等重发
	confirmI     []byte // 发起方确认 MAC
	confirmR     []byte // 响应方确认 MAC
	confirmed    atomic.Bool

	mu          sync.Mutex
	nonceDead   bool
	ackCtr      uint32
	tidCtr      uint32
	peerAddr    *net.UDPAddr
	punchCancel chan struct{}
	cancelPunch bool
	relayAddr   *net.UDPAddr
	room        [16]byte
	side        byte
	ticket      string
	relayStop   chan struct{}
	InitBps     float64 // 初始整形速率（字节/秒）；0 时按直连/中继自动选择
	// 打洞诊断计数（只记录最近的来源地址，不记录内容）
	diagRx    int
	diagValid int
	diagSrc   []string
}

// DiagStats 返回打洞期间收到的 UDP 报文数、通过校验的探测数与来源地址。
func (p *P2P) DiagStats() (int, int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	src := append([]string(nil), p.diagSrc...)
	return p.diagRx, p.diagValid, src
}

func NewP2P(isClient bool, stunServer ...string) (*P2P, error) {
	stun := ""
	if len(stunServer) > 0 {
		stun = stunServer[0]
	}
	conn, err := newP2PUDPConn(stun)
	if err != nil {
		return nil, err
	}
	return newP2PWithConn(conn, isClient)
}

// NewP2PRelayOnly constructs a UDP socket for an already-chosen relay server.
// It neither probes STUN nor pins the socket to a physical interface (the
// direct-path interface selection); the OS route for the relay address decides
// the egress. This keeps loopback, VPN and other admin-routed relay endpoints
// reachable without reintroducing candidate discovery.
func NewP2PRelayOnly(isClient bool) (*P2P, error) {
	conn, err := newRelayOnlyP2PUDPConn()
	if err != nil {
		return nil, err
	}
	return newP2PWithConn(conn, isClient)
}

func newP2PWithConn(conn *net.UDPConn, isClient bool) (*P2P, error) {
	_ = conn.SetReadBuffer(8 << 20)
	_ = conn.SetWriteBuffer(8 << 20)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &P2P{
		conn: conn, priv: priv, pub: priv.PublicKey().Bytes(),
		isClient: isClient, relayStop: make(chan struct{}),
	}, nil
}

func (p *P2P) Port() int { return p.conn.LocalAddr().(*net.UDPAddr).Port }
func (p *P2P) PeerAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peerAddr == nil {
		return ""
	}
	return p.peerAddr.String()
}
func (p *P2P) Close() {
	p.mu.Lock()
	select {
	case <-p.relayStop:
	default:
		close(p.relayStop)
	}
	ra := p.relayAddr
	room := p.room
	p.mu.Unlock()
	if ra != nil {
		_, _ = p.conn.WriteToUDP(RelayLeavePacket(room), ra)
	}
	_ = p.conn.Close()
}

// CancelPunch 立即中止正在进行的 Punch（用于打洞未结束时提前切到 UDP 中继）。
func (p *P2P) CancelPunch() {
	p.mu.Lock()
	p.cancelPunch = true
	ch := p.punchCancel
	p.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

// SetupRelay 把对端地址切到 UDP 中继服务器，并启动周期 JOIN 保活 NAT 映射。
// ticket 为 lykohub 经控制面签发的短期 HMAC 票据，随每次 JOIN 发送。
func (p *P2P) SetupRelay(addr string, room []byte, side byte, ticket string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	if len(room) != 16 || len(ticket) != RelayTicketSize {
		return errP2PBadFrame
	}
	p.mu.Lock()
	copy(p.room[:], room[:16])
	p.side = side
	p.ticket = ticket
	p.relayAddr = ua
	p.peerAddr = ua
	rstop := p.relayStop
	p.mu.Unlock()

	// 立即发一次 JOIN；后台每 3s 续期（NAT 映射保活）
	join := RelayJoinPacket(p.room, side, ticket)
	_, _ = p.conn.WriteToUDP(join, ua)
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-rstop:
				return
			case <-t.C:
				p.mu.Lock()
				cur := RelayJoinPacket(p.room, p.side, p.ticket)
				p.mu.Unlock()
				_, _ = p.conn.WriteToUDP(cur, ua)
			}
		}
	}()
	return nil
}

// UpdateRelayTicket 在 JOIN 重试时换用新签发的票据并立即发送一次 JOIN。
func (p *P2P) UpdateRelayTicket(ticket string) error {
	if len(ticket) != RelayTicketSize {
		return errP2PBadFrame
	}
	p.mu.Lock()
	if p.relayAddr == nil {
		p.mu.Unlock()
		return errP2PBadFrame
	}
	p.ticket = ticket
	ua := p.relayAddr
	room := p.room
	side := p.side
	p.mu.Unlock()
	_, _ = p.conn.WriteToUDP(RelayJoinPacket(room, side, ticket), ua)
	return nil
}

// JoinRelay 发送 JOIN 并等待服务端确认；一旦服务端报告对端也已就位（peerReady=1）即返回。
func (p *P2P) JoinRelay(timeout time.Duration) error {
	p.mu.Lock()
	ua := p.relayAddr
	room := p.room
	side := p.side
	ticket := p.ticket
	p.mu.Unlock()
	if ua == nil || len(ticket) != RelayTicketSize {
		return errP2PBadFrame
	}
	deadline := time.Now().Add(timeout)
	join := RelayJoinPacket(room, side, ticket)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		_, _ = p.conn.WriteToUDP(join, ua)
		_ = p.conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		for {
			n, from, err := p.conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if n == RelayCtrlSize && from.String() == ua.String() &&
				string(buf[0:4]) == RelayMagic && buf[4] == RelayCmdJoinAck {
				match := true
				for i := 0; i < 16; i++ {
					if buf[5+i] != room[i] {
						match = false
						break
					}
				}
				if match {
					if buf[21] == 1 {
						_ = p.conn.SetReadDeadline(time.Time{})
						return nil
					}
					// 收到 ACK 但对端尚未就位：缩短重发间隔继续等
					_ = p.conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				}
			}
		}
	}
	_ = p.conn.SetReadDeadline(time.Time{})
	return errP2PTimeout
}

// Cands 收集本地与 STUN 映射候选地址。
func (p *P2P) Cands(stunServer string) []P2PCand {
	out := LocalCands(p.Port())
	// 多查几个 STUN：多出口网关池可能每次映射到不同公网 IP，把全部出口都收进候选
	servers := []string{stunServer, "stun.miwifi.com:3478", "stun.qq.com:8000"}
	seen := map[string]bool{}
	for _, c := range out {
		seen[c.Addr] = true
	}
	for _, sv := range servers {
		if sv == "" {
			continue
		}
		if pub, err := StunAddr(p.conn, sv, 1000*time.Millisecond); err == nil && !seen[pub] {
			seen[pub] = true
			out = append(out, P2PCand{Kind: 2, Addr: pub})
		}
	}
	return out
}

// StartHandshake 由发起方（控制端）调用，返回握手消息 m1（[version][公钥]），经控制面（TLS 认证通道）转交对端。
func (p *P2P) StartHandshake() ([]byte, error) {
	if !p.isClient {
		return nil, errP2PBadFrame
	}
	p.hsMu.Lock()
	defer p.hsMu.Unlock()
	if p.hsFailed {
		return nil, errP2PAuth
	}
	p.hsSent = true
	msg := make([]byte, 0, p2pHSMsg1Len)
	msg = append(msg, p2pHSVersion)
	msg = append(msg, p.pub...)
	return msg, nil
}

// HandshakeStep 推进握手：
//   - 响应方（agent）：传入 m1，返回 m2 = [version][本端公钥][确认 MAC]；此时尚未确认，需等待 ConfirmHandshake；
//   - 发起方（ctrl）：传入 m2，校验响应方确认 MAC（失败即报错），返回 m3 = [version][发起方确认 MAC] 供发送给对端。
//
// 重复调用是幂等的：发起方已确认时返回 (nil, nil)；响应方重复收到 m1 时返回缓存的 m2。
func (p *P2P) HandshakeStep(in []byte) ([]byte, error) {
	p.hsMu.Lock()
	defer p.hsMu.Unlock()
	if p.hsFailed {
		return nil, errP2PAuth
	}
	if p.isClient {
		if p.confirmed.Load() {
			return nil, nil
		}
		if !p.hsSent {
			return nil, errP2PBadFrame
		}
		if len(in) != p2pHSMsg2Len || in[0] != p2pHSVersion {
			p.hsFailed = true
			return nil, errP2PBadFrame
		}
		if err := p.deriveKeys(in[1:33]); err != nil {
			p.hsFailed = true
			return nil, err
		}
		if !hmac.Equal(p.confirmR, in[33:65]) {
			p.clearKeysLocked()
			p.hsFailed = true
			return nil, errP2PAuth
		}
		m3 := make([]byte, 0, p2pHSConfirmLen)
		m3 = append(m3, p2pHSVersion)
		m3 = append(m3, p.confirmI...)
		p.confirmed.Store(true)
		return m3, nil
	}
	if p.responderMsg != nil {
		return append([]byte(nil), p.responderMsg...), nil
	}
	if len(in) != p2pHSMsg1Len || in[0] != p2pHSVersion {
		p.hsFailed = true
		return nil, errP2PBadFrame
	}
	if err := p.deriveKeys(in[1:33]); err != nil {
		p.hsFailed = true
		return nil, err
	}
	m2 := make([]byte, 0, p2pHSMsg2Len)
	m2 = append(m2, p2pHSVersion)
	m2 = append(m2, p.pub...)
	m2 = append(m2, p.confirmR...)
	p.responderMsg = m2
	return append([]byte(nil), m2...), nil
}

// ConfirmHandshake 由响应方（agent）调用，校验发起方发来的确认 MAC。
// 重复调用是幂等的；校验失败后该会话永久失效。
func (p *P2P) ConfirmHandshake(in []byte) error {
	p.hsMu.Lock()
	defer p.hsMu.Unlock()
	if p.hsFailed {
		return errP2PAuth
	}
	if p.confirmed.Load() {
		return nil
	}
	if p.isClient || p.sendAEAD == nil {
		return errP2PBadFrame
	}
	if len(in) != p2pHSConfirmLen || in[0] != p2pHSVersion || !hmac.Equal(p.confirmI, in[1:33]) {
		p.clearKeysLocked()
		p.hsFailed = true
		return errP2PAuth
	}
	p.confirmed.Store(true)
	return nil
}

// HandshakeReady 报告握手是否已双向确认完成。
func (p *P2P) HandshakeReady() bool { return p.confirmed.Load() }

// clearKeysLocked 清除派生密钥与确认 MAC。probeKey 不在此清除：Punch 在并发
// goroutine 中会读它，且握手失败已由 hsFailed 与 confirmed=false 封死，清除无收益。
func (p *P2P) clearKeysLocked() {
	p.sendAEAD = nil
	p.recvAEAD = nil
	p.confirmI = nil
	p.confirmR = nil
}

func (p *P2P) deriveKeys(peerPub []byte) error {
	if len(peerPub) != 32 {
		return errP2PBadFrame
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return err
	}
	shared, err := p.priv.ECDH(peer)
	if err != nil {
		return err
	}
	var cPub, sPub []byte
	if p.isClient {
		cPub, sPub = p.pub, peerPub
	} else {
		cPub, sPub = peerPub, p.pub
	}
	th := sha256.New()
	th.Write(p2pTranscriptPrefix)
	th.Write(cPub)
	th.Write(sPub)
	transcript := th.Sum(nil)

	c2sKey, err := hkdf.Key(sha256.New, shared, transcript, "lykos p2p v2 c2s", 32)
	if err != nil {
		return err
	}
	s2cKey, err := hkdf.Key(sha256.New, shared, transcript, "lykos p2p v2 s2c", 32)
	if err != nil {
		return err
	}
	c2s, err := p2pAEAD(c2sKey)
	if err != nil {
		return err
	}
	s2c, err := p2pAEAD(s2cKey)
	if err != nil {
		return err
	}
	pk, err := hkdf.Key(sha256.New, shared, transcript, "lykos p2p v2 probe", 32)
	if err != nil {
		return err
	}
	ki, err := hkdf.Key(sha256.New, shared, transcript, "lykos p2p v2 confirm-i", 32)
	if err != nil {
		return err
	}
	kr, err := hkdf.Key(sha256.New, shared, transcript, "lykos p2p v2 confirm-r", 32)
	if err != nil {
		return err
	}
	mac := func(key []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte("lykos-p2p-v2 confirm\x00"))
		m.Write(transcript)
		return m.Sum(nil)
	}
	if p.isClient {
		p.sendAEAD, p.recvAEAD = c2s, s2c
	} else {
		p.sendAEAD, p.recvAEAD = s2c, c2s
	}
	p.probeKey = pk
	p.confirmI = mac(ki)
	p.confirmR = mac(kr)
	return nil
}

func p2pAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func p2pProbe(typ byte, key []byte, nonce []byte) []byte {
	b := make([]byte, 0, 4+1+8+12)
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], p2pMagic)
	hdr[4] = typ
	b = append(b, hdr[:]...)
	b = append(b, nonce...)
	mac := hmac.New(sha256.New, key)
	mac.Write(hdr[:])
	mac.Write(nonce)
	b = append(b, mac.Sum(nil)[:12]...)
	return b
}

func checkProbe(b []byte, typ byte, key []byte) bool {
	if len(b) != 25 || binary.BigEndian.Uint32(b[:4]) != p2pMagic || b[4] != typ {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b[:5])
	mac.Write(b[5:13])
	return hmac.Equal(mac.Sum(nil)[:12], b[13:25])
}

// Punch 同时向对端所有候选地址发探测包，根据探测应答的 RTT 挑选最快路径。
func (p *P2P) Punch(peerCands []P2PCand, timeout time.Duration) (*net.UDPAddr, error) {
	if len(peerCands) == 0 || p.probeKey == nil {
		return nil, errP2PTimeout
	}
	targets := make([]*net.UDPAddr, 0, len(peerCands))
	for _, c := range peerCands {
		if ua, err := net.ResolveUDPAddr("udp", c.Addr); err == nil {
			targets = append(targets, ua)
		}
	}
	if len(targets) == 0 {
		return nil, errP2PTimeout
	}
	best := chooseAddr(targets)
	var mu sync.Mutex
	var chosen *net.UDPAddr
	var bestRTT time.Duration
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	pc := make(chan struct{})
	p.mu.Lock()
	if p.cancelPunch {
		p.mu.Unlock()
		return nil, errP2PTimeout
	}
	p.punchCancel = pc
	p.mu.Unlock()
	var once sync.Once
	finish := func() { once.Do(func() { close(stop) }) }
	defer func() {
		finish()
		p.mu.Lock()
		if p.punchCancel == pc {
			p.punchCancel = nil
		}
		p.mu.Unlock()
		<-readerDone
		_ = p.conn.SetReadDeadline(time.Time{})
	}()
	sent := map[string]time.Time{}
	go func() {
		defer close(readerDone)
		buf := make([]byte, 128)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = p.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, from, err := p.conn.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			p.mu.Lock()
			p.diagRx++
			if len(p.diagSrc) < 8 {
				p.diagSrc = append(p.diagSrc, from.String())
			}
			p.mu.Unlock()
			if !checkProbe(buf[:n], p2pTypeProbe, p.probeKey) && !checkProbe(buf[:n], p2pTypePAck, p.probeKey) {
				continue
			}
			if checkProbe(buf[:n], p2pTypeProbe, p.probeKey) {
				_, _ = p.conn.WriteToUDP(p2pProbe(p2pTypePAck, p.probeKey, buf[5:13]), from)
			}
			// nonce 前 4B 是发送时刻（毫秒级），算 RTT；保留最快路径
			key := string(buf[5:13])
			p.mu.Lock()
			p.diagValid++
			p.mu.Unlock()
			mu.Lock()
			if t0, ok := sent[key]; ok {
				rtt := time.Since(t0)
				if chosen == nil || rtt < bestRTT {
					chosen, bestRTT = from, rtt
				}
			}
			mu.Unlock()
		}
	}()

	deadline := time.Now().Add(timeout)
	settle := time.Now().Add(700 * time.Millisecond) // 至少观察 700ms，收集各路径 RTT
	round := uint32(0)
	for time.Now().Before(deadline) {
		select {
		case <-stop:
			goto done
		case <-pc:
			goto done
		default:
		}
		round++
		nonce := make([]byte, 8)
		binary.BigEndian.PutUint32(nonce[0:4], uint32(time.Now().UnixNano()/1e6))
		binary.BigEndian.PutUint32(nonce[4:8], round)
		pkt := p2pProbe(p2pTypeProbe, p.probeKey, nonce)
		mu.Lock()
		sent[string(nonce)] = time.Now()
		mu.Unlock()
		_, _ = p.conn.WriteToUDP(pkt, best)
		for _, ua := range targets {
			if ua.String() != best.String() {
				_, _ = p.conn.WriteToUDP(pkt, ua)
			}
		}
		time.Sleep(150 * time.Millisecond)
		if time.Now().After(settle) {
			mu.Lock()
			got := chosen
			mu.Unlock()
			if got != nil {
				finish()
				break
			}
		}
	}
done:
	finish()
	mu.Lock()
	ua := chosen
	mu.Unlock()
	p.mu.Lock()
	canceled := p.cancelPunch
	if !canceled && ua != nil {
		p.peerAddr = ua
	}
	p.mu.Unlock()
	if canceled || ua == nil {
		// 被取消（例如切去 UDP 中继）时，即便之前收到过探测包也不能覆盖 peerAddr 或返回成功
		return nil, errP2PTimeout
	}
	return ua, nil
}

func chooseAddr(list []*net.UDPAddr) *net.UDPAddr {
	// 优先 192.168 / 10 / 172.16-31，通常表示同一局域网
	for _, ua := range list {
		ip := ua.IP.To4()
		if ip == nil {
			continue
		}
		if ip[0] == 192 && ip[1] == 168 || ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) {
			return ua
		}
	}
	return list[0]
}

// p2pNonce 生成 12 字节 AES-GCM nonce：tid(4) | seq(4) | type(1)。
// tid 由发起方每条链路单调递增分配，同一方向的 (tid, type, seq) 组合不重复。
func p2pNonce(tid, seq uint32, tag byte) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[0:4], tid)
	binary.BigEndian.PutUint32(n[4:8], seq)
	n[11] = tag
	return n
}

// bumpCounterLocked 递增 32 位 nonce 计数器；回绕前永久锁死，绝不重用旧 nonce。
func bumpCounterLocked(ctr *uint32, dead *bool) (uint32, bool) {
	if *dead || *ctr == ^uint32(0) {
		*dead = true
		return 0, false
	}
	*ctr++
	return *ctr, true
}

func (p *P2P) nextTID() (uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := bumpCounterLocked(&p.tidCtr, &p.nonceDead)
	if !ok {
		return 0, errP2PBadFrame
	}
	return v, nil
}

func (p *P2P) makeFrame(typ byte, tid, seq uint32, payload []byte) ([]byte, error) {
	if !p.confirmed.Load() || p.sendAEAD == nil {
		return nil, errP2PAuth
	}
	nonceSeq := seq
	if typ == p2pTypeAck {
		// ACK 的确认号可能重复（重发确认），nonce 必须用独立自增序号防止 nonce 复用；
		// 自增序号写进帧头 seq 字段（openFrame 用它派生 nonce），真正的确认号放进加密 payload。
		p.mu.Lock()
		v, ok := bumpCounterLocked(&p.ackCtr, &p.nonceDead)
		p.mu.Unlock()
		if !ok {
			return nil, errP2PBadFrame
		}
		nonceSeq = v
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], seq)
		payload = append(b[:], payload...)
	}
	var aad [13]byte
	binary.BigEndian.PutUint32(aad[0:4], p2pMagic)
	aad[4] = typ
	binary.BigEndian.PutUint32(aad[5:9], tid)
	binary.BigEndian.PutUint32(aad[9:13], nonceSeq)
	out := append([]byte(nil), aad[:]...)
	out = p.sendAEAD.Seal(out, p2pNonce(tid, nonceSeq, typ), payload, aad[:])
	return out, nil
}

func (p *P2P) openFrame(b []byte) (typ byte, tid, seq uint32, payload []byte, err error) {
	if len(b) < 13+16 || binary.BigEndian.Uint32(b[:4]) != p2pMagic {
		return 0, 0, 0, nil, errP2PBadFrame
	}
	typ = b[4]
	tid = binary.BigEndian.Uint32(b[5:9])
	seq = binary.BigEndian.Uint32(b[9:13])
	if !p.confirmed.Load() || p.recvAEAD == nil {
		return 0, 0, 0, nil, errP2PAuth
	}
	payload, err = p.recvAEAD.Open(nil, p2pNonce(tid, seq, typ), b[13:], b[:13])
	if err != nil {
		return 0, 0, 0, nil, errP2PAuth
	}
	return typ, tid, seq, payload, nil
}

func (p *P2P) sendTo(ua *net.UDPAddr, typ byte, tid, seq uint32, payload []byte) error {
	frame, err := p.makeFrame(typ, tid, seq, payload)
	if err != nil {
		return err
	}
	if ua == nil {
		return errP2PTimeout
	}
	_, err = p.conn.WriteToUDP(frame, ua)
	return err
}

// SendStream 通过直连 UDP 发送一个完整字节流（Selective Repeat + AES-GCM）。
func (p *P2P) SendStream(data []byte, progress func(int64)) error {
	total := uint32((len(data) + p2pMaxChunk - 1) / p2pMaxChunk)
	if total == 0 {
		total = 1
	}
	return p.sendStreamGeneric(int64(len(data)), total, func(sq uint32, dst []byte) ([]byte, error) {
		off := int(sq) * p2pMaxChunk
		end := off + p2pMaxChunk
		if end > len(data) {
			end = len(data)
		}
		if off > end {
			off = end
		}
		return data[off:end], nil
	}, progress)
}

// SendFileRange 从文件 [start, start+length) 按需读取并发送，不把整个文件读进内存（大文件用）。
func (p *P2P) SendFileRange(f *os.File, start, length int64, progress func(int64)) error {
	if start < 0 || length < 0 {
		return errP2PBadFrame
	}
	total := uint32((length + p2pMaxChunk - 1) / p2pMaxChunk)
	if total == 0 {
		total = 1
	}
	return p.sendStreamGeneric(length, total, func(sq uint32, dst []byte) ([]byte, error) {
		rel := int64(sq) * p2pMaxChunk
		want := int64(p2pMaxChunk)
		if rem := length - rel; rem < want {
			want = rem
		}
		if want <= 0 {
			return dst[:0], nil
		}
		n, err := f.ReadAt(dst[:want], start+rel)
		if int64(n) == want {
			return dst[:n], nil
		}
		if err != nil {
			return nil, err
		}
		return nil, io.ErrUnexpectedEOF
	}, progress)
}

func (p *P2P) sendStreamGeneric(totalLen int64, total uint32, readChunk func(sq uint32, dst []byte) ([]byte, error), progress func(int64)) error {
	if total > p2pMaxChunks {
		return errP2PBadFrame
	}
	p.mu.Lock()
	ua := p.peerAddr
	p.mu.Unlock()
	if ua == nil {
		return errP2PTimeout
	}
	tid, err := p.nextTID()
	if err != nil {
		return err
	}
	meta := make([]byte, 0, 20)
	tid8 := make([]byte, 8)
	binary.BigEndian.PutUint64(tid8, uint64(tid))
	meta = append(meta, tid8...)
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], uint64(totalLen))
	meta = append(meta, lb[:]...)
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], total)
	meta = append(meta, cb[:]...)

	// 元数据握手：直到收到 meta-ack
	buf := make([]byte, 1500)
	metaDeadline := time.Now().Add(6 * time.Second)
	for {
		_ = p.sendTo(ua, p2pTypeMeta, tid, 0, meta)
		_ = p.conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		// Closing the owning session ends retries immediately. A closed
		// socket returns synchronously and cannot produce a later receipt.
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err == nil {
			if t, mt, _, _, derr := p.openFrame(buf[:n]); derr == nil && t == p2pTypeMAck && mt == tid {
				break
			}
		}
		if time.Now().After(metaDeadline) {
			return errP2PTimeout
		}
	}
	defer p.conn.SetReadDeadline(time.Time{})

	// Selective Repeat 滑动窗口：base 是最早未确认序号，next 是下一个首发序号。
	// ACK 携带 next(4B) + 其后 256 个序号的位图(32B)，只补发真正未确认的包，永不整窗回退。
	chunkBuf := make([]byte, p2pMaxChunk)
	sendOne := func(sq uint32) error {
		payload, err := readChunk(sq, chunkBuf)
		if err != nil {
			return err
		}
		return p.sendTo(ua, p2pTypeData, tid, sq, payload)
	}

	type pktState struct {
		acked    bool
		lastSent time.Time
	}
	st := make([]pktState, p2pWindow)
	base, next := uint32(0), uint32(0)
	const rto = 200 * time.Millisecond

	// 平滑定速 + AIMD：初始按链路类型选值；每秒根据重传比例微调，自动贴合对端/云限速甜点位
	rateBps := p.InitBps
	if rateBps <= 0 {
		if p.relayAddr != nil {
			rateBps = 360 * 1024 // UDP 中继默认贴 ~360KB/s（约 3Mbps 物理带宽）
		} else {
			rateBps = 4 * 1024 * 1024 // 直连从 4MB/s 起步，顺畅时每秒上浮
		}
	}
	interval := float64(time.Second) / rateBps
	nextSend := time.Now()
	winStart := time.Now()
	winSent, winRetrans := 0, 0
	paceOne := func() {
		nowP := time.Now()
		if nextSend.Before(nowP) {
			nextSend = nowP
		}
		wait := time.Until(nextSend)
		if wait > 0 {
			time.Sleep(wait)
		}
		nextSend = nextSend.Add(time.Duration(interval))
		if time.Since(nextSend) > 2*time.Duration(interval) {
			nextSend = time.Now().Add(time.Duration(interval))
		}
	}
	paceSend := func(sq uint32) error {
		paceOne()
		return sendOne(sq)
	}

	lastProg := time.Now()
	lastBase := base
	ackSeen := 0
	for base < total {
		now := time.Now()
		if time.Since(winStart) >= time.Second {
			if winSent > 0 {
				ratio := float64(winRetrans) / float64(winSent)
				if ratio > 0.12 || winRetrans > 120 {
					rateBps *= 0.8
					if rateBps < 100*1024 {
						rateBps = 100 * 1024
					}
				} else {
					maxBps := float64(8 * 1024 * 1024)
					if p.relayAddr == nil {
						maxBps = 80 * 1024 * 1024
					}
					rateBps *= 1.08
					if rateBps > maxBps {
						rateBps = maxBps
					}
				}
				interval = float64(time.Second) / rateBps
			}
			winStart = now
			winSent, winRetrans = 0, 0
		}
		if base != lastBase {
			lastBase = base
			lastProg = now
		} else if time.Since(lastProg) > 8*time.Second {
			return fmt.Errorf("send-stall base=%d/%d sentNext=%d ackFrames=%d", base, total, next, ackSeen)
		}
		// 1) 首发新包：每轮最多 8 个就进一轮 ACK 处理，平滑整形且持续读确认
		batch := 0
		for next < total && next-base < p2pWindow && batch < 8 {
			if err := paceSend(next); err != nil {
				return err
			}
			winSent++
			st[next%p2pWindow] = pktState{lastSent: now}
			next++
			batch++
		}

		// 2) 重传超时的未确认包（只补未确认项，单轮上限 16 个防重传风暴）
		limit := base + p2pWindow
		if limit > next {
			limit = next
		}
		resent := 0
		for sq := base; sq < limit && resent < 16; sq++ {
			idx := sq % p2pWindow
			if !st[idx].acked && now.Sub(st[idx].lastSent) >= rto {
				if err := paceSend(sq); err != nil {
					return err
				}
				st[idx].lastSent = now
				resent++
				winRetrans++
			}
		}

		// 3) 读 ACK：makeFrame 会在前 4B 放入确认号 seq，其后 4B 为冗余确认号、再后 32B 为 256 位位图
		_ = p.conn.SetReadDeadline(time.Now().Add(3 * time.Millisecond))
		for i := 0; i < 128; i++ {
			n, _, err := p.conn.ReadFromUDP(buf)
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if err != nil {
				break
			}
			t, mt, _, payload, derr := p.openFrame(buf[:n])
			ackSeen++
			if derr != nil || mt != tid || t != p2pTypeAck || len(payload) < 40 {
				continue
			}
			ackBase := binary.BigEndian.Uint32(payload[0:4])
			if ackBase > next {
				ackBase = next // 只接受我们确实首发过的包
			}
			for b := 0; b < 256; b++ {
				pk := ackBase + uint32(b)
				if pk < next && pk >= base {
					if payload[8+b/8]&(1<<uint(b%8)) != 0 {
						st[pk%p2pWindow].acked = true
					}
				}
			}
			if ackBase > base {
				for sq := base; sq < ackBase && sq < total; sq++ {
					st[sq%p2pWindow].acked = true
				}
			}
		}
		// 推进 base 到最早的未确认包（严格不超过已首发的 next，防止环形槽位复用读到旧确认位）
		for base < total && base < next && st[base%p2pWindow].acked {
			base++
		}
		if progress != nil {
			done := int64(base) * p2pMaxChunk
			if done > totalLen {
				done = totalLen
			}
			progress(done)
		}
	}
	return nil
}

// recvMeta 等待发送端的 meta 帧并回 meta-ack，返回 tid、总长度与分片数。
func (p *P2P) recvMeta(buf []byte) (uint32, int64, uint32, error) {
	var tid uint32
	var totalLen uint64
	var total uint32
	deadline := time.Now().Add(15 * time.Second)
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		// Closing the owning session ends retries immediately. A closed
		// socket returns synchronously and cannot produce a later receipt.
		if errors.Is(err, net.ErrClosed) {
			return 0, 0, 0, err
		}
		if err == nil {
			if t, mt, _, payload, derr := p.openFrame(buf[:n]); derr == nil && t == p2pTypeMeta && len(payload) >= 20 {
				tid = mt
				totalLen = binary.BigEndian.Uint64(payload[8:16])
				total = binary.BigEndian.Uint32(payload[16:20])
				_ = p.sendTo(p.peerAddrLocked(), p2pTypeMAck, tid, 0, nil)
				break
			}
		}
		if time.Now().After(deadline) {
			return 0, 0, 0, errP2PTimeout
		}
	}
	defer p.conn.SetReadDeadline(time.Time{})
	if total > p2pMaxChunks || totalLen < 0 || uint64(totalLen) > uint64(total)*p2pMaxChunk {
		return 0, 0, 0, errP2PBadFrame
	}
	return tid, int64(totalLen), total, nil
}

// recvDataLoop 接收数据分片并通过 put 写入（按分片绝对偏移 off），返回时已发完收尾 ACK。
func (p *P2P) recvDataLoop(buf []byte, tid uint32, totalLen int64, total uint32, put func(sq uint32, payload []byte, off int64) error, progress func(int64)) error {
	got := make([]bool, total)
	next := uint32(0)
	lastRcvProg := time.Now()
	lastNext := next
	rxAll, rxBad := 0, 0
	for next < total {
		if time.Since(lastRcvProg) > 8*time.Second {
			return fmt.Errorf("recv-stall next=%d/%d udpRx=%d gcmBad=%d", next, total, rxAll, rxBad)
		}
		_ = p.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		rxAll++
		t, mt, sq, payload, derr := p.openFrame(buf[:n])
		if derr != nil || mt != tid {
			rxBad++
			continue
		}
		if next != lastNext {
			lastNext = next
			lastRcvProg = time.Now()
		}
		switch t {
		case p2pTypeData:
			if sq < total && !got[sq] {
				off := int64(sq) * p2pMaxChunk
				if off+int64(len(payload)) <= totalLen {
					if perr := put(sq, payload, off); perr != nil {
						return perr
					}
					got[sq] = true
				}
			}
			for next < total && got[next] {
				next++
			}
			if ua := p.peerAddrLocked(); ua != nil {
				_ = p.sendTo(ua, p2pTypeAck, tid, next, buildAckBitmap(next, total, got))
			}
			if progress != nil {
				done := int64(next) * p2pMaxChunk
				if done > totalLen {
					done = totalLen
				}
				progress(done)
			}
		}
	}
	// 收尾：多发几次末尾 ACK 并短暂停留重答，避免最后一个 ACK 丢失导致发送方超时重传
	_ = p.conn.SetReadDeadline(time.Time{})
	lingerEnd := time.Now().Add(350 * time.Millisecond)
	ackCtr := 0
	for time.Now().Before(lingerEnd) {
		if ackCtr < 4 {
			if ua := p.peerAddrLocked(); ua != nil {
				_ = p.sendTo(ua, p2pTypeAck, tid, next, buildAckBitmap(next, total, got))
			}
			ackCtr++
		}
		_ = p.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		if errors.Is(err, net.ErrClosed) {
			break
		}
		if err != nil {
			continue
		}
		if t, mt, _, _, derr := p.openFrame(buf[:n]); derr == nil && t == p2pTypeData && mt == tid {
			if ua := p.peerAddrLocked(); ua != nil {
				_ = p.sendTo(ua, p2pTypeAck, tid, next, buildAckBitmap(next, total, got))
			}
		}
	}
	_ = p.conn.SetReadDeadline(time.Time{})
	return nil
}

// RecvStream 接收完整字节流到内存（小文件/兼容用途；大文件请用 RecvStreamTo）。
func (p *P2P) RecvStream(progress func(int64)) ([]byte, error) {
	buf := make([]byte, 1500)
	tid, totalLen, total, err := p.recvMeta(buf)
	if err != nil {
		return nil, err
	}
	out := make([]byte, totalLen)
	if err := p.recvDataLoop(buf, tid, totalLen, total, func(sq uint32, payload []byte, off int64) error {
		copy(out[off:], payload)
		return nil
	}, progress); err != nil {
		return nil, err
	}
	return out, nil
}

// RecvStreamTo 接收字节流并通过 WriteAt 写入目标（base 为起始绝对偏移），不把整个流放进内存。
// 适用于大文件与分段并发下载。
func (p *P2P) RecvStreamTo(w io.WriterAt, base int64, progress func(int64)) (int64, error) {
	buf := make([]byte, 1500)
	tid, totalLen, total, err := p.recvMeta(buf)
	if err != nil {
		return 0, err
	}
	if err := p.recvDataLoop(buf, tid, totalLen, total, func(sq uint32, payload []byte, off int64) error {
		_, werr := w.WriteAt(payload, base+off)
		return werr
	}, progress); err != nil {
		return 0, err
	}
	return totalLen, nil
}

func buildAckBitmap(next, total uint32, got []bool) []byte {
	b := make([]byte, 36) // 4B 连续确认号 + 32B 位图（覆盖其后 256 个序号）
	binary.BigEndian.PutUint32(b[0:4], next)
	for i := 0; i < 256; i++ {
		sq := next + uint32(i)
		if sq < total && int(sq) < len(got) && got[sq] {
			b[4+i/8] |= 1 << uint(i%8)
		}
	}
	return b
}

func (p *P2P) peerAddrLocked() *net.UDPAddr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.peerAddr
}

func (p *P2P) UDPSocket() *net.UDPConn { return p.conn }

// IsP2PTimeout distinguishes transport timeouts from protocol and disk errors.
func IsP2PTimeout(err error) bool { return errors.Is(err, errP2PTimeout) }
