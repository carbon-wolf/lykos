package common

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"time"
)

// UDP 中继 JOIN 短期票据与控制帧格式。
//
// 票据由 lykohub 用仅 hub 与中继进程共享的 relaySecret 签发，经已认证的 TLS 控制面
// 经 p2p 信令下发给控制端与节点端；UDP 中继 JOIN 必须携带与 (room, side) 绑定且
// 未过期的票据，否则直接丢弃，防止公网未知主机随意建房/白嫖带宽。
//
// 线格式（base64.RawURLEncoding 编码后固定 32 字节 ASCII）：
//
//	[expiry unix seconds: 8 字节大端][HMAC-SHA256 截断 16 字节]
//
// HMAC 输入：固定域分隔前缀 || room(16) || side(1) || expiry(8)。
const (
	// RelayTicketTTL 是票据有效期（自签发起的绝对过期时间）。
	RelayTicketTTL = 2 * time.Minute
	// RelayTicketSize 是编码后的票据字符串/字节长度。
	RelayTicketSize = 32
	relayTicketRaw  = 8 + 16
	relayTicketMAC  = 16
)

// UDP 中继控制帧协议常量（common 为唯一来源）。
// 控制帧：magic "WGR1" (4) + cmd (1) + room (16) + side/flag (1) = 22 字节；
// JOIN 额外附带 32 字节票据，共 54 字节；LEAVE 与 JOIN_ACK 保持 22 字节。
const (
	RelayMagic           = "WGR1"
	RelayCmdJoin    byte = 1
	RelayCmdJoinAck byte = 2
	RelayCmdLeave   byte = 3
	RelayCtrlSize        = 22
	RelayJoinSize        = RelayCtrlSize + RelayTicketSize
)

var relayTicketDomain = []byte("lykos-relay-ticket-v1\x00")

func relayTicketMACCalc(secret, room []byte, side byte, exp int64) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(relayTicketDomain)
	mac.Write(room)
	mac.Write([]byte{side})
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], uint64(exp))
	mac.Write(eb[:])
	return mac.Sum(nil)[:relayTicketMAC]
}

// SignRelayTicket 为指定 room/side 签发在 expiry 过期的票据。
// secret 为空或 room 不是 16 字节时返回空字符串（fail-closed）。
func SignRelayTicket(secret, room []byte, side byte, expiry time.Time) string {
	if len(secret) == 0 || len(room) != 16 {
		return ""
	}
	exp := expiry.Unix()
	if exp <= 0 {
		return ""
	}
	var raw [relayTicketRaw]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(exp))
	copy(raw[8:], relayTicketMACCalc(secret, room, side, exp))
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func parseRelayTicket(secret, room []byte, side byte, ticket string) (int64, bool) {
	if len(secret) == 0 || len(room) != 16 || len(ticket) != RelayTicketSize {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(raw) != relayTicketRaw {
		return 0, false
	}
	exp := int64(binary.BigEndian.Uint64(raw[:8]))
	if exp <= 0 {
		return 0, false
	}
	want := relayTicketMACCalc(secret, room, side, exp)
	if subtle.ConstantTimeCompare(raw[8:], want) != 1 {
		return 0, false
	}
	return exp, true
}

// VerifyRelayTicket 校验票据签名、room/side 绑定与有效期（now 必须早于 expiry）。
func VerifyRelayTicket(secret, room []byte, side byte, ticket string, now time.Time) bool {
	exp, ok := parseRelayTicket(secret, room, side, ticket)
	return ok && now.Before(time.Unix(exp, 0))
}

// VerifyRelayTicketMAC 仅校验票据签名与 room/side 绑定（不检查过期）。
// 仅用于已绑定同一来源 IP 的既有房间做 JOIN 保活刷新；首次建房/首次绑定仍必须使用未过期票据。
func VerifyRelayTicketMAC(secret, room []byte, side byte, ticket string) bool {
	_, ok := parseRelayTicket(secret, room, side, ticket)
	return ok
}

// RelayJoinPacket 构造携带票据的 JOIN 控制帧（54 字节）。
func RelayJoinPacket(room [16]byte, side byte, ticket string) []byte {
	b := make([]byte, RelayJoinSize)
	copy(b[0:4], RelayMagic)
	b[4] = RelayCmdJoin
	copy(b[5:21], room[:])
	b[21] = side
	copy(b[RelayCtrlSize:RelayJoinSize], ticket)
	return b
}

// RelayLeavePacket 构造 LEAVE 控制帧（22 字节）。
func RelayLeavePacket(room [16]byte) []byte {
	b := make([]byte, RelayCtrlSize)
	copy(b[0:4], RelayMagic)
	b[4] = RelayCmdLeave
	copy(b[5:21], room[:])
	return b
}

// RelayAckPacket 构造 JOIN_ACK 控制帧（22 字节）。
func RelayAckPacket(room [16]byte, ready bool) []byte {
	b := make([]byte, RelayCtrlSize)
	copy(b[0:4], RelayMagic)
	b[4] = RelayCmdJoinAck
	copy(b[5:21], room[:])
	if ready {
		b[21] = 1
	}
	return b
}

// ParseRelayControl 解析中继控制帧。JOIN 必须恰好为 54 字节（含票据），
// LEAVE 必须恰好为 22 字节；其余（含旧版 22 字节 JOIN）返回 ok=false。
func ParseRelayControl(b []byte) (cmd byte, room [16]byte, side byte, ticket string, ok bool) {
	if len(b) < RelayCtrlSize || string(b[0:4]) != RelayMagic {
		return 0, room, 0, "", false
	}
	cmd = b[4]
	switch cmd {
	case RelayCmdJoin:
		if len(b) != RelayJoinSize {
			return 0, room, 0, "", false
		}
		ticket = string(b[RelayCtrlSize:RelayJoinSize])
	case RelayCmdLeave:
		if len(b) != RelayCtrlSize {
			return 0, room, 0, "", false
		}
	default:
		return 0, room, 0, "", false
	}
	copy(room[:], b[5:21])
	side = b[21]
	return cmd, room, side, ticket, true
}
