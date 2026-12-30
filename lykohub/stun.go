package main

import (
	"encoding/binary"
	"log"
	"net"
)

// startSTUN 在 addr 上启动 UDP 服务：同一端口同时提供标准 RFC 5389 STUN 与 UDP 数据中继（TURN-lite）。
// STUN 报文：20+ 字节、type=0x0001、magic cookie=0x2112A442；中继控制包为 'WGR1' 头
// （JOIN 54 字节含 HMAC 票据，LEAVE/ACK 22 字节）；其余报文交给中继按来源地址做房间转发
// （未命中房间的报文直接丢弃）。secret 用于校验 JOIN 票据。
func startSTUN(addr string, secret []byte) func() {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Printf("stun: bad addr %q: %v", addr, err)
		return func() {}
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		log.Printf("stun: listen %s failed: %v", addr, err)
		return func() {}
	}
	_ = c.SetReadBuffer(16 << 20)
	_ = c.SetWriteBuffer(16 << 20)
	rl := newUDPRelay(secret)
	rl.conn = c
	log.Printf("stun + udp-relay listening on %s", addr)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, ra, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 20 && binary.BigEndian.Uint16(buf[0:2]) == 0x0001 && binary.BigEndian.Uint32(buf[4:8]) == 0x2112A442 {
				if rl.allowCtrl(ra) {
					_, _ = c.WriteToUDP(buildSTUNResponse(buf[:n], ra), ra)
				}
				continue
			}
			if isRelayControl(buf[:n]) {
				if rl.allowCtrl(ra) {
					rl.handleCtrl(buf[:n], ra)
				}
				continue
			}
			rl.handleData(buf[:n], n, ra)
		}
	}()
	return func() { _ = c.Close() }
}

func buildSTUNResponse(req []byte, ra *net.UDPAddr) []byte {
	var attr []byte
	// XOR-MAPPED-ADDRESS
	ip4 := ra.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(0, 0, 0, 0).To4()
	}
	port := uint16(ra.Port) ^ 0x2112
	var xip [4]byte
	cookie := uint32(0x2112A442)
	for i := 0; i < 4; i++ {
		xip[i] = ip4[i] ^ byte((cookie>>uint(24-8*i))&0xff)
	}
	// 0x0020, len 8, reserved(0)+family(1), xor port(2), xor ip(4) 共 12 字节
	attr = append(attr, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, byte(port>>8), byte(port), xip[0], xip[1], xip[2], xip[3])
	// MAPPED-ADDRESS 0x0001 (兼容旧客户端) 同样 12 字节
	p := uint16(ra.Port)
	attr = append(attr, 0x00, 0x01, 0x00, 0x08, 0x00, 0x01, byte(p>>8), byte(p), ip4[0], ip4[1], ip4[2], ip4[3])

	resp := make([]byte, 20, 20+len(attr))
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(resp[4:8], 0x2112A442)
	copy(resp[8:20], req[8:20])
	return append(resp, attr...)
}
