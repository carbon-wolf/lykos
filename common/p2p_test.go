package common

import (
	"bytes"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"
)

func handshakeP2P(t *testing.T, initiator, responder *P2P) {
	t.Helper()
	m1, err := initiator.StartHandshake()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := responder.HandshakeStep(m1)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := initiator.HandshakeStep(m2)
	if err != nil {
		t.Fatal(err)
	}
	if err := responder.ConfirmHandshake(m3); err != nil {
		t.Fatal(err)
	}
	if !initiator.HandshakeReady() || !responder.HandshakeReady() {
		t.Fatal("handshake did not complete")
	}
}

func newPair(t *testing.T) (*P2P, *P2P) {
	t.Helper()
	a, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewP2P(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestP2PHandshakeRejectsTamperedMessages(t *testing.T) {
	// 篡改 m1（发起方公钥）：发起方校验响应方确认 MAC 时必须失败。
	a, b := newPair(t)
	m1, err := a.StartHandshake()
	if err != nil {
		t.Fatal(err)
	}
	if len(m1) != p2pHSMsg1Len || m1[0] != p2pHSVersion {
		t.Fatalf("unexpected m1 format: len=%d version=%d", len(m1), m1[0])
	}
	bad1 := append([]byte(nil), m1...)
	bad1[len(bad1)-1] ^= 0x01
	m2, err := b.HandshakeStep(bad1)
	if err != nil {
		t.Fatalf("responder returned early error: %v", err)
	}
	if _, err := a.HandshakeStep(m2); err == nil {
		t.Fatal("initiator accepted handshake with tampered message 1")
	}
	if a.HandshakeReady() {
		t.Fatal("initiator marked ready after failed confirmation")
	}

	// 篡改 m2 内的响应方公钥：发起方必须失败。
	a2, b2 := newPair(t)
	m1, _ = a2.StartHandshake()
	m2, _ = b2.HandshakeStep(m1)
	bad2a := append([]byte(nil), m2...)
	bad2a[1] ^= 0x01
	if _, err := a2.HandshakeStep(bad2a); err == nil {
		t.Fatal("initiator accepted tampered responder public key")
	}

	// 篡改 m2 内的确认 MAC：发起方必须失败。
	a3, b3 := newPair(t)
	m1, _ = a3.StartHandshake()
	m2, _ = b3.HandshakeStep(m1)
	bad2b := append([]byte(nil), m2...)
	bad2b[len(bad2b)-1] ^= 0x01
	if _, err := a3.HandshakeStep(bad2b); err == nil {
		t.Fatal("initiator accepted tampered responder confirmation")
	}

	// 篡改 m3（发起方确认）：响应方 ConfirmHandshake 必须失败且不可再用。
	a4, b4 := newPair(t)
	m1, _ = a4.StartHandshake()
	m2, _ = b4.HandshakeStep(m1)
	m3, err := a4.HandshakeStep(m2)
	if err != nil {
		t.Fatal(err)
	}
	bad3 := append([]byte(nil), m3...)
	bad3[len(bad3)-1] ^= 0x01
	if err := b4.ConfirmHandshake(bad3); err == nil {
		t.Fatal("responder accepted tampered initiator confirmation")
	}
	if b4.HandshakeReady() {
		t.Fatal("responder marked ready after failed confirmation")
	}
	if err := b4.ConfirmHandshake(m3); err == nil {
		t.Fatal("responder accepted confirmation after it had failed")
	}
}

func TestP2PHandshakeVersionAndLength(t *testing.T) {
	// 每个子用例都用新实例，避免 hsFailed 短路掩盖版本/长度校验本身。
	_, b1 := newPair(t)
	wrongVer := make([]byte, p2pHSMsg1Len)
	wrongVer[0] = 0x01
	if _, err := b1.HandshakeStep(wrongVer); err == nil {
		t.Fatal("responder accepted wrong handshake version")
	}

	// 旧版对端只发送 32 字节裸公钥：必须被版本/长度校验拒绝。
	_, b2 := newPair(t)
	if _, err := b2.HandshakeStep(make([]byte, 32)); err == nil {
		t.Fatal("responder accepted legacy unversioned handshake message")
	}

	a3, _ := newPair(t)
	if _, err := a3.HandshakeStep(make([]byte, 32)); err == nil {
		t.Fatal("initiator accepted handshake before StartHandshake / legacy ack")
	}

	a4, _ := newPair(t)
	if _, err := a4.StartHandshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := a4.HandshakeStep(make([]byte, 32)); err == nil {
		t.Fatal("initiator accepted legacy 32-byte ack")
	}

	a5, _ := newPair(t)
	if _, err := a5.StartHandshake(); err != nil {
		t.Fatal(err)
	}
	badM2 := make([]byte, p2pHSMsg2Len)
	badM2[0] = 0x01
	if _, err := a5.HandshakeStep(badM2); err == nil {
		t.Fatal("initiator accepted message with wrong version")
	}
}

func TestP2PHandshakeIdempotentAndConcurrentReady(t *testing.T) {
	a, b := newPair(t)
	m1, err := a.StartHandshake()
	if err != nil {
		t.Fatal(err)
	}
	m2a, err := b.HandshakeStep(m1)
	if err != nil {
		t.Fatal(err)
	}
	m2b, err := b.HandshakeStep(m1) // 重复 m1 幂等
	if err != nil || !bytes.Equal(m2a, m2b) {
		t.Fatalf("responder repeat not idempotent: err=%v equal=%v", err, bytes.Equal(m2a, m2b))
	}
	m3, err := a.HandshakeStep(m2a)
	if err != nil {
		t.Fatal(err)
	}
	m3again, err := a.HandshakeStep(m2a) // 发起方重复 ack 幂等
	if err != nil || m3again != nil {
		t.Fatalf("initiator repeat not idempotent: err=%v out=%v", err, m3again)
	}
	if err := b.ConfirmHandshake(m3); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmHandshake(m3); err != nil {
		t.Fatalf("confirm repeat not idempotent: %v", err)
	}
	// 并发读取 HandshakeReady 不应触发 data race。
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if !a.HandshakeReady() || !b.HandshakeReady() {
					t.Errorf("unexpected not-ready")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestP2PRejectsFrameBeforeHandshake(t *testing.T) {
	p, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.makeFrame(p2pTypeData, 1, 0, []byte("x")); err == nil {
		t.Fatal("makeFrame succeeded before handshake")
	}
	if _, _, _, _, err := p.openFrame(make([]byte, 40)); err == nil {
		t.Fatal("openFrame succeeded before handshake")
	}

	// 响应方只完成了本地派生但未收到确认前，不得收发加密帧。
	a, b := newPair(t)
	m1, _ := a.StartHandshake()
	if _, err := b.HandshakeStep(m1); err != nil {
		t.Fatal(err)
	}
	if b.HandshakeReady() {
		t.Fatal("responder ready before confirmation")
	}
	if _, err := b.makeFrame(p2pTypeData, 1, 0, []byte("x")); err == nil {
		t.Fatal("responder sent frame before confirmation")
	}
}

func TestP2POpenFrameTamper(t *testing.T) {
	a, b := newPair(t)
	handshakeP2P(t, a, b)
	fr, err := a.makeFrame(p2pTypeData, 1, 7, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), fr...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, _, _, err := b.openFrame(tampered); err == nil {
		t.Fatal("tampered frame accepted")
	}
	typ, tid, seq, payload, err := b.openFrame(fr)
	if err != nil || typ != p2pTypeData || tid != 1 || seq != 7 || string(payload) != "hello" {
		t.Fatalf("openFrame: typ=%d tid=%d seq=%d payload=%q err=%v", typ, tid, seq, payload, err)
	}
	// 方向密钥分离：c2s 帧不能用发起方自己的接收密钥解开。
	if _, _, _, _, err := a.openFrame(fr); err == nil {
		t.Fatal("initiator opened its own c2s frame with the s2c key")
	}
	// 反向帧必须可用 s2c 正确打开。
	frBack, err := b.makeFrame(p2pTypeData, 1, 0, []byte("pong"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, payload, err := a.openFrame(frBack); err != nil || string(payload) != "pong" {
		t.Fatalf("s2c frame failed: payload=%q err=%v", payload, err)
	}
	// 不同 tid / type / seq 的 nonce 互不相同。
	n := func(tid, seq uint32, typ byte) string { return string(p2pNonce(tid, seq, typ)) }
	if n(1, 7, p2pTypeData) == n(1, 7, p2pTypeAck) ||
		n(1, 7, p2pTypeData) == n(2, 7, p2pTypeData) ||
		n(1, 7, p2pTypeData) == n(1, 8, p2pTypeData) {
		t.Fatal("nonce collision in p2pNonce")
	}
}

func TestP2PNonceCounterExhaustion(t *testing.T) {
	// tid 计数器到达上限后永久拒绝，不再回绕复用旧 nonce。
	p, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.tidCtr = ^uint32(0)
	if _, err := p.nextTID(); err == nil {
		t.Fatal("nextTID succeeded at counter limit")
	}
	if !p.nonceDead {
		t.Fatal("nonceDead not set after tid exhaustion")
	}
	if _, err := p.nextTID(); err == nil {
		t.Fatal("nextTID succeeded after exhaustion")
	}

	// ACK 计数器同理。
	a, b := newPair(t)
	handshakeP2P(t, a, b)
	a.ackCtr = ^uint32(0)
	if _, err := a.makeFrame(p2pTypeAck, 1, 0, []byte("ack")); err == nil {
		t.Fatal("ACK frame succeeded at counter limit")
	}
	if !a.nonceDead {
		t.Fatal("nonceDead not set after ack exhaustion")
	}
	if _, err := a.nextTID(); err == nil {
		t.Fatal("nextTID succeeded after ack exhaustion")
	}
}

func TestP2PDirectTransfer(t *testing.T) {
	a, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewP2P(false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	handshakeP2P(t, a, b)

	candsB := LocalCands(b.Port())
	candsA := LocalCands(a.Port())
	if len(candsB) == 0 || len(candsA) == 0 {
		t.Skip("no non-loopback IPv4 interface")
	}

	type res struct {
		data []byte
		err  error
	}
	done := make(chan res, 1)
	go func() {
		if _, err := b.Punch(candsA, 4*time.Second); err != nil {
			done <- res{err: err}
			return
		}
		got, err := b.RecvStream(nil)
		done <- res{data: got, err: err}
	}()

	if _, err := a.Punch(candsB, 4*time.Second); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 300*1024)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := a.SendStream(data, nil); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !bytes.Equal(data, r.data) {
		t.Fatalf("data mismatch: sent %d bytes, got %d bytes", len(data), len(r.data))
	}
}

func TestP2PUDPURelayLocal(t *testing.T) {
	hostIP := net.ParseIP("127.0.0.1")
	for _, c := range LocalCands(0) {
		h, _, _ := net.SplitHostPort(c.Addr)
		hostIP = net.ParseIP(h)
		break
	}
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	roomID := make([]byte, 16)
	_, _ = rand.Read(roomID)
	var mu sync.Mutex
	var addrs [2]*net.UDPAddr
	ready := make(chan struct{})
	forwarded := 0
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == RelayJoinSize && string(buf[0:4]) == RelayMagic && buf[4] == RelayCmdJoin {
				side := int(buf[21]) - 1
				ack := make([]byte, RelayCtrlSize)
				copy(ack, buf[:21])
				ack[4] = RelayCmdJoinAck
				mu.Lock()
				addrs[side] = from
				if addrs[0] != nil && addrs[1] != nil {
					ack[21] = 1
				}
				a1, a2 := addrs[0], addrs[1]
				mu.Unlock()
				_, _ = srv.WriteToUDP(ack, from)
				if a1 != nil && a2 != nil {
					select {
					case <-ready:
					default:
						close(ready)
					}
				}
				continue
			}
			mu.Lock()
			var dst *net.UDPAddr
			if addrs[0] != nil && from.String() == addrs[0].String() {
				dst = addrs[1]
			} else if addrs[1] != nil && from.String() == addrs[1].String() {
				dst = addrs[0]
			}
			mu.Unlock()
			if dst != nil {
				// 确定性约 4% 丢包（每 25 帧丢 1 帧；前 16 帧放行以完成握手/元数据建立）
				// 压测 Selective Repeat 重传，同时避免随机序列导致 CI 偶发停滞。
				forwarded++
				if forwarded > 16 && forwarded%25 == 0 {
					continue
				}
				_, _ = srv.WriteToUDP(buf[:n], dst)
			}
		}
	}()

	a, err := NewP2P(true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewP2P(false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	handshakeP2P(t, a, b)
	srvAddr := net.JoinHostPort(hostIP.String(), itoa(srv.LocalAddr().(*net.UDPAddr).Port))
	a.InitBps = 4 * 1024 * 1024
	secret := []byte("0123456789abcdef0123456789abcdef")
	exp := time.Now().Add(RelayTicketTTL)
	ticketA := SignRelayTicket(secret, roomID, 1, exp)
	ticketB := SignRelayTicket(secret, roomID, 2, exp)
	if err := a.SetupRelay(srvAddr, roomID, 1, ticketA); err != nil {
		t.Fatal(err)
	}
	if err := b.SetupRelay(srvAddr, roomID, 2, ticketB); err != nil {
		t.Fatal(err)
	}
	bJoin := make(chan error, 1)
	go func() { bJoin <- b.JoinRelay(5 * time.Second) }()
	if err := a.JoinRelay(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := <-bJoin; err != nil {
		t.Fatal(err)
	}

	data := make([]byte, 600*1024+123)
	_, _ = rand.Read(data)
	type res struct {
		b   []byte
		err error
	}
	done := make(chan res, 1)
	go func() {
		got, rerr := b.RecvStream(nil)
		done <- res{got, rerr}
	}()
	start := time.Now()
	if err := a.SendStream(data, nil); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !bytes.Equal(data, r.b) {
		t.Fatalf("mismatch: %d vs %d", len(data), len(r.b))
	}
	t.Logf("relayed %d bytes (~4%% deterministic loss) in %v (%.2f MB/s)", len(data), time.Since(start), float64(len(data))/time.Since(start).Seconds()/1e6)
}
