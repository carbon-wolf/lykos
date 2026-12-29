package common

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// 应用层信封加密（参考 Sliver 的 envelope）：在 WSS/TLS 之外再加密一层业务帧。
// 这样即使 TLS 在前置（nginx/CDN）终结，nginx 到 ctld 之间以及被抓到的 WS 帧也只是密文。
//
// 握手：客户端在 WS 升级请求里带 X-CT-Pub（base64 的 32 字节临时 X25519 公钥），
// 服务端在升级成功后立刻回发一个 32 字节裸公钥帧，之后所有业务帧都是密文。
// 会话密钥：X25519 ECDH 共享秘密 + HKDF-SHA256(salt=SHA256(clientPub||serverPub))，
// 双向分开派生（c2s / s2c）。每帧 = 8 字节递增序号 + AES-256-GCM(明文)，nonce 由序号派生。
// 接收方要求序号严格递增 → 重放旧帧直接被拒。

// GenerateKeyPair 生成临时 X25519 密钥对，返回私钥与 32 字节公钥。
func GenerateKeyPair() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func hkdfExpand(prk []byte, info string, n int) []byte {
	var out []byte
	var prev []byte
	for counter := byte(1); len(out) < n; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write([]byte(info))
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// Session 是一条连接方向独立的信封会话。Seal/Open 并发安全；序号由内部维护。
type Session struct {
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD

	wmu  sync.Mutex
	wctr uint64

	rmu  sync.Mutex
	rctr uint64
}

// NewSession 从临时私钥与两端公钥派生本端会话密钥。
// serverPub/clientPub 为握手两端各自交换过的公钥（顺序固定：client 在前，server 在后）。
func NewSession(myPriv *ecdh.PrivateKey, serverPub, clientPub []byte, isServer bool) (*Session, error) {
	peerPub := serverPub
	if isServer {
		peerPub = clientPub
	}
	if len(serverPub) != 32 || len(clientPub) != 32 {
		return nil, errors.New("bad pubkey size")
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	shared, err := myPriv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	salt := sha256.Sum256(append(append([]byte(nil), clientPub...), serverPub...))
	mac := hmac.New(sha256.New, salt[:])
	mac.Write(shared)
	prk := mac.Sum(nil)

	c2s, err := newAEAD(hkdfExpand(prk, "wa-c2-v1 c2s", 32))
	if err != nil {
		return nil, err
	}
	s2c, err := newAEAD(hkdfExpand(prk, "wa-c2-v1 s2c", 32))
	if err != nil {
		return nil, err
	}
	s := &Session{}
	if isServer {
		s.sendAEAD, s.recvAEAD = s2c, c2s
	} else {
		s.sendAEAD, s.recvAEAD = c2s, s2c
	}
	return s, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func ctrNonce(ctr uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// Seal 加密并带上序号前缀。wctr 从 1 开始，重连即新 Session（新密钥、序号归零）。
func (s *Session) Seal(b []byte) []byte {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.wctr++
	nonce := ctrNonce(s.wctr)
	ct := s.sendAEAD.Seal(nil, nonce, b, nil)
	out := make([]byte, 8, 8+len(ct))
	binary.BigEndian.PutUint64(out, s.wctr)
	return append(out, ct...)
}

// Open 解密并校验序号严格递增（防重放、防重排）。
func (s *Session) Open(b []byte) ([]byte, error) {
	if len(b) < 8+12 {
		return nil, errors.New("short envelope frame")
	}
	ctr := binary.BigEndian.Uint64(b[:8])
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if ctr <= s.rctr {
		return nil, errors.New("replay/old counter")
	}
	nonce := ctrNonce(ctr)
	pt, err := s.recvAEAD.Open(nil, nonce, b[8:], nil)
	if err != nil {
		return nil, err
	}
	s.rctr = ctr
	return pt, nil
}
