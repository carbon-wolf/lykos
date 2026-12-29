package common

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// TokenWindow 是 X-CT-Token 的有效期（秒），同时用于服务端时钟偏差容忍。
const TokenWindow = 300

// MakeToken 生成一次性会话令牌：<unix秒>-<随机nonce>-<HMAC-SHA256(key, "ts-nonce")>。
func MakeToken(keyHex string) string {
	key, _ := hex.DecodeString(keyHex)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nb := make([]byte, 8)
	_, _ = rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(ts + "-" + nonce))
	return ts + "-" + nonce + "-" + hex.EncodeToString(mac.Sum(nil))
}
