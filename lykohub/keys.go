package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	wa "github.com/carbon-wolf/lykos/common"
)

// 凭据模型（Sliver 式按目标下发凭据）：
//   - `-auth` 传入的 hex key：仅对 ctrl 角色有效（控制端专用），便于集中轮换而不断开全部 agent。
//   - `-keysfile`（默认 /etc/ctld/keys）：每行 `<hexkey> <role> <label>`，role 为 agent/ctrl/both。
//     每次构建可为每台目标生成独立 key 并写入此文件（角色 agent）；泄漏一台只吊销那一行即可。
//   - key 的 role 与请求角色（X-CT-Role）匹配才允许通过；nonce 防重放缓存为全局共享。

type keyEntry struct {
	key    []byte
	hexStr string // 原始 hex 文本（前缀用于展示/吊销匹配）
	role   string
	label  string
	static bool
}

type keyInfo struct {
	Label  string `json:"label"`
	Role   string `json:"role"`
	Prefix string `json:"prefix"`
	Where  string `json:"where"`
}

type tokenChecker struct {
	static []keyEntry
	file   string

	mu   sync.Mutex
	seen map[string]int64
}

func parseKeyLine(line string, isStatic bool) (keyEntry, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return keyEntry{}, false
	}
	f := strings.Fields(line)
	role := "both"
	label := "static"
	rest := ""
	if !isStatic {
		if len(f) < 1 {
			return keyEntry{}, false
		}
		if len(f) >= 2 {
			role = strings.ToLower(f[1])
		}
		if len(f) >= 3 {
			label = strings.Join(f[2:], " ")
		}
		rest = f[0]
	} else {
		role = "ctrl"
		rest = f[0]
	}
	if role != "agent" && role != "ctrl" && role != "ctrl-ro" && role != "both" {
		return keyEntry{}, false
	}
	kb, err := hex.DecodeString(rest)
	if err != nil || len(kb) < 16 {
		return keyEntry{}, false
	}
	p := rest
	if len(p) > 8 {
		p = p[:8]
	}
	return keyEntry{key: kb, hexStr: rest, role: role, label: label, static: isStatic}, true
}

func parseKeyFile(b []byte) []keyEntry {
	var out []keyEntry
	for _, ln := range strings.Split(string(b), "\n") {
		if e, ok := parseKeyLine(ln, false); ok {
			out = append(out, e)
		}
	}
	return out
}

func sameKeySnapshot(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
}

// 打开路径后取句柄的元数据。Windows 的 os.Stat(path) 可能延迟按路径读取文件身份，
// 因此不能用它替代句柄快照。
func openKeyFile(path string) (*os.File, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("keysfile must be a regular file")
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// readKeySnapshot owns f. The path must still resolve to the same unchanged
// file after parsing; never attach metadata from a replacement to these bytes.
func readKeySnapshot(path string, f *os.File, before os.FileInfo) ([]keyEntry, bool) {
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil || int64(len(b)) != before.Size() {
		return nil, false
	}
	entries := parseKeyFile(b)
	after, err := f.Stat()
	if err != nil || !sameKeySnapshot(before, after) {
		return nil, false
	}
	current, info, err := openKeyFile(path)
	if err != nil {
		return nil, false
	}
	defer current.Close()
	if !sameKeySnapshot(after, info) {
		return nil, false
	}
	return entries, true
}

func (t *tokenChecker) currentEntries() []keyEntry {
	file := t.readFileEntriesFresh()
	out := make([]keyEntry, 0, len(t.static)+len(file))
	out = append(out, t.static...)
	return append(out, file...)
}

func (t *tokenChecker) readFileEntriesFresh() []keyEntry {
	// Avoid observing a partial update from this process; external changes
	// are still subject to the snapshot checks below.
	keyFileMu.Lock()
	defer keyFileMu.Unlock()
	for range 3 {
		f, before, err := openKeyFile(t.file)
		if err != nil {
			return nil
		}
		entries, stable := readKeySnapshot(t.file, f, before)
		if stable {
			return entries
		}
	}
	return nil
}

func (t *tokenChecker) listKeys() []keyInfo {
	res := make([]keyInfo, 0, 8)
	for _, e := range t.currentEntries() {
		where := "file"
		if e.static {
			where = "static(-auth)"
		}
		p := e.hexStr
		if len(p) > 8 {
			p = p[:8]
		}
		res = append(res, keyInfo{Label: e.label, Role: e.role, Prefix: p, Where: where})
	}
	return res
}

var keyFileMu sync.Mutex

func sanitizeLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		case r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// addKey 往 keysfile 追加一条 agent（或指定）key：keyHex 为空则随机生成。返回完整 hex key。
func (t *tokenChecker) addKey(keyHex, role, label string) (string, string, error) {
	if role == "" {
		role = "agent"
	}
	label = sanitizeLabel(label)
	if label == "" {
		label = "gen-" + strconv.FormatInt(time.Now().Unix(), 10)
	}
	if keyHex = strings.TrimSpace(keyHex); keyHex == "" {
		kb := make([]byte, 32)
		if _, err := rand.Read(kb); err != nil {
			return "", "", err
		}
		keyHex = hex.EncodeToString(kb)
	} else {
		b, err := hex.DecodeString(keyHex)
		if err != nil || len(b) < 16 {
			return "", "", errors.New("key must be hex >= 16 bytes")
		}
		keyHex = strings.ToLower(keyHex)
	}
	keyFileMu.Lock()
	defer keyFileMu.Unlock()
	f, err := os.OpenFile(t.file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if _, err := f.WriteString(keyHex + " " + role + " " + label + "\n"); err != nil {
		return "", "", err
	}
	_ = f.Chmod(0600)
	return keyHex, label, nil
}

// revoke 只删除 keysfile 中的条目（不动 -auth 的静态控制端 key），按完整 hex 或 label 或前缀匹配。
func (t *tokenChecker) revoke(idOrPrefix string) (int, error) {
	idOrPrefix = strings.TrimSpace(idOrPrefix)
	if idOrPrefix == "" {
		return 0, nil
	}
	raw, err := os.ReadFile(t.file)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var kept []string
	removed := 0
	for _, ln := range strings.Split(string(raw), "\n") {
		if e, ok := parseKeyLine(ln, false); ok {
			match := e.label == idOrPrefix || strings.HasPrefix(e.hexStr, strings.ToLower(idOrPrefix))
			if match {
				removed++
				continue
			}
		}
		kept = append(kept, strings.TrimRight(ln, "\r"))
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	tmp := t.file + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, t.file); err != nil {
		return 0, err
	}
	return removed, nil
}

// verify 校验一次性 HMAC 令牌：时间窗 + 签名匹配某把允许该角色的 key + nonce 未用过。
func (t *tokenChecker) verify(tok string, reqRole string, now time.Time) bool {
	_, ok := t.verifyEntry(tok, reqRole, now)
	return ok
}

// verifyEntry 校验令牌并返回命中的 key 条目（含 label 与 role，支持 ctrl-ro 只读控制端）。
func (t *tokenChecker) verifyEntry(tok string, reqRole string, now time.Time) (keyEntry, bool) {
	if t == nil {
		return keyEntry{label: "anonymous", role: reqRole}, true
	}
	if reqRole != "ctrl" {
		reqRole = "agent"
	}
	parts := strings.Split(tok, "-")
	if len(parts) != 3 {
		return keyEntry{}, false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return keyEntry{}, false
	}
	nowu := now.Unix()
	if ts < nowu-wa.TokenWindow || ts > nowu+wa.TokenWindow {
		return keyEntry{}, false
	}
	signed := parts[0] + "-" + parts[1]
	sig, err := hex.DecodeString(parts[2])
	if err != nil || len(sig) != sha256.Size {
		return keyEntry{}, false
	}
	var matched keyEntry
	found := false
	for _, e := range t.currentEntries() {
		roleOK := e.role == "both" || e.role == reqRole || (reqRole == "ctrl" && e.role == "ctrl-ro")
		if !roleOK {
			continue
		}
		mac := hmac.New(sha256.New, e.key)
		mac.Write([]byte(signed))
		if hmac.Equal(mac.Sum(nil), sig) {
			matched = e
			found = true
			break
		}
	}
	if !found {
		return keyEntry{}, false
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = map[string]int64{}
	}
	if exp, ok := t.seen[parts[1]]; ok && exp > nowu {
		return keyEntry{}, false // 重放
	}
	t.seen[parts[1]] = ts + wa.TokenWindow + 5
	if len(t.seen) > 4096 {
		for k, exp := range t.seen {
			if exp <= nowu {
				delete(t.seen, k)
			}
		}
	}
	return matched, true
}
