package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
//
// 注册表并发与外部编辑约定（S2）：
//   - 本进程内所有 keysfile 读改写（addKey/revoke）与新鲜读取（新连接鉴权、列表）
//     共用 keyFileMu 串行化；提交统一经 loadKeyRegistryLocked -> commitKeyRegistryLocked，
//     且持锁路径只调用 *Locked 辅助函数，不重入会再次加锁的读取函数。
//   - 提交时在同目录创建唯一临时文件，完整写入、fsync、关闭，核对源快照未变化后
//     原子替换目标；任一步失败都会关闭并清理临时文件、保留原文件。
//   - 行尾统一为 LF（兼容 CRLF/CR 旧文件），无末尾换行的旧文件在下次写入时补换行；
//     注释与无法解析的行原样保留，尾部空行去除。hex 键与 hexStr 统一为小写。
//   - 外部编辑（人工/其他工具）必须整体原子替换（临时文件 + rename），不要原地
//     截断重写，也不要与本进程的 addkey/revoke 并发。本进程不缓存快照：每次鉴权与
//     列表都重新读取当前文件，外部替换对新连接立即生效；若外部文件在本进程提交
//     窗口内变化，提交会因源快照不一致而失败并可重试。
//   - 吊销只影响新连接/新鉴权；已经完成鉴权的现存连接保持其会话直到断开或角色
//     变更导致的重新连接，不因后续吊销被强制踢出（重连后使用新快照）。

type keyEntry struct {
	revision uint64
	key      []byte
	hexStr   string // 规范小写 hex 文本（前缀用于展示/吊销匹配）
	role     string
	label    string
	static   bool
}

type keyInfo struct {
	Label  string `json:"label"`
	Role   string `json:"role"`
	Prefix string `json:"prefix"`
	Where  string `json:"where"`
}

type tokenChecker struct {
	reg    *registry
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
	canonical := hex.EncodeToString(kb)
	p := canonical
	if len(p) > 8 {
		p = p[:8]
	}
	return keyEntry{key: kb, hexStr: canonical, role: role, label: label, static: isStatic}, true
}

func parseKeyFile(b []byte) []keyEntry {
	var out []keyEntry
	for _, ln := range splitRegistryLines(b) {
		if e, ok := parseKeyLine(ln, false); ok {
			out = append(out, e)
		}
	}
	return out
}

// splitRegistryLines canonicalizes LF/CRLF/CR line endings and drops trailing
// blank lines. Comments and unparseable lines are preserved verbatim (minus CR).
func splitRegistryLines(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func joinRegistryLines(lines []string) []byte {
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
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

// readKeySnapshotRaw owns f. The path must still resolve to the same unchanged
// file after reading; never attach metadata from a replacement to these bytes.
func readKeySnapshotRaw(path string, f *os.File, before os.FileInfo) ([]byte, bool) {
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil || int64(len(b)) != before.Size() {
		return nil, false
	}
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
	return b, true
}

// readKeySnapshot owns f. The path must still resolve to the same unchanged
// file after parsing; never attach metadata from a replacement to these bytes.
func readKeySnapshot(path string, f *os.File, before os.FileInfo) ([]keyEntry, bool) {
	b, ok := readKeySnapshotRaw(path, f, before)
	if !ok {
		return nil, false
	}
	return parseKeyFile(b), true
}

// keyRegistrySnapshot is a stable view of the keysfile taken under keyFileMu.
// It feeds both fresh reads and read-modify-write commits.
type keyRegistrySnapshot struct {
	exists  bool
	raw     []byte
	entries []keyEntry
}

// loadKeyRegistryLocked reads the keysfile without taking keyFileMu (the caller
// must hold it) and retries transient replacement races. Missing files surface
// as an error wrapping os.ErrNotExist so addKey can create and revoke can no-op.
func loadKeyRegistryLocked(path string) (keyRegistrySnapshot, error) {
	for range 3 {
		f, before, err := openKeyFile(path)
		if err != nil {
			return keyRegistrySnapshot{}, err
		}
		raw, stable := readKeySnapshotRaw(path, f, before)
		if stable {
			return keyRegistrySnapshot{exists: true, raw: raw, entries: parseKeyFile(raw)}, nil
		}
	}
	return keyRegistrySnapshot{}, errors.New("keysfile changed while being read")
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
	snap, err := loadKeyRegistryLocked(t.file)
	if err != nil {
		return nil
	}
	return snap.entries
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

var (
	// keyFileMu serializes all in-process registry reads and read-modify-write
	// commits. It is package-wide so multiple tokenCheckers cannot race on the
	// same file.
	keyFileMu sync.Mutex

	// Test seams: production uses os.Rename and a no-op hook. Package tests swap
	// them sequentially to inject sync/close/replacement failures or a concurrent
	// external edit between snapshot verification and rename.
	keyFileRename        = os.Rename
	keyFileSync          = func(f *os.File) error { return f.Sync() }
	keyFileClose         = func(f *os.File) error { return f.Close() }
	keyFileBeforeReplace = func() {}
)

// verifyRegistrySnapshotLocked rejects a commit if an external editor changed
// the target after the snapshot was taken. Callers hold keyFileMu.
func verifyRegistrySnapshotLocked(path string, snap keyRegistrySnapshot) error {
	if !snap.exists {
		if _, err := os.Stat(path); err == nil {
			return errors.New("keysfile appeared while updating; retry")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("keysfile changed while updating: %w", err)
	}
	if !bytes.Equal(raw, snap.raw) {
		return errors.New("keysfile changed while updating; retry")
	}
	return nil
}

// commitKeyRegistryLocked writes content through a unique same-directory temp
// file: write fully, fsync, close, verify the source snapshot, then atomically
// rename. Any failure closes and removes the temp file and leaves the target
// untouched. Callers hold keyFileMu.
func commitKeyRegistryLocked(path string, content []byte, snap keyRegistrySnapshot) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	n, werr := tmp.Write(content)
	if werr == nil && n != len(content) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		return werr
	}
	_ = tmp.Chmod(0o600)
	if serr := keyFileSync(tmp); serr != nil {
		return serr
	}
	if cerr := keyFileClose(tmp); cerr != nil {
		return cerr
	}
	keyFileBeforeReplace()
	if verr := verifyRegistrySnapshotLocked(path, snap); verr != nil {
		return verr
	}
	if rerr := keyFileRename(tmpName, path); rerr != nil {
		return rerr
	}
	committed = true
	return nil
}

var errAmbiguousRevoke = errors.New("revoke target is ambiguous: matches multiple keys; use the full key hex or a unique label")

func isManagementRole(role string) bool {
	return role == "ctrl" || role == "ctrl-ro" || role == "both"
}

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
	switch role {
	case "agent", "ctrl", "ctrl-ro", "both":
	default:
		return "", "", errors.New("invalid key role")
	}
	label = sanitizeLabel(label)
	if label == "" {
		label = "gen-" + strconv.FormatInt(time.Now().Unix(), 10)
	}
	if keyHex = strings.TrimSpace(keyHex); keyHex == "" {
		keyHex = ""
	} else {
		b, err := hex.DecodeString(keyHex)
		if err != nil || len(b) < 16 {
			return "", "", errors.New("key must be hex >= 16 bytes")
		}
		keyHex = hex.EncodeToString(b)
	}
	keyFileMu.Lock()
	defer keyFileMu.Unlock()
	snap, err := loadKeyRegistryLocked(t.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			snap = keyRegistrySnapshot{}
		} else {
			return "", "", err
		}
	}
	existing := make([]keyEntry, 0, len(t.static)+len(snap.entries))
	existing = append(existing, t.static...)
	existing = append(existing, snap.entries...)
	var kb []byte
	if keyHex == "" {
		// 随机生成的 key 不得与任何现有条目（含静态/文件管理凭据）重合。
		for tries := 0; tries < 8; tries++ {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return "", "", err
			}
			collision := false
			for _, e := range existing {
				if bytes.Equal(e.key, b) {
					collision = true
					break
				}
			}
			if collision {
				continue
			}
			kb = b
			keyHex = hex.EncodeToString(b)
			break
		}
		if kb == nil {
			return "", "", errors.New("could not generate a unique key")
		}
	} else {
		kb, _ = hex.DecodeString(keyHex)
		if role == "agent" {
			// S1：agent 注册值不得与静态 -auth 或 keysfile 中的管理凭据
			// （ctrl/ctrl-ro/both）重合；显式配置的 both 条目既有语义不变。
			// 错误只说明冲突角色，不回显完整密钥。
			for _, e := range existing {
				if isManagementRole(e.role) && bytes.Equal(e.key, kb) {
					return "", "", fmt.Errorf("refusing to register agent key: matches an existing %s credential", e.role)
				}
			}
		}
	}
	lines := splitRegistryLines(snap.raw)
	lines = append(lines, keyHex+" "+role+" "+label)
	if err := commitKeyRegistryLocked(t.file, joinRegistryLines(lines), snap); err != nil {
		return "", "", err
	}
	return keyHex, label, nil
}

// revoke 只删除 keysfile 中的条目（不动 -auth 的静态控制端 key），按完整 hex 或 label 或前缀匹配。
func (t *tokenChecker) revoke(idOrPrefix string) (int, error) {
	idOrPrefix = strings.TrimSpace(idOrPrefix)
	if idOrPrefix == "" {
		return 0, nil
	}
	keyFileMu.Lock()
	defer keyFileMu.Unlock()
	snap, err := loadKeyRegistryLocked(t.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	lines := splitRegistryLines(snap.raw)
	type parsedLine struct {
		raw   string
		entry keyEntry
		ok    bool
	}
	parsed := make([]parsedLine, len(lines))
	for i, ln := range lines {
		e, ok := parseKeyLine(ln, false)
		parsed[i] = parsedLine{raw: ln, entry: e, ok: ok}
	}
	matched := make([]bool, len(parsed))
	removed := 0

	// 匹配优先级：完整 hex 精确命中（同值重复行一并吊销）> 唯一标签 > 唯一 hex 前缀。
	// 重名标签或匹配多条的前缀必须拒绝，避免误删无关凭据。
	if kb, err := hex.DecodeString(idOrPrefix); err == nil && len(kb) >= 16 {
		for i := range parsed {
			if parsed[i].ok && bytes.Equal(parsed[i].entry.key, kb) {
				matched[i] = true
				removed++
			}
		}
	}
	if removed == 0 {
		labelHits := 0
		for i := range parsed {
			if parsed[i].ok && parsed[i].entry.label == idOrPrefix {
				labelHits++
			}
		}
		switch {
		case labelHits > 1:
			return 0, errAmbiguousRevoke
		case labelHits == 1:
			for i := range parsed {
				if parsed[i].ok && parsed[i].entry.label == idOrPrefix {
					matched[i] = true
					removed = 1
				}
			}
		default:
			prefix := strings.ToLower(idOrPrefix)
			prefixHits := 0
			for i := range parsed {
				if parsed[i].ok && strings.HasPrefix(parsed[i].entry.hexStr, prefix) {
					prefixHits++
				}
			}
			if prefixHits > 1 {
				return 0, errAmbiguousRevoke
			}
			if prefixHits == 1 {
				for i := range parsed {
					if parsed[i].ok && strings.HasPrefix(parsed[i].entry.hexStr, prefix) {
						matched[i] = true
						removed = 1
					}
				}
			}
		}
	}
	if removed == 0 {
		return 0, nil
	}
	kept := make([]string, 0, len(parsed))
	for i, ln := range parsed {
		if matched[i] {
			continue
		}
		kept = append(kept, ln.raw)
	}
	if err := commitKeyRegistryLocked(t.file, joinRegistryLines(kept), snap); err != nil {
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
	var entries []keyEntry
	if t.reg != nil {
		entries = t.reg.entries(nowu)
	} else {
		entries = t.currentEntries()
	}
	for _, e := range entries {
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
