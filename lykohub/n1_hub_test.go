package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
	"github.com/gorilla/websocket"
)

// ---------- 测试辅助 ----------

type n1SyncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *n1SyncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *n1SyncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func n1ParseAllowRules(t *testing.T, rules ...string) cidrList {
	t.Helper()
	var out cidrList
	for _, r := range rules {
		_, n, err := net.ParseCIDR(r)
		if err != nil {
			ip := net.ParseIP(r)
			if ip == nil {
				t.Fatalf("bad allow rule %q", r)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		out = append(out, n)
	}
	return out
}

func n1HubWithAllowRules(t *testing.T, auditPath string, rules ...string) *testHubEnv {
	t.Helper()
	p := loadAccessPolicy(n1WriteAllowFile(t, rules...), true)
	if p.err != nil {
		t.Fatalf("loadAccessPolicy(%v): %v", rules, p.err)
	}
	return newTestHubWithConfig(t, func(h *hub) {
		h.access = p
		if auditPath != "" {
			h.audit = newHubAuditLogger(auditPath)
		}
	})
}

func n1WriteAllowFile(t *testing.T, rules ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allow")
	content := strings.Join(rules, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func n1DialWithHeaders(t *testing.T, srvURL, role, key string, extra http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme = "ws"
	hdr := http.Header{}
	hdr.Set("X-CT-Token", wa.MakeToken(key))
	hdr.Set("X-CT-Role", role)
	for k, vs := range extra {
		for _, v := range vs {
			hdr.Add(k, v)
		}
	}
	return websocket.DefaultDialer.Dial(u.String(), hdr)
}

func n1ReadAudit(t *testing.T, path string) []hubAuditEntry {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []hubAuditEntry
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var e hubAuditEntry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("decode audit entry %q: %v", ln, err)
		}
		out = append(out, e)
	}
	return out
}

func n1WaitAudit(t *testing.T, path string, match func(hubAuditEntry) bool) hubAuditEntry {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, e := range n1ReadAudit(t, path) {
			if match(e) {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected audit entry not found in %s; entries=%+v", path, n1ReadAudit(t, path))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func n1AgentRecorder(t *testing.T, env *testHubEnv, id string) (*wsClient, chan *wa.Msg) {
	t.Helper()
	rec := make(chan *wa.Msg, 256)
	a := connectAgent(t, env, id, func(m *wa.Msg, _ func(*wa.Msg)) {
		rec <- m
	})
	return a, rec
}

func n1Recv(t *testing.T, rec <-chan *wa.Msg, what string) *wa.Msg {
	t.Helper()
	select {
	case m := <-rec:
		return m
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

func n1ExpectQuietAgent(t *testing.T, rec <-chan *wa.Msg, d time.Duration) {
	t.Helper()
	select {
	case m := <-rec:
		t.Fatalf("unexpected message reached agent: %+v", m)
	case <-time.After(d):
	}
}

func n1AnyRoute(env *testHubEnv) bool {
	env.h.mu.Lock()
	defer env.h.mu.Unlock()
	return len(env.h.routes) != 0 || len(env.h.clientIndex) != 0 ||
		len(env.h.childAgentIndex) != 0 || len(env.h.children) != 0
}

func n1AssertNoRoutes(t *testing.T, env *testHubEnv) {
	t.Helper()
	env.h.mu.Lock()
	defer env.h.mu.Unlock()
	total := 0
	for _, n := range env.h.routeCount {
		total += n
	}
	if len(env.h.routes) != 0 || len(env.h.clientIndex) != 0 ||
		len(env.h.childAgentIndex) != 0 || len(env.h.children) != 0 || total != 0 {
		t.Fatalf("route tables not empty: routes=%d clientIndex=%d childIndex=%d children=%d count=%d",
			len(env.h.routes), len(env.h.clientIndex), len(env.h.childAgentIndex), len(env.h.children), total)
	}
}

func n1WaitNoRoutes(t *testing.T, env *testHubEnv) {
	t.Helper()
	waitUntil(t, 3*time.Second, func() bool {
		return routeCountForPeers(env) == 0 && !n1AnyRoute(env)
	})
	n1AssertNoRoutes(t, env)
}

// n1CloseClientsAndDrain closes client connections and waits until every
// accepted WebSocket handler of env has finished, including its deferred
// disconnect audit writes (releaseConn runs after those defers).
//
// httptest.Server stops tracking a connection at StateHijacked, so
// Server.Close does not wait for upgraded WebSocket handlers. Tests whose
// audit log lives in t.TempDir() must therefore drain handlers explicitly
// before returning, otherwise TempDir cleanup races server-side audit writes.
func n1CloseClientsAndDrain(t *testing.T, env *testHubEnv, conns ...*websocket.Conn) {
	t.Helper()
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
	if !env.h.waitNoConnections(3 * time.Second) {
		agents, ctrls := env.h.activeConnCount()
		t.Fatalf("hub handlers did not finish after closing clients: agents=%d ctrls=%d", agents, ctrls)
	}
}

// ---------- S2：注册表并发、提交与匹配语义 ----------

func TestN1RegistryNoTrailingNewlineAndCaseNormalization(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("ab", 32)
	keyB := strings.Repeat("cd", 32)
	keyC := strings.Repeat("ef", 32)
	// 无末尾换行、键文本为大写。
	if err := os.WriteFile(kf, []byte(strings.ToUpper(keyA)+" agent pc-a"), 0600); err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}

	got, label, err := tc.addKey(strings.ToUpper(keyB), "agent", "pc-b")
	if err != nil {
		t.Fatalf("addKey: %v", err)
	}
	if got != keyB || label != "pc-b" {
		t.Fatalf("addKey returned key=%q label=%q", got, label)
	}
	raw, err := os.ReadFile(kf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("keysfile not newline-terminated after add: %q", raw)
	}
	if strings.Contains(string(raw), strings.ToUpper(keyB)) {
		t.Fatalf("new key was not canonicalized to lowercase: %q", raw)
	}
	entries := parseKeyFile(raw)
	if len(entries) != 2 {
		t.Fatalf("parsed %d entries after add, want 2: %q", len(entries), raw)
	}
	for _, e := range entries {
		if e.hexStr != strings.ToLower(e.hexStr) {
			t.Fatalf("entry hex not stored canonically lowercase: %q", e.hexStr)
		}
	}
	now := time.Now()
	if !tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("entry following a missing trailing newline was lost")
	}
	if !tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("newly added key rejected")
	}
	ks := tc.listKeys()
	if len(ks) != 2 {
		t.Fatalf("listKeys returned %d entries, want 2: %+v", len(ks), ks)
	}
	for _, k := range ks {
		if k.Prefix != strings.ToLower(k.Prefix) || len(k.Prefix) != 8 {
			t.Fatalf("bad listed prefix: %+v", k)
		}
	}
	// 大写前缀吊销新条目。
	if n, err := tc.revoke(strings.ToUpper(keyB[:16])); err != nil || n != 1 {
		t.Fatalf("revoke uppercase prefix: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("key revoked by uppercase prefix still accepted")
	}
	if !tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("unrelated key lost after revoke")
	}
	// 手工写入的大写条目也能用小写前缀吊销。
	if err := os.WriteFile(kf, []byte(strings.ToUpper(keyC)+" ctrl-ro admin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := tc.revoke(strings.ToLower(keyC[:12])); err != nil || n != 1 {
		t.Fatalf("revoke lowercase prefix of uppercase entry: n=%d err=%v", n, err)
	}
	if raw, err := os.ReadFile(kf); err != nil || len(parseKeyFile(raw)) != 0 {
		t.Fatalf("uppercase entry not removed (err=%v): %q", err, raw)
	}
}

func TestN1RegistryRevokeAmbiguityPreservesCredentials(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	key1 := strings.Repeat("aa", 32)
	key2 := strings.Repeat("aa", 31) + "bb"
	key3 := strings.Repeat("cc", 32)
	key4 := strings.Repeat("dd", 32)
	initial := key1 + " agent shared\n" + key2 + " agent shared\n" +
		key3 + " agent third\n" + key4 + " agent fourth\n"
	if err := os.WriteFile(kf, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(kf)
	if err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	now := time.Now()

	// 重名标签与同时匹配多个条目的前缀必须拒绝，不得删除任何凭据。
	for _, q := range []string{"shared", "aa", "aaaa"} {
		n, err := tc.revoke(q)
		if err == nil || n != 0 {
			t.Fatalf("revoke(%q) = n=%d err=%v, want ambiguity error and n=0", q, n, err)
		}
		if strings.Contains(err.Error(), key1) || strings.Contains(err.Error(), key2) {
			t.Fatalf("ambiguity error echoed a complete key: %v", err)
		}
		after, rerr := os.ReadFile(kf)
		if rerr != nil || !bytes.Equal(after, before) {
			t.Fatalf("ambiguous revoke(%q) modified keysfile (err=%v): %q", q, rerr, after)
		}
	}
	for _, k := range []string{key1, key2, key3, key4} {
		if !tc.verify(wa.MakeToken(k), "agent", now) {
			t.Fatalf("ambiguous revoke removed credential %s", k[:8])
		}
	}

	// 唯一标签正常吊销。
	if n, err := tc.revoke("third"); err != nil || n != 1 {
		t.Fatalf("revoke unique label: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(key3), "agent", now) {
		t.Fatal("key revoked by unique label still accepted")
	}
	if !tc.verify(wa.MakeToken(key2), "agent", now) {
		t.Fatal("unrelated entry sharing another label was removed")
	}

	// 完整 hex 精确命中时只删除该凭据，即使它与另一条共用标签。
	if n, err := tc.revoke(strings.ToUpper(key1)); err != nil || n != 1 {
		t.Fatalf("revoke exact key: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(key1), "agent", now) {
		t.Fatal("key revoked by exact full hex still accepted")
	}
	if !tc.verify(wa.MakeToken(key2), "agent", now) {
		t.Fatal("exact-key revoke removed the other entry sharing the label")
	}

	// 同一完整 key 的重复行属于同一凭据：精确吊销全部同值行。
	kf2 := filepath.Join(dir, "dup")
	keyD := strings.Repeat("12", 32)
	if err := os.WriteFile(kf2, []byte(keyD+" agent dup-one\n"+keyD+" agent dup-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tc2 := &tokenChecker{file: kf2, seen: map[string]int64{}}
	if n, err := tc2.revoke(strings.ToUpper(keyD)); err != nil || n != 2 {
		t.Fatalf("revoke duplicated key lines: n=%d err=%v", n, err)
	}
	if b, err := os.ReadFile(kf2); err != nil || len(bytes.TrimSpace(b)) != 0 {
		t.Fatalf("duplicate key lines remain (err=%v): %q", err, b)
	}
}

func TestN1RegistryConcurrentRevokesAllSucceedAndStick(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	const n = 8
	for round := 0; round < 5; round++ {
		baseKey := fmt.Sprintf("%064x", 0x3000+round)
		oldKeys := make([]string, n)
		var b strings.Builder
		fmt.Fprintf(&b, "%s ctrl-ro baseline\n", baseKey)
		for i := range oldKeys {
			oldKeys[i] = fmt.Sprintf("%064x", 0x2000+round*100+i)
			fmt.Fprintf(&b, "%s agent old-%d\n", oldKeys[i], i)
		}
		if err := os.WriteFile(kf, []byte(b.String()), 0600); err != nil {
			t.Fatal(err)
		}
		tc := &tokenChecker{file: kf, seen: map[string]int64{}}
		type result struct {
			i       int
			removed int
			err     error
		}
		results := make(chan result, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				removed, err := tc.revoke(fmt.Sprintf("old-%d", i))
				results <- result{i: i, removed: removed, err: err}
			}(i)
		}
		wg.Wait()
		close(results)
		for r := range results {
			if r.err != nil || r.removed != 1 {
				t.Fatalf("round %d revoke old-%d returned n=%d err=%v, want success n=1", round, r.i, r.removed, r.err)
			}
		}
		raw, err := os.ReadFile(kf)
		if err != nil {
			t.Fatal(err)
		}
		entries := parseKeyFile(raw)
		if len(entries) != 1 || entries[0].hexStr != baseKey {
			t.Fatalf("round %d: successful revokes are not reflected in final registry: %+v\n%s", round, entries, raw)
		}
		// 重开文件后用新的 tokenChecker 核对：每个成功吊销的凭据都必须消失。
		fresh := &tokenChecker{file: kf, seen: map[string]int64{}}
		now := time.Now()
		for i := 0; i < n; i++ {
			if fresh.verify(wa.MakeToken(oldKeys[i]), "agent", now) {
				t.Fatalf("round %d: revoked old-%d still accepted after reopen", round, i)
			}
		}
		if !fresh.verify(wa.MakeToken(baseKey), "ctrl", now) {
			t.Fatalf("round %d: baseline credential lost", round)
		}
	}
}

func TestN1RegistryConcurrentMixedOperations(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	const oldCount = 8
	const addCount = 12
	for round := 0; round < 3; round++ {
		baseKey := fmt.Sprintf("%064x", 0x4000+round)
		oldKeys := make([]string, oldCount)
		var b strings.Builder
		fmt.Fprintf(&b, "%s ctrl-ro baseline\n", baseKey)
		for i := range oldKeys {
			oldKeys[i] = fmt.Sprintf("%064x", 0x5000+round*100+i)
			fmt.Fprintf(&b, "%s agent drop-%d\n", oldKeys[i], i)
		}
		if err := os.WriteFile(kf, []byte(b.String()), 0600); err != nil {
			t.Fatal(err)
		}
		tc := &tokenChecker{file: kf, seen: map[string]int64{}}
		addedKeys := make([]string, addCount)
		addErrs := make([]error, addCount)
		revokeN := make([]int, oldCount)
		revokeErrs := make([]error, oldCount)
		var wg sync.WaitGroup
		for i := 0; i < oldCount; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				revokeN[i], revokeErrs[i] = tc.revoke(fmt.Sprintf("drop-%d", i))
			}(i)
		}
		for i := 0; i < addCount; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				addedKeys[i], _, addErrs[i] = tc.addKey("", "agent", fmt.Sprintf("new-%d", i))
			}(i)
		}
		stop := make(chan struct{})
		var readers sync.WaitGroup
		for r := 0; r < 4; r++ {
			readers.Add(1)
			go func() {
				defer readers.Done()
				now := time.Now()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if !tc.verify(wa.MakeToken(baseKey), "ctrl", now) {
						t.Errorf("baseline credential rejected during concurrent updates")
						return
					}
					for _, k := range tc.listKeys() {
						if k.Role == "" || k.Label == "" || k.Prefix == "" || len(k.Prefix) > 8 {
							t.Errorf("malformed listing during concurrent updates: %+v", k)
							return
						}
					}
				}
			}()
		}
		wg.Wait()
		close(stop)
		readers.Wait()
		for i := range addErrs {
			if addErrs[i] != nil || addedKeys[i] == "" {
				t.Fatalf("round %d addKey new-%d: key=%q err=%v", round, i, addedKeys[i], addErrs[i])
			}
		}
		for i := range revokeErrs {
			if revokeErrs[i] != nil || revokeN[i] != 1 {
				t.Fatalf("round %d revoke drop-%d: n=%d err=%v", round, i, revokeN[i], revokeErrs[i])
			}
		}
		raw, err := os.ReadFile(kf)
		if err != nil {
			t.Fatal(err)
		}
		entries := parseKeyFile(raw)
		if len(entries) != 1+addCount {
			t.Fatalf("round %d final parsed entries = %d, want %d\n%s", round, len(entries), 1+addCount, raw)
		}
		// 每个返回成功的 addKey 与 revoke 必须和重开后的最终集合一致。
		fresh := &tokenChecker{file: kf, seen: map[string]int64{}}
		now := time.Now()
		seenKeys := map[string]bool{}
		for _, k := range addedKeys {
			if seenKeys[k] {
				t.Fatalf("round %d: generated duplicate key", round)
			}
			seenKeys[k] = true
			if !fresh.verify(wa.MakeToken(k), "agent", now) {
				t.Fatalf("round %d: successfully added key missing from final registry", round)
			}
			if fresh.verify(wa.MakeToken(k), "ctrl", now) {
				t.Fatalf("round %d: added agent key accepted as ctrl", round)
			}
		}
		for _, k := range oldKeys {
			if fresh.verify(wa.MakeToken(k), "agent", now) {
				t.Fatalf("round %d: successfully revoked key still accepted after reopen", round)
			}
		}
		if !fresh.verify(wa.MakeToken(baseKey), "ctrl", now) {
			t.Fatalf("round %d: baseline credential missing from final registry", round)
		}
		rd, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range rd {
			if de.Name() != "keys" {
				t.Fatalf("round %d: leftover file %q after registry commits", round, de.Name())
			}
		}
	}
}

func TestN1RegistrySameSizeSameMtimeUpdate(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("61", 32)
	keyB := strings.Repeat("62", 32)
	contentA := keyA + " agent pc-a\n"
	contentB := keyB + " agent pc-b\n"
	if len(contentA) != len(contentB) {
		t.Fatal("fixture must preserve size")
	}
	if err := os.WriteFile(kf, []byte(contentA), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(kf)
	if err != nil {
		t.Fatal(err)
	}
	mod := info.ModTime()
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	now := time.Now()
	if !tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("initial key rejected")
	}
	if err := os.WriteFile(kf, []byte(contentB), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kf, mod, mod); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(kf)
	if err != nil || !after.ModTime().Equal(mod) || after.Size() != info.Size() {
		t.Fatalf("fixture did not preserve metadata: %v (err=%v)", after, err)
	}
	ks := tc.listKeys()
	if len(ks) != 1 || ks[0].Label != "pc-b" {
		t.Fatalf("listing did not reflect equal-size equal-mtime update: %+v", ks)
	}
	if tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("revoked key accepted after equal-size equal-mtime update")
	}
	if !tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("new key rejected after equal-size equal-mtime update")
	}
}

func TestN1RegistryReplaceFailureCleansTempAndKeepsFile(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("71", 32)
	if err := os.WriteFile(kf, []byte(keyA+" agent stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(kf)
	if err != nil {
		t.Fatal(err)
	}
	oldRename := keyFileRename
	keyFileRename = func(from, to string) error {
		return errors.New("injected rename failure")
	}
	t.Cleanup(func() { keyFileRename = oldRename })
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}

	got, label, err := tc.addKey("", "agent", "new-agent")
	if err == nil || got != "" || label != "" {
		t.Fatalf("addKey should fail when replace fails: key=%q label=%q err=%v", got, label, err)
	}
	if !strings.Contains(err.Error(), "injected rename failure") {
		t.Fatalf("unexpected addKey replacement error: %v", err)
	}
	after, rerr := os.ReadFile(kf)
	if rerr != nil || !bytes.Equal(after, before) {
		t.Fatalf("failed replacement modified original (err=%v): %q", rerr, after)
	}
	if n, rerr := tc.revoke("stable"); rerr == nil || n != 0 {
		t.Fatalf("revoke should fail when replace fails: n=%d err=%v", n, rerr)
	}
	after, rerr = os.ReadFile(kf)
	if rerr != nil || !bytes.Equal(after, before) {
		t.Fatalf("failed revoke replacement modified original (err=%v): %q", rerr, after)
	}
	rd, derr := os.ReadDir(dir)
	if derr != nil {
		t.Fatal(derr)
	}
	for _, de := range rd {
		if de.Name() != "keys" {
			t.Fatalf("leftover temp file after failed replacement: %q", de.Name())
		}
	}

	// 恢复替换后同一文件可继续成功提交。
	keyFileRename = oldRename
	if got, label, err := tc.addKey("", "agent", "new-agent"); err != nil || got == "" || label != "new-agent" {
		t.Fatalf("addKey after hook restore: key=%q label=%q err=%v", got, label, err)
	}
	now := time.Now()
	if !tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("original key lost after failed then successful replacement")
	}
	if n, err := tc.revoke("stable"); err != nil || n != 1 {
		t.Fatalf("revoke after hook restore: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("revoked original still accepted")
	}
	rd, derr = os.ReadDir(dir)
	if derr != nil {
		t.Fatal(derr)
	}
	for _, de := range rd {
		if de.Name() != "keys" {
			t.Fatalf("leftover file after successful replacement: %q", de.Name())
		}
	}
}

func TestN1RegistryExternalEditNotClobbered(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("81", 32)
	keyB := strings.Repeat("82", 32)
	if err := os.WriteFile(kf, []byte(keyA+" agent a\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldHook := keyFileBeforeReplace
	var hookErr error
	external := keyB + " agent b\n"
	keyFileBeforeReplace = func() {
		hookErr = os.WriteFile(kf, []byte(external), 0600)
	}
	t.Cleanup(func() { keyFileBeforeReplace = oldHook })
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}

	got, label, err := tc.addKey("", "agent", "new-agent")
	if hookErr != nil {
		t.Fatal(hookErr)
	}
	if err == nil || got != "" || label != "" {
		t.Fatalf("commit should detect concurrent external edit: key=%q label=%q err=%v", got, label, err)
	}
	if !strings.Contains(err.Error(), "changed while updating") {
		t.Fatalf("unexpected external-edit conflict error: %v", err)
	}
	after, rerr := os.ReadFile(kf)
	if rerr != nil || string(after) != external {
		t.Fatalf("external edit was clobbered (err=%v): %q", rerr, after)
	}
	rd, derr := os.ReadDir(dir)
	if derr != nil {
		t.Fatal(derr)
	}
	for _, de := range rd {
		if de.Name() != "keys" {
			t.Fatalf("leftover temp after conflict: %q", de.Name())
		}
	}

	keyFileBeforeReplace = oldHook
	now := time.Now()
	if tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("old snapshot accepted after external edit")
	}
	if !tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("external edit not reflected in fresh auth")
	}
	// 重试成功并保留外部编辑内容。
	if got, _, err := tc.addKey("", "agent", "retry"); err != nil || got == "" {
		t.Fatalf("retry addKey failed: key=%q err=%v", got, err)
	}
	raw, rerr := os.ReadFile(kf)
	if rerr != nil {
		t.Fatal(rerr)
	}
	entries := parseKeyFile(raw)
	if len(entries) != 2 {
		t.Fatalf("after retry entries=%d want 2: %q", len(entries), raw)
	}
	if !tc.verify(wa.MakeToken(keyB), "agent", now) {
		t.Fatal("external key lost after retry")
	}
}

func TestN1RegistrySyncAndCloseFailureCleanup(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	keyA := strings.Repeat("91", 32)
	if err := os.WriteFile(kf, []byte(keyA+" agent stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(kf)
	if err != nil {
		t.Fatal(err)
	}
	tc := &tokenChecker{file: kf, seen: map[string]int64{}}
	assertClean := func(what string) {
		t.Helper()
		after, rerr := os.ReadFile(kf)
		if rerr != nil || !bytes.Equal(after, before) {
			t.Fatalf("%s modified original file (err=%v): %q", what, rerr, after)
		}
		rd, derr := os.ReadDir(dir)
		if derr != nil {
			t.Fatal(derr)
		}
		for _, de := range rd {
			if de.Name() != "keys" {
				t.Fatalf("%s left temp file %q", what, de.Name())
			}
		}
	}

	oldSync := keyFileSync
	keyFileSync = func(*os.File) error { return errors.New("injected fsync failure") }
	t.Cleanup(func() { keyFileSync = oldSync })
	if got, label, err := tc.addKey("", "agent", "new-agent"); err == nil || got != "" || label != "" ||
		!strings.Contains(err.Error(), "injected fsync failure") {
		t.Fatalf("addKey with failing fsync: key=%q label=%q err=%v", got, label, err)
	}
	if n, err := tc.revoke("stable"); err == nil || n != 0 || !strings.Contains(err.Error(), "injected fsync failure") {
		t.Fatalf("revoke with failing fsync: n=%d err=%v", n, err)
	}
	assertClean("fsync failure")
	keyFileSync = oldSync

	oldClose := keyFileClose
	keyFileClose = func(*os.File) error { return errors.New("injected close failure") }
	t.Cleanup(func() { keyFileClose = oldClose })
	if got, label, err := tc.addKey("", "agent", "new-agent"); err == nil || got != "" || label != "" ||
		!strings.Contains(err.Error(), "injected close failure") {
		t.Fatalf("addKey with failing close: key=%q label=%q err=%v", got, label, err)
	}
	if n, err := tc.revoke("stable"); err == nil || n != 0 || !strings.Contains(err.Error(), "injected close failure") {
		t.Fatalf("revoke with failing close: n=%d err=%v", n, err)
	}
	assertClean("close failure")
	keyFileClose = oldClose

	// 注入路径恢复后同一 tokenChecker 仍可正常新增与吊销。
	if got, _, err := tc.addKey("", "agent", "new-agent"); err != nil || got == "" {
		t.Fatalf("addKey after restoring hooks: key=%q err=%v", got, err)
	}
	now := time.Now()
	if !tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("original key lost after injected failures")
	}
	if n, err := tc.revoke("stable"); err != nil || n != 1 {
		t.Fatalf("revoke after restoring hooks: n=%d err=%v", n, err)
	}
	if tc.verify(wa.MakeToken(keyA), "agent", now) {
		t.Fatal("original key still accepted after revoke")
	}
}

// ---------- S1：addkey 不得与管理凭据重合 ----------

func TestN1AddKeyRejectsManagementCredentialReuse(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	staticKey := strings.Repeat("a1", 32)
	ctrlKey := strings.Repeat("b2", 32)
	roKey := strings.Repeat("c3", 32)
	bothKey := strings.Repeat("d4", 32)
	agentKey := strings.Repeat("e5", 32)
	content := ctrlKey + " ctrl ops-admin\n" + roKey + " ctrl-ro auditor\n" +
		bothKey + " both shared-admin\n" + agentKey + " agent node-a\n"
	if err := os.WriteFile(kf, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(kf)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := parseKeyLine(staticKey, true)
	if !ok {
		t.Fatal("bad static key fixture")
	}
	tc := &tokenChecker{static: []keyEntry{st}, file: kf, seen: map[string]int64{}}

	cases := []struct {
		name string
		key  string
	}{
		{"static-auth", staticKey},
		{"file-ctrl", ctrlKey},
		{"file-ctrl-ro", roKey},
		{"file-both", bothKey},
	}
	for _, c := range cases {
		for _, variant := range []string{c.key, strings.ToUpper(c.key)} {
			got, label, err := tc.addKey(variant, "agent", "should-not-exist")
			if err == nil || got != "" || label != "" {
				t.Fatalf("%s: addKey accepted a management credential or returned material: key=%q label=%q err=%v",
					c.name, got, label, err)
			}
			if !strings.Contains(err.Error(), "credential") {
				t.Fatalf("%s: error does not explain the management credential conflict: %v", c.name, err)
			}
			if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.key)) {
				t.Fatalf("%s: error echoed the full key: %v", c.name, err)
			}
		}
	}
	after, err := os.ReadFile(kf)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("rejected addKey modified registry (err=%v): %q", err, after)
	}

	now := time.Now()
	if !tc.verify(wa.MakeToken(staticKey), "ctrl", now) {
		t.Fatal("static ctrl key lost after rejected addKey")
	}
	if !tc.verify(wa.MakeToken(ctrlKey), "ctrl", now) {
		t.Fatal("file ctrl key lost after rejected addKey")
	}
	if !tc.verify(wa.MakeToken(roKey), "ctrl", now) {
		t.Fatal("file ctrl-ro key lost for ctrl role")
	}
	if tc.verify(wa.MakeToken(roKey), "agent", now) {
		t.Fatal("ctrl-ro key must not authorize agent role")
	}
	// 显式 keysfile both 条目既有语义不变：ctrl 与 agent 两种角色均有效。
	if !tc.verify(wa.MakeToken(bothKey), "ctrl", now) {
		t.Fatal("explicit keysfile both entry must keep authorizing ctrl")
	}
	if !tc.verify(wa.MakeToken(bothKey), "agent", now) {
		t.Fatal("explicit keysfile both entry must keep authorizing agent")
	}
	if !tc.verify(wa.MakeToken(agentKey), "agent", now) || tc.verify(wa.MakeToken(agentKey), "ctrl", now) {
		t.Fatal("existing agent key role semantics changed")
	}
	added, label, err := tc.addKey("", "agent", "new-agent")
	if err != nil || added == "" || label != "new-agent" {
		t.Fatalf("random addKey failed: key=%q label=%q err=%v", added, label, err)
	}
	for _, mgmt := range []string{staticKey, ctrlKey, roKey, bothKey} {
		if added == mgmt {
			t.Fatal("generated key equals a management credential")
		}
	}
	if !tc.verify(wa.MakeToken(added), "agent", now) {
		t.Fatal("new random agent key rejected")
	}
	if tc.verify(wa.MakeToken(added), "ctrl", now) {
		t.Fatal("new agent key accepted for ctrl role")
	}
}

func TestN1AddKeyOverHubRejectsManagementKeyWithoutEcho(t *testing.T) {
	env := newTestHub(t)
	bothKey := strings.Repeat("7e", 32)
	f, err := os.OpenFile(env.h.auth.file, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(bothKey + " both shared-admin\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if !env.h.auth.verify(wa.MakeToken(bothKey), "agent", now) ||
		!env.h.auth.verify(wa.MakeToken(bothKey), "ctrl", now) {
		t.Fatal("explicit both entry must keep both roles")
	}
	ctrl := connectCtrl(t, env)
	before, err := os.ReadFile(env.h.auth.file)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range []string{env.ctrlKey, env.ctrlROKey, bothKey, strings.ToUpper(env.ctrlKey)} {
		id := fmt.Sprintf("addkey-reject-%d", i)
		ctrl.send(&wa.Msg{T: "addkey", ID: id, D: key, Msg: "dup-attempt"})
		em := ctrl.nextType("err", 2*time.Second)
		if em == nil || em.ID != id {
			t.Fatalf("addkey with management key expected err, got %+v", em)
		}
		if !strings.Contains(em.Msg, "credential") {
			t.Fatalf("unexpected addkey rejection message: %q", em.Msg)
		}
		if strings.Contains(strings.ToLower(em.Msg), strings.ToLower(key)) || strings.Contains(em.Msg, key[:16]) {
			t.Fatalf("addkey error echoed key material: %q", em.Msg)
		}
	}
	after, err := os.ReadFile(env.h.auth.file)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("rejected addkey altered keysfile (err=%v): %q", err, after)
	}
	ctrl.send(&wa.Msg{T: "addkey", ID: "addkey-ok", Msg: "fresh-agent"})
	okm := ctrl.nextType("addkey", 2*time.Second)
	if okm == nil || !okm.OK || okm.D == "" || okm.Msg != "fresh-agent" {
		t.Fatalf("valid addkey failed: %+v", okm)
	}
	for _, mgmt := range []string{env.ctrlKey, env.ctrlROKey, bothKey} {
		if okm.D == mgmt {
			t.Fatal("addkey returned a management credential")
		}
	}
	if !env.h.auth.verify(wa.MakeToken(okm.D), "agent", now) {
		t.Fatal("new agent key not accepted")
	}
}

// ---------- S3：控制端来源按实际 TCP 对端判定 ----------

func TestN1CtrlSourceUsesActualTCPPeer(t *testing.T) {
	t.Run("header-cannot-allow", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1HubWithAllowRules(t, auditPath, "10.0.0.0/8")
		var logs n1SyncBuffer
		old := log.Writer()
		log.SetOutput(&logs)
		defer log.SetOutput(old)

		hdr := http.Header{}
		hdr.Set("X-Real-IP", "10.1.2.3")
		hdr.Set("X-Forwarded-For", "10.1.2.3")
		conn, resp, err := n1DialWithHeaders(t, env.srv.URL, "ctrl", env.ctrlKey, hdr)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("spoofed headers must not satisfy ctrl allowlist: conn=%v resp=%v err=%v", conn, resp, err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
			return e.Event == "auth_reject" && e.Role == "ctrl"
		})
		if e.ClientIP != "127.0.0.1" || e.Reason != "not in allowlist" {
			t.Fatalf("audit entry does not reflect actual TCP peer: %+v", e)
		}
		waitUntil(t, 2*time.Second, func() bool {
			return strings.Contains(logs.String(), "reject ctrl from 127.0.0.1")
		})
		if s := logs.String(); strings.Contains(s, "10.1.2.3") || !strings.Contains(s, "not in allowlist") {
			t.Fatalf("rejection log is inconsistent with the decision: %q", s)
		}
	})

	t.Run("header-cannot-deny", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1HubWithAllowRules(t, auditPath, "127.0.0.0/8")
		hdr := http.Header{}
		hdr.Set("X-Real-IP", "198.51.100.9")
		hdr.Set("X-Forwarded-For", "198.51.100.9")
		conn, resp, err := n1DialWithHeaders(t, env.srv.URL, "ctrl", env.ctrlKey, hdr)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("header mismatch must not deny an allowed TCP peer: status=%d err=%v", status, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "ctrl"})); err != nil {
			t.Fatal(err)
		}
		gotAgents := false
		for !gotAgents {
			_, data, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("reading agents list: %v", err)
			}
			m, derr := wa.DecodeMsg(data)
			if derr == nil && m.T == "agents" {
				gotAgents = true
			}
		}
		e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
			return e.Event == "ctrl_connect"
		})
		if e.ClientIP != "127.0.0.1" || e.Role != "ctrl" {
			t.Fatalf("ctrl_connect audit does not reflect actual TCP peer: %+v", e)
		}
		n1CloseClientsAndDrain(t, env, conn)
	})

	t.Run("agent-unaffected", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1HubWithAllowRules(t, auditPath, "10.0.0.0/8")
		agent := connectAgent(t, env, "node1", nil)
		e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
			return e.Event == "agent_online"
		})
		if e.ClientIP != "127.0.0.1" || e.Agent != "node1" {
			t.Fatalf("agent_online audit = %+v", e)
		}
		conn, resp, err := wsDialRaw(env.srv.URL, "ctrl", env.ctrlKey)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("ctrl from non-allowlisted peer must be rejected: resp=%v err=%v", resp, err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		for _, e := range n1ReadAudit(t, auditPath) {
			if e.Event == "auth_reject" && e.Role == "agent" {
				t.Fatalf("ctrl allowlist wrongly rejected an agent: %+v", e)
			}
		}
		n1CloseClientsAndDrain(t, env, agent.conn)
	})
}

func n1NewIPv6Hub(t *testing.T, auditPath string, rules ...string) *testHubEnv {
	t.Helper()
	dir := t.TempDir()
	kf := filepath.Join(dir, "keys")
	agentKey := strings.Repeat("41", 32)
	ctrlKey := strings.Repeat("42", 32)
	ctrlROKey := strings.Repeat("43", 32)
	if err := os.WriteFile(kf, []byte(agentKey+" agent test-agent\n"+ctrlROKey+" ctrl-ro test-readonly\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e, ok := parseKeyLine(ctrlKey, true)
	if !ok {
		t.Fatal("bad ctrl key")
	}
	p := loadAccessPolicy(n1WriteAllowFile(t, rules...), true)
	if p.err != nil {
		t.Fatalf("loadAccessPolicy(%v): %v", rules, p.err)
	}
	h := &hub{
		agents:          map[string]*peer{},
		ctrls:           map[*peer]bool{},
		routes:          map[routeKey]*routeEntry{},
		clientIndex:     map[routeKey]string{},
		childAgentIndex: map[routeKey]string{},
		children:        map[string]map[string]struct{}{},
		routeCount:      map[*peer]int{},
		auth:            &tokenChecker{static: []keyEntry{e}, file: kf, seen: map[string]int64{}},
	}
	h.access = p
	if auditPath != "" {
		h.audit = newHubAuditLogger(auditPath)
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(h.ws))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return &testHubEnv{h: h, srv: srv, agentKey: agentKey, ctrlKey: ctrlKey, ctrlROKey: ctrlROKey}
}

func TestN1CtrlSourceIPv6UsesActualTCPPeer(t *testing.T) {
	t.Run("header-cannot-allow", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1NewIPv6Hub(t, auditPath, "2001:db8::/32")
		hdr := http.Header{}
		hdr.Set("X-Real-IP", "::1")
		hdr.Set("X-Forwarded-For", "::1")
		conn, resp, err := n1DialWithHeaders(t, env.srv.URL, "ctrl", env.ctrlKey, hdr)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("IPv6 headers must not satisfy ctrl allowlist: conn=%v resp=%v err=%v", conn, resp, err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
			return e.Event == "auth_reject" && e.Role == "ctrl"
		})
		if e.ClientIP != "::1" || e.Reason != "not in allowlist" {
			t.Fatalf("IPv6 audit entry does not reflect actual TCP peer: %+v", e)
		}
	})

	t.Run("header-cannot-deny", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.jsonl")
		env := n1NewIPv6Hub(t, auditPath, "::1/128")
		hdr := http.Header{}
		hdr.Set("X-Real-IP", "2001:db8::99")
		hdr.Set("X-Forwarded-For", "2001:db8::99")
		conn, resp, err := n1DialWithHeaders(t, env.srv.URL, "ctrl", env.ctrlKey, hdr)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("IPv6 header mismatch must not deny allowed TCP peer: status=%d err=%v", status, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := conn.WriteMessage(websocket.BinaryMessage, wa.EncodeMsg(&wa.Msg{T: "ctrl"})); err != nil {
			t.Fatal(err)
		}
		gotAgents := false
		for !gotAgents {
			_, data, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("reading agents list over IPv6: %v", err)
			}
			m, derr := wa.DecodeMsg(data)
			if derr == nil && m.T == "agents" {
				gotAgents = true
			}
		}
		e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
			return e.Event == "ctrl_connect"
		})
		if e.ClientIP != "::1" || e.Role != "ctrl" {
			t.Fatalf("IPv6 ctrl_connect audit = %+v", e)
		}
		n1CloseClientsAndDrain(t, env, conn)
	})
}

func TestN1AccessPolicyExplicitConfigFailures(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	comments := filepath.Join(dir, "comments")
	if err := os.WriteFile(comments, []byte("# comment\n\n   \n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(dir, "invalid")
	if err := os.WriteFile(invalid, []byte("not-an-ip\n999.1.1.1/99\n300.1.1.1\n# comment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(dir, "dir-not-file")
	if err := os.Mkdir(unreadable, 0700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(dir, "missing")},
		{"unreadable-directory", unreadable},
		{"empty", empty},
		{"comments-only", comments},
		{"all-invalid", invalid},
		{"empty-path", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := loadAccessPolicy(c.path, true)
			if p.err == nil {
				t.Fatalf("explicit allowfile %q must fail configuration: %+v", c.path, p)
			}
			if p.configured || len(p.entries) != 0 {
				t.Fatalf("failed explicit policy unexpectedly active: %+v", p)
			}
			auditPath := filepath.Join(dir, c.name+".jsonl")
			env := newTestHubWithConfig(t, func(h *hub) {
				h.access = p
				h.audit = newHubAuditLogger(auditPath)
			})
			// agent 不受控制端来源配置失败影响。
			agent := connectAgent(t, env, "node1", nil)
			if env.h.getAgent("node1") == nil {
				t.Fatal("failed ctrl allowlist affected agent admission")
			}
			conn, resp, err := wsDialRaw(env.srv.URL, "ctrl", env.ctrlKey)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("failed explicit policy must reject ctrl: resp=%v err=%v", resp, err)
			}
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
				return e.Event == "auth_reject" && e.Role == "ctrl"
			})
			if e.ClientIP != "127.0.0.1" || e.Reason != "allowlist configuration error" {
				t.Fatalf("audit for failed explicit policy = %+v", e)
			}
			for _, e := range n1ReadAudit(t, auditPath) {
				if e.Event == "auth_reject" && e.Role == "agent" {
					t.Fatalf("failed ctrl allowlist rejected an agent: %+v", e)
				}
			}
			n1CloseClientsAndDrain(t, env, agent.conn)
		})
	}
}

func TestN1AccessPolicyUnconfiguredLegacyAllows(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(dir, "invalid")
	if err := os.WriteFile(invalid, []byte("bogus\n"), 0600); err != nil {
		t.Fatal(err)
	}
	adir := filepath.Join(dir, "adir")
	if err := os.Mkdir(adir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(dir, "missing")},
		{"empty", empty},
		{"all-invalid", invalid},
		{"unreadable", adir},
		{"empty-path", ""},
	} {
		p := loadAccessPolicy(c.path, false)
		if p.err != nil {
			t.Fatalf("unset default allowfile %s must stay compatible: err=%v", c.name, p.err)
		}
		if p.configured {
			t.Fatalf("unset default allowfile %s unexpectedly configured: %+v", c.name, p)
		}
		for _, ip := range []string{"127.0.0.1", "198.51.100.7", "::1", ""} {
			if d := p.evaluate(ip); !d.allowed {
				t.Fatalf("%s legacy unconfigured policy denied %q: %+v", c.name, ip, d)
			}
		}
	}
	// 默认路径若存在合法规则，仍需生效。
	valid := filepath.Join(dir, "valid")
	if err := os.WriteFile(valid, []byte("10.0.0.0/8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := loadAccessPolicy(valid, false)
	if p.err != nil || !p.configured || len(p.entries) != 1 {
		t.Fatalf("valid implicit allowfile not applied: %+v", p)
	}
	if d := p.evaluate("127.0.0.1"); d.allowed || d.reason != "not in allowlist" {
		t.Fatalf("implicit valid allowfile decision = %+v", d)
	}
	if d := p.evaluate("10.2.3.4"); !d.allowed {
		t.Fatalf("valid rule denied allowed IP: %+v", d)
	}
}

func TestN1AccessPolicyExplicitMixedRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow")
	content := "\ufeff10.0.0.0/8\r\n# ctrl allowlist\r\nnot-a-rule\r\n2001:db8::/32\r\n192.0.2.5\r\n::1\r\nbad/99\r\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	p := loadAccessPolicy(path, true)
	if p.err != nil {
		t.Fatalf("mixed valid/invalid explicit allowfile must load valid rules: %v", p.err)
	}
	if !p.configured || len(p.entries) != 4 || p.invalidLines != 2 {
		t.Fatalf("mixed allowfile policy = %+v, want 4 rules + 2 invalid", p)
	}
	checks := []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true},
		{"11.0.0.1", false},
		{"2001:db8::42", true},
		{"2001:db9::1", false},
		{"192.0.2.5", true},
		{"192.0.2.6", false},
		{"::1", true},
		{"::2", false},
	}
	for _, c := range checks {
		if d := p.evaluate(c.ip); d.allowed != c.want {
			t.Fatalf("evaluate(%s) = %+v, want allowed=%v", c.ip, d, c.want)
		}
	}
}

func TestN1ParseAllowRuleDirect(t *testing.T) {
	valid := []struct {
		line     string
		contains string
		excludes string
	}{
		{"10.0.0.0/8", "10.9.8.7", "11.0.0.1"},
		{"192.0.2.5", "192.0.2.5", "192.0.2.6"},
		{"2001:db8::/32", "2001:db8::1", "2001:db9::1"},
		{"::1", "::1", "::2"},
	}
	for _, tc := range valid {
		n, ok := parseAllowRule(tc.line)
		if !ok || n == nil {
			t.Fatalf("parseAllowRule(%q) rejected a valid rule", tc.line)
		}
		if !n.Contains(net.ParseIP(tc.contains)) {
			t.Fatalf("rule %q does not contain %s", tc.line, tc.contains)
		}
		if n.Contains(net.ParseIP(tc.excludes)) {
			t.Fatalf("rule %q unexpectedly contains %s", tc.line, tc.excludes)
		}
	}
	for _, bad := range []string{"", "   ", "not-an-ip", "10.0.0.0/33", "999.1.1.1", "2001:db8::/129", "10.0.0.1 10.0.0.2"} {
		if n, ok := parseAllowRule(bad); ok || n != nil {
			t.Fatalf("parseAllowRule(%q) accepted an invalid rule: %+v", bad, n)
		}
	}
}

func TestN1AccessPolicyExplicitFileAppliedToHandshake(t *testing.T) {
	dir := t.TempDir()
	allowPath := filepath.Join(dir, "allow")
	if err := os.WriteFile(allowPath, []byte("10.0.0.0/8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := loadAccessPolicy(allowPath, true)
	if p.err != nil {
		t.Fatal(p.err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	env := newTestHubWithConfig(t, func(h *hub) {
		h.access = p
		h.audit = newHubAuditLogger(auditPath)
	})
	hdr := http.Header{}
	hdr.Set("X-Real-IP", "10.1.2.3")
	hdr.Set("X-Forwarded-For", "10.1.2.3")
	conn, resp, err := n1DialWithHeaders(t, env.srv.URL, "ctrl", env.ctrlKey, hdr)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("explicit allowfile 10/8 must deny TCP peer 127.0.0.1 regardless of headers: resp=%v err=%v", resp, err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	e := n1WaitAudit(t, auditPath, func(e hubAuditEntry) bool {
		return e.Event == "auth_reject" && e.Role == "ctrl"
	})
	if e.ClientIP != "127.0.0.1" || e.Reason != "not in allowlist" {
		t.Fatalf("explicit allowfile rejection audit = %+v", e)
	}
}

func TestN1AccessPolicyStartupResolution(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	comments := filepath.Join(dir, "comments")
	if err := os.WriteFile(comments, []byte("# only comments\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(dir, "invalid")
	if err := os.WriteFile(invalid, []byte("not-a-rule\n999.1.1.1/99\n"), 0600); err != nil {
		t.Fatal(err)
	}
	adir := filepath.Join(dir, "dir")
	if err := os.Mkdir(adir, 0700); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(dir, "valid")
	if err := os.WriteFile(valid, []byte("\ufeff# rules\r\n10.0.0.0/8\r\n192.0.2.5\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	failures := []struct {
		name string
		path string
	}{
		{"missing", missing},
		{"unreadable-directory", adir},
		{"empty", empty},
		{"comments-only", comments},
		{"all-invalid", invalid},
		{"empty-path", ""},
	}
	// 显式 -allowfile 的异常必须在启动决策处返回错误（main 据此在监听前拒绝启动）。
	for _, c := range failures {
		p, err := resolveAccessPolicy(c.path, true)
		if err == nil {
			t.Fatalf("startup must refuse explicit %s allowfile: %+v", c.name, p)
		}
		if p.configured || p.err == nil {
			t.Fatalf("failed explicit startup policy state = %+v", p)
		}
	}
	// 未显式传 -allowfile 时同一批异常文件保持历史兼容、不阻止启动。
	for _, c := range failures {
		p, err := resolveAccessPolicy(c.path, false)
		if err != nil {
			t.Fatalf("startup must stay compatible for unset %s allowfile: %v", c.name, err)
		}
		if p.configured || p.err != nil {
			t.Fatalf("unset %s unexpectedly enabled policy: %+v", c.name, p)
		}
		for _, ip := range []string{"198.51.100.7", "::1"} {
			if !p.evaluate(ip).allowed {
				t.Fatalf("unset %s denied legacy peer %s", c.name, ip)
			}
		}
	}
	p, err := resolveAccessPolicy(valid, true)
	if err != nil || !p.configured || len(p.entries) != 2 {
		t.Fatalf("explicit valid BOM/CRLF allowfile startup failed: p=%+v err=%v", p, err)
	}
	if !p.evaluate("10.1.2.3").allowed || p.evaluate("11.0.0.1").allowed {
		t.Fatalf("explicit valid allowfile decisions wrong: %+v", p)
	}
	// 默认路径存在合法规则时，即使未显式传入也应启用。
	q, err := resolveAccessPolicy(valid, false)
	if err != nil || !q.configured {
		t.Fatalf("valid default allowfile not applied at startup: p=%+v err=%v", q, err)
	}
}

func TestN1PeerClientIPParsesActualPeers(t *testing.T) {
	cases := []struct {
		remote  string
		want    string
		wantErr bool
	}{
		{"127.0.0.1:54321", "127.0.0.1", false},
		{"[::1]:54321", "::1", false},
		{"[2001:db8::5]:443", "2001:db8::5", false},
		{"[fe80::1%eth0]:49152", "fe80::1%eth0", false},
		{"203.0.113.9:1234", "203.0.113.9", false},
		{"", "", true},
		{"not-an-address", "", true},
	}
	for _, c := range cases {
		got, err := peerClientIP(c.remote)
		if c.wantErr {
			if err == nil {
				t.Fatalf("peerClientIP(%q) = %q, want error", c.remote, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Fatalf("peerClientIP(%q) = %q err=%v, want %q", c.remote, got, err, c.want)
		}
	}
	p := accessPolicy{configured: true, explicit: true, entries: n1ParseAllowRules(t, "10.0.0.0/8")}
	if d := p.evaluate(""); d.allowed || d.reason != "unknown peer address" {
		t.Fatalf("empty peer address decision = %+v", d)
	}
	if d := p.evaluate("127.0.0.1"); d.allowed || d.reason != "not in allowlist" {
		t.Fatalf("non-allowlisted peer decision = %+v", d)
	}
	// 带 zone 的 IPv6 链路本地地址：保留 zone 供审计，策略按去 zone 后的网络地址匹配。
	linkLocal := accessPolicy{configured: true, explicit: true, entries: n1ParseAllowRules(t, "fe80::/10")}
	if d := linkLocal.evaluate("fe80::1%eth0"); !d.allowed {
		t.Fatalf("zoned link-local peer denied by fe80::/10: %+v", d)
	}
	if d := linkLocal.evaluate("fec0::1%eth0"); d.allowed || d.reason != "not in allowlist" {
		t.Fatalf("zone must not bypass allowlist: %+v", d)
	}
	exact := accessPolicy{configured: true, explicit: true, entries: n1ParseAllowRules(t, "fe80::2/128")}
	if d := exact.evaluate("fe80::2%eth0"); !d.allowed {
		t.Fatalf("zoned peer denied by exact host rule: %+v", d)
	}
	if d := exact.evaluate("fe80::3%eth0"); d.allowed || d.reason != "not in allowlist" {
		t.Fatalf("zoned peer outside exact rule allowed: %+v", d)
	}
	global := accessPolicy{configured: true, explicit: true, entries: n1ParseAllowRules(t, "2001:db8::/32")}
	if d := global.evaluate("2001:db8::1%eth0"); !d.allowed {
		t.Fatalf("zoned global peer denied by its prefix: %+v", d)
	}
	if d := global.evaluate("fe80::1%eth0"); d.allowed || d.reason != "not in allowlist" {
		t.Fatalf("zoned link-local peer allowed by unrelated global prefix: %+v", d)
	}
	// 未配置策略（零值）保持历史允许全部。
	if d := (accessPolicy{}).evaluate("198.51.100.7"); !d.allowed {
		t.Fatalf("zero-value access policy denied: %+v", d)
	}
}

// ---------- F1：上传流后续帧必须绑定属主/节点/类型/代，并保留到节点终态 ----------

func TestN1UploadStreamsCompleteAndReleaseRoute(t *testing.T) {
	cases := []struct {
		name   string
		start  *wa.Msg
		chunks []string
		offset int64
		sha    string
	}{
		{"put-normal", &wa.Msg{T: "put", Path: "a.bin", Size: 6}, []string{"YWJj", "ZGVm"}, 0, "sha-put"},
		{"put-empty", &wa.Msg{T: "put", Path: "empty.bin", Size: 0}, nil, 0, ""},
		{"put-resume", &wa.Msg{T: "put", Path: "resume.bin", Size: 6, Resume: true}, []string{"ZGVm"}, 3, "sha-resume"},
		{"tarput", &wa.Msg{T: "tarput", Path: "dir", State: "gz"}, []string{"dGFy", "Z2F6"}, 0, "sha-tar"},
		{"update_stage", &wa.Msg{T: "update_stage"}, []string{"ZXhl"}, 0, "sha-upd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestHub(t)
			agent, rec := n1AgentRecorder(t, env, "node1")
			ctrl := connectCtrl(t, env)
			clientID := "up-" + tc.name
			start := *tc.start
			start.Agent = "node1"
			start.ID = clientID
			ctrl.send(&start)
			gotStart := n1Recv(t, rec, tc.name+" start")
			if gotStart.T != start.T || gotStart.ID == "" || gotStart.ID == clientID {
				t.Fatalf("agent received start %+v (want internal id, not client id %q)", gotStart, clientID)
			}
			internal := gotStart.ID
			if !hasRoute(env, "node1", clientID) {
				t.Fatal("upload start did not register a route")
			}
			// fack 是过程回执，不是终态。
			agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: internal, OK: true, Offset: tc.offset, Path: "/tmp/x"})
			ack := ctrl.nextNonAgents(2 * time.Second)
			if ack == nil || ack.T != "fack" || ack.ID != clientID || ack.Offset != tc.offset {
				t.Fatalf("fack reply = %+v", ack)
			}
			if !hasRoute(env, "node1", clientID) {
				t.Fatal("fack released the upload route")
			}
			for i, d := range tc.chunks {
				ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: clientID, D: d})
				got := n1Recv(t, rec, fmt.Sprintf("chunk %d", i))
				if got.T != "fchunk" || got.ID != internal || got.D != d {
					t.Fatalf("agent chunk %d = %+v (want internal id %q)", i, got, internal)
				}
			}
			ctrl.send(&wa.Msg{T: "fend", Agent: "node1", ID: clientID})
			end := n1Recv(t, rec, "ctrl fend")
			if end.T != "fend" || end.ID != internal {
				t.Fatalf("ctrl fend forwarded as %+v (want internal id %q)", end, internal)
			}
			if !hasRoute(env, "node1", clientID) {
				t.Fatal("ctrl fend released the route before the node terminal reply")
			}
			// 节点终态 fend 才释放路由。
			agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internal, OK: true, Size: start.Size, SHA256: tc.sha})
			done := ctrl.nextNonAgents(2 * time.Second)
			if done == nil || done.T != "fend" || done.ID != clientID || !done.OK {
				t.Fatalf("node terminal fend = %+v", done)
			}
			n1WaitNoRoutes(t, env)
			n1ExpectQuietAgent(t, rec, 100*time.Millisecond)
			ctrl.expectQuiet(100 * time.Millisecond)
			assertCtrlAlive(t, ctrl)
		})
	}
}

func TestN1UploadFollowupsRejectWrongOwnerNodeTypeAndUnknownID(t *testing.T) {
	env := newTestHub(t)
	agent1, rec1 := n1AgentRecorder(t, env, "node1")
	_, rec2 := n1AgentRecorder(t, env, "node2")
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-a", Path: "a", Size: 1})
	upA := n1Recv(t, rec1, "put up-a")
	ctrlB.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-b", Path: "b", Size: 1})
	upB := n1Recv(t, rec1, "put up-b")
	ctrlA.send(&wa.Msg{T: "get", Agent: "node1", ID: "dl-a", Path: "d"})
	dlA := n1Recv(t, rec1, "get dl-a")
	ctrlA.send(&wa.Msg{T: "exec", Agent: "node1", ID: "ex-a", Cmd: "id"})
	exA := n1Recv(t, rec1, "exec ex-a")
	ctrlA.send(&wa.Msg{T: "shell_start", Agent: "node1", ID: "sh-a"})
	shA := n1Recv(t, rec1, "shell_start sh-a")
	for _, m := range []*wa.Msg{upA, upB, dlA, exA, shA} {
		if m.ID == "" || m.ID == "up-a" || m.ID == "up-b" || m.ID == "dl-a" || m.ID == "ex-a" || m.ID == "sh-a" {
			t.Fatalf("node saw unisolated operation id: %+v", m)
		}
	}

	// 另一控制端持有同名 clientID：后续帧冲突拒绝，不转发。
	for _, typ := range []string{"fchunk", "fend"} {
		ctrlB.send(&wa.Msg{T: typ, Agent: "node1", ID: "up-a", D: "eA=="})
		em := ctrlB.nextType("err", 2*time.Second)
		if em == nil || em.ID != "up-a" || !strings.Contains(em.Msg, "already in use") {
			t.Fatalf("foreign %s expected conflict err, got %+v", typ, em)
		}
		n1ExpectQuietAgent(t, rec1, 100*time.Millisecond)
	}
	// 同一控制端把后续帧指向另一个节点：节点上不存在该上传，必须拒绝且不转发。
	for _, typ := range []string{"fchunk", "fend"} {
		ctrlA.send(&wa.Msg{T: typ, Agent: "node2", ID: "up-a", D: "eA=="})
		em := ctrlA.nextType("err", 2*time.Second)
		if em == nil || em.ID != "up-a" || !strings.Contains(em.Msg, "no active session") {
			t.Fatalf("wrong-node %s expected no-active-session err, got %+v", typ, em)
		}
		n1ExpectQuietAgent(t, rec2, 100*time.Millisecond)
	}
	// 未知 ID、空 ID：拒绝，不新建路由、不转发。
	for _, typ := range []string{"fchunk", "fend"} {
		ctrlA.send(&wa.Msg{T: typ, Agent: "node1", ID: "unknown-up", D: "eA=="})
		em := ctrlA.nextType("err", 2*time.Second)
		if em == nil || em.ID != "unknown-up" || !strings.Contains(em.Msg, "no active session") {
			t.Fatalf("unknown-id %s expected no-active-session err, got %+v", typ, em)
		}
		n1ExpectQuietAgent(t, rec1, 100*time.Millisecond)
	}
	for _, typ := range []string{"fchunk", "fend"} {
		ctrlA.send(&wa.Msg{T: typ, Agent: "node1", D: "eA=="})
		em := ctrlA.nextType("err", 2*time.Second)
		if em == nil || !strings.Contains(em.Msg, "no active session") {
			t.Fatalf("empty-id %s expected no-active-session err, got %+v", typ, em)
		}
		n1ExpectQuietAgent(t, rec1, 100*time.Millisecond)
	}
	// 反向/其它 stream：下载、exec、shell 路由都不能接收上传后续帧。
	for _, tc := range []struct{ id, typName string }{
		{"dl-a", "download"},
		{"ex-a", "exec"},
		{"sh-a", "shell"},
	} {
		for _, typ := range []string{"fchunk", "fend"} {
			ctrlA.send(&wa.Msg{T: typ, Agent: "node1", ID: tc.id, D: "eA=="})
			em := ctrlA.nextType("err", 2*time.Second)
			if em == nil || em.ID != tc.id || !strings.Contains(em.Msg, "no active session") {
				t.Fatalf("%s on %s route expected no-active-session err, got %+v", typ, tc.typName, em)
			}
			n1ExpectQuietAgent(t, rec1, 100*time.Millisecond)
		}
	}
	// 在活动流路由上混用不同类型的新请求（put 复用 get 的 ID）也必须拒绝。
	ctrlA.send(&wa.Msg{T: "put", Agent: "node1", ID: "dl-a", Path: "x", Size: 1})
	if em := ctrlA.nextType("err", 2*time.Second); em == nil || em.ID != "dl-a" || !strings.Contains(em.Msg, "already in use") {
		t.Fatalf("put reusing download route expected conflict err, got %+v", em)
	}
	n1ExpectQuietAgent(t, rec1, 100*time.Millisecond)

	if n := routeCountForPeers(env); n != 5 {
		t.Fatalf("rejected followups changed route count: %d, want 5", n)
	}

	// 属主继续完成自己的上传。
	ctrlA.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-a", D: "YQ=="})
	if got := n1Recv(t, rec1, "up-a chunk"); got.T != "fchunk" || got.ID != upA.ID || got.D != "YQ==" {
		t.Fatalf("owner's chunk after rejected attempts = %+v", got)
	}
	ctrlA.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-a"})
	if got := n1Recv(t, rec1, "up-a fend"); got.T != "fend" || got.ID != upA.ID {
		t.Fatalf("owner's fend after rejected attempts = %+v", got)
	}
	agent1.send(&wa.Msg{T: "fend", Agent: "node1", ID: upA.ID, OK: true})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-a" {
		t.Fatalf("up-a terminal reply = %+v", m)
	}

	ctrlB.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-b", D: "Yg=="})
	if got := n1Recv(t, rec1, "up-b chunk"); got.T != "fchunk" || got.ID != upB.ID || got.D != "Yg==" {
		t.Fatalf("ctrlB chunk = %+v", got)
	}
	ctrlB.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-b"})
	if got := n1Recv(t, rec1, "up-b fend"); got.T != "fend" || got.ID != upB.ID {
		t.Fatalf("ctrlB fend = %+v", got)
	}
	agent1.send(&wa.Msg{T: "fend", Agent: "node1", ID: upB.ID, OK: true})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-b" {
		t.Fatalf("up-b terminal reply = %+v", m)
	}

	// 原下载流保持可用并正常释放。
	agent1.send(&wa.Msg{T: "fbegin", Agent: "node1", ID: dlA.ID, OK: true})
	agent1.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: dlA.ID, D: "eA=="})
	agent1.send(&wa.Msg{T: "fend", Agent: "node1", ID: dlA.ID, OK: true})
	for _, typ := range []string{"fbegin", "fchunk", "fend"} {
		m := ctrlA.nextNonAgents(2 * time.Second)
		if m == nil || m.T != typ || m.ID != "dl-a" {
			t.Fatalf("download stream reply %s = %+v", typ, m)
		}
	}
	// exec 路由保持可用。
	agent1.send(&wa.Msg{T: "out", Agent: "node1", ID: exA.ID, D: "ok"})
	agent1.send(&wa.Msg{T: "exit", Agent: "node1", ID: exA.ID, Code: 0})
	for _, typ := range []string{"out", "exit"} {
		m := ctrlA.nextNonAgents(2 * time.Second)
		if m == nil || m.T != typ || m.ID != "ex-a" {
			t.Fatalf("exec reply %s = %+v", typ, m)
		}
	}
	// shell 路由保持可用并能正常停止释放。
	ctrlA.send(&wa.Msg{T: "shell_stop", Agent: "node1", ID: "sh-a"})
	if got := n1Recv(t, rec1, "shell_stop"); got.T != "shell_stop" || got.ID != shA.ID {
		t.Fatalf("shell_stop forwarded as %+v", got)
	}
	n1WaitNoRoutes(t, env)
	ctrlB.expectQuiet(100 * time.Millisecond)
}

func TestN1UploadRouteRetainedUntilTerminalAndLatePacketsRejected(t *testing.T) {
	env := newTestHub(t)
	agent, rec := n1AgentRecorder(t, env, "node1")
	ctrl := connectCtrl(t, env)

	ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-hold", Path: "h", Size: 2})
	start := n1Recv(t, rec, "put start")
	internal := start.ID
	agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: internal, OK: true})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "up-hold" {
		t.Fatalf("fack reply = %+v", m)
	}
	ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-hold", D: "aGk="})
	if m := n1Recv(t, rec, "chunk"); m.T != "fchunk" || m.ID != internal {
		t.Fatalf("chunk = %+v", m)
	}
	ctrl.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-hold"})
	if m := n1Recv(t, rec, "fend"); m.T != "fend" || m.ID != internal {
		t.Fatalf("fend = %+v", m)
	}
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("route released when the controller finished sending")
	}

	// 控制端已经 fend 后，迟到分块、重复 fend、以及复用该 ID 的新 put 都不能越过等待中的终态。
	late := []struct {
		msg  *wa.Msg
		want string
	}{
		{&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-hold", D: "bGF0ZQ=="}, "no active session"},
		{&wa.Msg{T: "fend", Agent: "node1", ID: "up-hold"}, "no active session"},
		{&wa.Msg{T: "put", Agent: "node1", ID: "up-hold", Path: "again", Size: 1}, "already in use"},
	}
	for _, tc := range late {
		ctrl.send(tc.msg)
		em := ctrl.nextType("err", 2*time.Second)
		if em == nil || em.ID != "up-hold" || !strings.Contains(em.Msg, tc.want) {
			t.Fatalf("post-fend %s expected %q, got %+v", tc.msg.T, tc.want, em)
		}
		n1ExpectQuietAgent(t, rec, 100*time.Millisecond)
	}
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("late controller packets released the pending upload route")
	}

	// 节点的非终态回执（msg ok / fack）不得提前释放上传路由。
	agent.send(&wa.Msg{T: "msg", Agent: "node1", ID: internal, Msg: "ok"})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "msg" || m.ID != "up-hold" {
		t.Fatalf("msg reply = %+v", m)
	}
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("non-terminal msg ok released the upload route")
	}
	agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: internal, OK: true})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "up-hold" {
		t.Fatalf("second fack reply = %+v", m)
	}
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("non-terminal fack released the upload route")
	}

	// 节点终态 fend 释放路由。
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internal, OK: true, SHA256: "x"})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-hold" || !m.OK {
		t.Fatalf("terminal fend reply = %+v", m)
	}
	n1WaitNoRoutes(t, env)

	// 路由释放后，迟到的控制端后续帧与旧代节点终态都必须被丢弃。
	for _, typ := range []string{"fchunk", "fend"} {
		ctrl.send(&wa.Msg{T: typ, Agent: "node1", ID: "up-hold", D: "bGF0ZQ=="})
		em := ctrl.nextType("err", 2*time.Second)
		if em == nil || em.ID != "up-hold" || !strings.Contains(em.Msg, "no active session") {
			t.Fatalf("late %s after release expected no-active-session err, got %+v", typ, em)
		}
		n1ExpectQuietAgent(t, rec, 100*time.Millisecond)
	}
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internal, OK: true})
	agent.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: internal, D: "eA=="})
	ctrl.expectQuiet(150 * time.Millisecond)

	// 同一控制端以同一 clientID 新建上传得到新的内部 ID；旧代终态不得释放新路由。
	ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-hold", Path: "new", Size: 1})
	start2 := n1Recv(t, rec, "second put")
	if start2.ID == internal || start2.ID == "" {
		t.Fatalf("reused client id got stale internal id: old=%q new=%q", internal, start2.ID)
	}
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("new upload route missing")
	}
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internal, OK: true})
	ctrl.expectQuiet(150 * time.Millisecond)
	if !hasRoute(env, "node1", "up-hold") {
		t.Fatal("late terminal of previous generation released the new upload route")
	}
	ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-hold", D: "eA=="})
	if m := n1Recv(t, rec, "second chunk"); m.T != "fchunk" || m.ID != start2.ID {
		t.Fatalf("second upload chunk = %+v", m)
	}
	ctrl.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-hold"})
	if m := n1Recv(t, rec, "second fend"); m.T != "fend" || m.ID != start2.ID {
		t.Fatalf("second upload fend = %+v", m)
	}
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: start2.ID, OK: true})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-hold" {
		t.Fatalf("second upload terminal = %+v", m)
	}
	n1WaitNoRoutes(t, env)

	// 节点 err 同样是终态并执行失败清理；之后迟到的分块被拒绝。
	ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-err", Path: "e", Size: 1})
	start3 := n1Recv(t, rec, "err put")
	ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-err", D: "eA=="})
	if m := n1Recv(t, rec, "err chunk"); m.T != "fchunk" || m.ID != start3.ID {
		t.Fatalf("err upload chunk = %+v", m)
	}
	agent.send(&wa.Msg{T: "err", Agent: "node1", ID: start3.ID, Msg: "disk full"})
	if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "err" || m.ID != "up-err" {
		t.Fatalf("node err terminal = %+v", m)
	}
	n1WaitNoRoutes(t, env)
	ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-err", D: "eA=="})
	if em := ctrl.nextType("err", 2*time.Second); em == nil || em.ID != "up-err" || !strings.Contains(em.Msg, "no active session") {
		t.Fatalf("late chunk after node err = %+v", em)
	}
	n1ExpectQuietAgent(t, rec, 100*time.Millisecond)
}

func TestN1UploadLateTerminalCannotReleaseReusedIDAfterDisconnect(t *testing.T) {
	env := newTestHub(t)
	agent, rec := n1AgentRecorder(t, env, "node1")
	ctrlA := connectCtrl(t, env)

	ctrlA.send(&wa.Msg{T: "put", Agent: "node1", ID: "same-id", Path: "a", Size: 2})
	startA := n1Recv(t, rec, "ctrlA put")
	internalA := startA.ID
	agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: internalA, OK: true})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "same-id" {
		t.Fatalf("ctrlA fack = %+v", m)
	}
	ctrlA.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "same-id", D: "b2xk"})
	if m := n1Recv(t, rec, "ctrlA chunk"); m.T != "fchunk" || m.ID != internalA {
		t.Fatalf("ctrlA chunk = %+v", m)
	}
	// 上传中途控制端断线：路由必须清理归零。
	_ = ctrlA.conn.Close()
	n1WaitNoRoutes(t, env)

	// 新控制端复用同名 clientID：获得新的内部操作 ID（新代）。
	ctrlB := connectCtrl(t, env)
	ctrlB.send(&wa.Msg{T: "put", Agent: "node1", ID: "same-id", Path: "b", Size: 1})
	startB := n1Recv(t, rec, "ctrlB put")
	internalB := startB.ID
	if internalB == internalA {
		t.Fatalf("internal operation id reused across generations: %q", internalB)
	}
	// 旧代节点终态/数据迟到：不得送达 ctrlB，也不得释放新路由。
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internalA, OK: true})
	agent.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: internalA, D: "bGF0ZQ=="})
	ctrlB.expectQuiet(150 * time.Millisecond)
	if !hasRoute(env, "node1", "same-id") {
		t.Fatal("late terminal from previous generation released ctrlB's upload route")
	}
	ctrlB.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "same-id", D: "bmV3"})
	if m := n1Recv(t, rec, "ctrlB chunk"); m.T != "fchunk" || m.ID != internalB || m.D != "bmV3" {
		t.Fatalf("ctrlB chunk = %+v", m)
	}
	ctrlB.send(&wa.Msg{T: "fend", Agent: "node1", ID: "same-id"})
	if m := n1Recv(t, rec, "ctrlB fend"); m.T != "fend" || m.ID != internalB {
		t.Fatalf("ctrlB fend = %+v", m)
	}
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: internalB, OK: true})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "same-id" {
		t.Fatalf("ctrlB terminal = %+v", m)
	}
	n1WaitNoRoutes(t, env)
}

func TestN1UploadDisconnectsCleanRoutes(t *testing.T) {
	t.Run("controller-mid-upload", func(t *testing.T) {
		env := newTestHub(t)
		agent, rec := n1AgentRecorder(t, env, "node1")
		ctrl := connectCtrl(t, env)
		ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "drop-mid", Path: "a", Size: 2})
		start := n1Recv(t, rec, "put")
		agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: start.ID, OK: true})
		if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "drop-mid" {
			t.Fatalf("fack = %+v", m)
		}
		ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "drop-mid", D: "aGk="})
		if m := n1Recv(t, rec, "chunk"); m.T != "fchunk" || m.ID != start.ID {
			t.Fatalf("chunk = %+v", m)
		}
		_ = ctrl.conn.Close()
		n1WaitNoRoutes(t, env)
		agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: start.ID, OK: true})
		time.Sleep(100 * time.Millisecond)
		n1AssertNoRoutes(t, env)
	})

	t.Run("controller-after-fend", func(t *testing.T) {
		env := newTestHub(t)
		agent, rec := n1AgentRecorder(t, env, "node1")
		ctrl := connectCtrl(t, env)
		ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "drop-end", Path: "a", Size: 1})
		start := n1Recv(t, rec, "put")
		agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: start.ID, OK: true})
		if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "drop-end" {
			t.Fatalf("fack = %+v", m)
		}
		ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "drop-end", D: "eA=="})
		if m := n1Recv(t, rec, "chunk"); m.T != "fchunk" || m.ID != start.ID {
			t.Fatalf("chunk = %+v", m)
		}
		ctrl.send(&wa.Msg{T: "fend", Agent: "node1", ID: "drop-end"})
		if m := n1Recv(t, rec, "fend"); m.T != "fend" || m.ID != start.ID {
			t.Fatalf("fend = %+v", m)
		}
		if !hasRoute(env, "node1", "drop-end") {
			t.Fatal("route released before node terminal")
		}
		_ = ctrl.conn.Close()
		n1WaitNoRoutes(t, env)
		agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: start.ID, OK: true})
		time.Sleep(100 * time.Millisecond)
		n1AssertNoRoutes(t, env)
	})

	t.Run("agent-mid-upload", func(t *testing.T) {
		env := newTestHub(t)
		agent, rec := n1AgentRecorder(t, env, "node1")
		ctrl := connectCtrl(t, env)
		ctrl.send(&wa.Msg{T: "put", Agent: "node1", ID: "drop-agent", Path: "a", Size: 2})
		start := n1Recv(t, rec, "put")
		agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: start.ID, OK: true})
		if m := ctrl.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "drop-agent" {
			t.Fatalf("fack = %+v", m)
		}
		ctrl.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "drop-agent", D: "aGk="})
		if m := n1Recv(t, rec, "chunk"); m.T != "fchunk" || m.ID != start.ID {
			t.Fatalf("chunk = %+v", m)
		}
		_ = agent.conn.Close()
		n1WaitNoRoutes(t, env)
		// 节点断线后，原上传的迟到控制端分块必须被拒且不转发。
		for _, typ := range []string{"fchunk", "fend"} {
			ctrl.send(&wa.Msg{T: typ, Agent: "node1", ID: "drop-agent", D: "bGF0ZQ=="})
			em := ctrl.nextType("err", 2*time.Second)
			// 目标节点已离线时先报 agent offline；无论哪种拒绝都必须不转发且不留路由。
			if em == nil || em.ID != "drop-agent" ||
				(!strings.Contains(em.Msg, "agent offline") && !strings.Contains(em.Msg, "no active session")) {
				t.Fatalf("after agent disconnect %s expected rejection, got %+v", typ, em)
			}
		}
		assertCtrlAlive(t, ctrl)
		n1AssertNoRoutes(t, env)
	})
}

func TestN1UploadConcurrentControllersNoCrosstalk(t *testing.T) {
	env := newTestHub(t)
	agent, rec := n1AgentRecorder(t, env, "node1")
	ctrlA := connectCtrl(t, env)
	ctrlB := connectCtrl(t, env)
	const chunks = 8

	ctrlA.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-a", Path: "a", Size: chunks})
	startA := n1Recv(t, rec, "A put")
	ctrlB.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-b", Path: "b", Size: chunks})
	startB := n1Recv(t, rec, "B put")
	if startA.ID == startB.ID || startA.ID == "" || startB.ID == "" {
		t.Fatalf("concurrent uploads share internal id: A=%q B=%q", startA.ID, startB.ID)
	}
	// 另一控制端在 A 的请求存活时复用同名 ID 必须被拒，且不得到达节点。
	ctrlB.send(&wa.Msg{T: "put", Agent: "node1", ID: "up-a", Path: "steal", Size: 1})
	if em := ctrlB.nextType("err", 2*time.Second); em == nil || em.ID != "up-a" || !strings.Contains(em.Msg, "already in use") {
		t.Fatalf("duplicate client id on live upload expected conflict err, got %+v", em)
	}
	n1ExpectQuietAgent(t, rec, 100*time.Millisecond)

	agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: startA.ID, OK: true})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "up-a" {
		t.Fatalf("ctrlA fack = %+v", m)
	}
	agent.send(&wa.Msg{T: "fack", Agent: "node1", ID: startB.ID, OK: true})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "fack" || m.ID != "up-b" {
		t.Fatalf("ctrlB fack = %+v", m)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < chunks; i++ {
			ctrlA.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-a", D: fmt.Sprintf("A-%d", i)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < chunks; i++ {
			ctrlB.send(&wa.Msg{T: "fchunk", Agent: "node1", ID: "up-b", D: fmt.Sprintf("B-%d", i)})
		}
	}()
	seenA := make([]string, 0, chunks)
	seenB := make([]string, 0, chunks)
	for i := 0; i < 2*chunks; i++ {
		m := n1Recv(t, rec, "interleaved chunk")
		if m.T != "fchunk" {
			t.Fatalf("interleaved chunk has type %q: %+v", m.T, m)
		}
		switch m.ID {
		case startA.ID:
			if !strings.HasPrefix(m.D, "A-") {
				t.Fatalf("ctrlA chunk leaked into crosstalk: %+v", m)
			}
			seenA = append(seenA, m.D)
		case startB.ID:
			if !strings.HasPrefix(m.D, "B-") {
				t.Fatalf("ctrlB chunk leaked into crosstalk: %+v", m)
			}
			seenB = append(seenB, m.D)
		default:
			t.Fatalf("chunk has foreign internal id %q: %+v", m.ID, m)
		}
	}
	wg.Wait()
	if len(seenA) != chunks || len(seenB) != chunks {
		t.Fatalf("interleaved chunk counts A=%d B=%d, want %d each", len(seenA), len(seenB), chunks)
	}
	for i := 0; i < chunks; i++ {
		if seenA[i] != fmt.Sprintf("A-%d", i) || seenB[i] != fmt.Sprintf("B-%d", i) {
			t.Fatalf("per-controller chunk order violated: A=%v B=%v", seenA, seenB)
		}
	}
	ctrlA.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-a"})
	ctrlB.send(&wa.Msg{T: "fend", Agent: "node1", ID: "up-b"})
	ends := map[string]bool{}
	for i := 0; i < 2; i++ {
		m := n1Recv(t, rec, "concurrent fend")
		if m.T != "fend" {
			t.Fatalf("concurrent fend type = %+v", m)
		}
		ends[m.ID] = true
	}
	if !ends[startA.ID] || !ends[startB.ID] {
		t.Fatalf("fend internal ids = %v, want %q and %q", ends, startA.ID, startB.ID)
	}
	if !hasRoute(env, "node1", "up-a") || !hasRoute(env, "node1", "up-b") {
		t.Fatal("controller fend released an upload route before node terminal")
	}

	// 节点以相反顺序终结：各控制端只收到自己的终态，且只释放自己的路由。
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: startB.ID, OK: true})
	if m := ctrlB.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-b" {
		t.Fatalf("ctrlB terminal = %+v", m)
	}
	ctrlA.expectQuiet(100 * time.Millisecond)
	if !hasRoute(env, "node1", "up-a") || hasRoute(env, "node1", "up-b") {
		t.Fatalf("terminal release affected wrong route: up-a=%v up-b=%v", hasRoute(env, "node1", "up-a"), hasRoute(env, "node1", "up-b"))
	}
	agent.send(&wa.Msg{T: "fend", Agent: "node1", ID: startA.ID, OK: true})
	if m := ctrlA.nextNonAgents(2 * time.Second); m == nil || m.T != "fend" || m.ID != "up-a" {
		t.Fatalf("ctrlA terminal = %+v", m)
	}
	n1WaitNoRoutes(t, env)
	ctrlA.expectQuiet(100 * time.Millisecond)
	ctrlB.expectQuiet(100 * time.Millisecond)
	assertCtrlAlive(t, ctrlA)
	assertCtrlAlive(t, ctrlB)
}
