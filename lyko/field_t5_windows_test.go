//go:build integration

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// All TCP flows in one direction share one serialization clock. Propagation
// is pipelined separately so small reads don't pay a whole RTT per block.
type t5Link struct {
	mu             sync.Mutex
	next           time.Time
	bytesPerSecond int
}

func (l *t5Link) reserve(n int) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.After(l.next) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(n) * time.Second / time.Duration(l.bytesPerSecond))
	return l.next.Add(50 * time.Millisecond)
}

func (l *t5Link) pump(dst, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	type block struct {
		at   time.Time
		data []byte
	}
	queue := make(chan block, 16)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(queue)
		for {
			buf := make([]byte, 16384)
			n, err := src.Read(buf)
			if n > 0 {
				select {
				case queue <- block{l.reserve(n), buf[:n]}:
				case <-stop:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for b := range queue {
		time.Sleep(time.Until(b.at))
		if _, err := dst.Write(b.data); err != nil {
			return
		}
	}
}

func t5Client(t *testing.T, addr, key, ca string, up, down *t5Link) *ctl {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		local, err := listener.Accept()
		if err != nil {
			return
		}
		hub, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			local.Close()
			return
		}
		go up.pump(hub, local)
		down.pump(local, hub)
	}()
	c, err := dial([]string{"wss://" + listener.Addr().String() + "/ws"}, nil, "", "", key, ca, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.conn.Close()
		select {
		case <-c.doneCh:
		case <-time.After(3 * time.Second):
			t.Error("controller did not close")
		}
	})
	if len(c.awaitAgents(3*time.Second)) != 2 || c.agentByID("A") == nil || c.agentByID("B") == nil {
		t.Fatal("expected both test nodes")
	}
	return c
}

// Builds unmodified binaries and never reads credentials from a real profile.
func t5Lab(t *testing.T) (addr, key, ca, dir string) {
	t.Helper()
	dir = t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, name := range []string{"lykod", "lykohub"} {
		cmd := exec.Command("go", "build", "-o", path(name+".exe"), "./"+name)
		cmd.Dir = ".."
		cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build: %v %s", err, b)
		}
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(path(name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	launch := func(name string, args ...string) {
		cmd := exec.CommandContext(t.Context(), path(name+".exe"), args...)
		cmd.Dir = dir
		cmd.Env = []string{}
		for _, env := range os.Environ() {
			upper := strings.ToUpper(env)
			if !strings.HasPrefix(upper, "LYKO") && !strings.HasPrefix(upper, "AGCTL_") {
				cmd.Env = append(cmd.Env, env)
			}
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = listener.Addr().String()
	listener.Close()
	random := func() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
	key = random()
	a, b := random(), random()
	write("keys", []byte(key+" ctrl-ro observer\n"+a+" agent A\n"+b+" agent B\n"))
	ca = path("ca.pem")
	launch("lykohub", "-addr", addr, "-tls-selfsign", "-tls-selfsign-out", ca, "-tls-host", "127.0.0.1", "-keysfile", path("keys"), "-audit", path("hub.jsonl"))
	wait := func(name, marker string, count int) {
		for until := time.Now().Add(12 * time.Second); ; time.Sleep(30 * time.Millisecond) {
			data, _ := os.ReadFile(path(name))
			if strings.Count(string(data), marker) >= count {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("waiting for %s", name)
			}
		}
	}
	wait("ca.pem", "BEGIN CERTIFICATE", 1)
	for id, token := range map[string]string{"A": a, "B": b} {
		data, err := json.Marshal(map[string]any{"urls": []string{"wss://" + addr + "/ws"}, "token": token, "id": id, "caCert": ca})
		if err != nil {
			t.Fatal(err)
		}
		write(id+".json", data)
		launch("lykod", "-config", path(id+".json"), "-read-only")
	}
	wait("hub.jsonl", `"agent_online"`, 2)
	return
}

type t5Download struct {
	code                int
	out                 *fileOut
	elapsed, first, gap time.Duration
	finished            time.Time
}

func t5Get(c *ctl, src, dst string, rate, seconds int, stall bool) t5Download {
	var d t5Download
	start := time.Now()
	prev := start
	ops := wssFileCommitOps()
	original := ops.Write
	ops.Write = func(f wa.CommitHandle, p []byte) (int, error) {
		if stall && time.Since(start) >= 2*time.Second {
			time.Sleep(2 * time.Second)
			stall = false
		}
		n, err := original(f, p)
		now := time.Now()
		if d.first == 0 {
			d.first = now.Sub(start)
		} else {
			d.gap = max(d.gap, now.Sub(prev))
		}
		prev = now
		return n, err
	}
	timeout := time.Duration(seconds+60) * time.Second
	d.out, d.code = c.getJSONWithinOps("A", src, dst, 0, rate, timeout, xferOpts{Path: pathPolicy{RelayOnly: true}}, nil, c.budgetFrom(timeout, true), ops)
	d.finished = time.Now()
	d.elapsed = d.finished.Sub(start)
	return d
}

// Run one case per process. T5_CASE selects idle/shared/separate and
// T5_MBIT selects 1 or 10. Without explicit selection this long test skips.
func TestFieldT5WSS(t *testing.T) {
	mode := os.Getenv("T5_CASE")
	if mode == "" {
		t.Skip("set T5_CASE and T5_MBIT to opt in")
	}
	if mode != "idle" && mode != "shared" && mode != "separate" {
		t.Fatal("invalid T5_CASE")
	}
	mbit := map[string]int{"1": 1, "10": 10}[os.Getenv("T5_MBIT")]
	if mbit == 0 {
		t.Fatal("invalid T5_MBIT")
	}
	seconds := 600
	if testing.Short() {
		seconds = 6
	}
	addr, key, ca, dir := t5Lab(t)
	up, down := &t5Link{bytesPerSecond: mbit * 125000}, &t5Link{bytesPerSecond: mbit * 125000}
	a := t5Client(t, addr, key, ca, up, down)
	b := a
	if mode == "separate" {
		b = t5Client(t, addr, key, ca, up, down)
	}
	meta := filepath.Join(dir, "metadata")
	if err := os.WriteFile(meta, []byte("B"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func() bool {
		s, code := b.statPath("B", meta, false, 5*time.Second)
		return code == exitOK && s != nil && s.OK && s.Agent == "B" && s.Path == meta && s.Size == 1 && !s.Dir
	}
	if !check() {
		t.Fatal("preflight failed")
	}
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "target")
	// Base64 expands the 72% payload rate to about 96% of the shaped wire rate.
	rate := 90000 * mbit
	size := int64(rate) * (int64(seconds) + 4)
	var want string
	done := make(chan t5Download, 1)
	if mode != "idle" {
		f, err := os.Create(src)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Truncate(size)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("fixture: %v %v", err, closeErr)
		}
		want, err = sha256File(src)
		if err != nil {
			t.Fatal(err)
		}
		stall := os.Getenv("T5_STALL") == "1"
		t.Logf("A stall=%t", stall)
		go func() { done <- t5Get(a, src, dst, rate, seconds, stall) }()
		time.Sleep(1500 * time.Millisecond)
	}
	type sample struct {
		idx int
		lat time.Duration
		at  time.Time
		ok  bool
	}
	n := seconds * 2
	results := make(chan sample, n)
	start := time.Now()
	t.Logf("mode=%s mbit=%d n=%d", mode, mbit, n)
	for i := 0; i < n; i++ {
		due := start.Add(time.Duration(i) * 500 * time.Millisecond)
		time.Sleep(time.Until(due))
		go func() {
			ok := check()
			now := time.Now()
			results <- sample{i, now.Sub(due), now, ok}
		}()
	}
	lat := make([]time.Duration, 0, n)
	raw := make([]int64, n)
	last := start
	var silence time.Duration
	for range n {
		r := <-results
		if !r.ok {
			raw[r.idx] = -1
			continue
		}
		lat = append(lat, r.lat)
		raw[r.idx] = r.lat.Microseconds()
		silence = max(silence, r.at.Sub(last))
		if r.at.After(last) {
			last = r.at
		}
	}
	end := start.Add(time.Duration(seconds) * time.Second)
	time.Sleep(time.Until(end))
	silence = max(silence, end.Sub(last))
	t.Logf("B scheduled_us=%v", raw)
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		pct := func(p int) time.Duration { return lat[(len(lat)*p-1)/100] }
		t.Logf("B ok=%d/%d p95=%v p99=%v max=%v longest_silence=%v p95_us=%d", len(lat), n, pct(95), pct(99), lat[len(lat)-1], silence, pct(95).Microseconds())
	}
	if len(lat) != n {
		t.Errorf("B failed %d of %d probes", n-len(lat), n)
	}
	if mode != "idle" {
		d := <-done
		got, err := sha256File(dst)
		if d.code != exitOK || d.out == nil || !d.out.OK || d.out.Size != size || d.out.SHA256 != want || got != want || err != nil || d.out.Mode != "wss-relay" {
			t.Fatalf("A download failed code=%d targetErr=%v result=%+v", d.code, err, d.out)
		}
		if os.Getenv("T5_STALL") == "1" && d.gap < 2*time.Second {
			t.Error("slow disk stall not observed")
		}
		if d.finished.Before(end) || d.finished.Add(-d.elapsed+d.first).After(start) {
			t.Error("A did not cover B measurement window")
		}
		t.Logf("A verified bytes=%d Bps=%.1f first=%v max_write_gap=%v elapsed=%v", size, float64(size)/d.elapsed.Seconds(), d.first, d.gap, d.elapsed)
	}
	if a.activeRequestCount() != 0 || b.activeRequestCount() != 0 {
		t.Error("leaked subscriptions")
	}
}
