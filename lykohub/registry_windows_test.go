//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual CLI/admin/agent boundaries. All credentials, audit
// files, and TLS state are generated inside this test's private directory.
func TestN2aRegistryWSS(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, name := range []string{"lyko", "lykohub", "lykod"} {
		build := exec.Command("go", "build", "-o", path(name+".exe"), "./"+name)
		build.Dir = ".."
		build.Env = append(build.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build: %v %s", err, out)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := func(name string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, path(name+".exe"), args...)
		c.Dir = dir
		c.Env = []string{}
		for _, x := range os.Environ() {
			k := strings.ToUpper(x)
			if !strings.HasPrefix(k, "LYKO") && !strings.HasPrefix(k, "AGCTL_") {
				c.Env = append(c.Env, x)
			}
		}
		return c
	}
	start := func(c *exec.Cmd) func() {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		stop := func() {
			if c.ProcessState == nil {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}
		t.Cleanup(stop)
		return stop
	}
	addr, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host := addr.Addr().String()
	addr.Close()
	base := []string{"-registry", path("store"), "-registry-key", path("pin"), "-audit", path("audit")}
	run := func(op string, args ...string) []byte {
		t.Helper()
		c := cmd("lykohub", append(append([]string{"-registry-op", op, "-confirm"}, base...), args...)...)
		raw, err := c.Output()
		if err != nil {
			t.Fatalf("registry %s: %v", op, err)
		}
		return raw
	}
	read := func(name string) []byte { b, _ := os.ReadFile(path(name)); return b }
	run("init")
	var secrets []string
	issue := func(name, kind string, extra ...string) credential {
		var result credential
		raw := run("issue", append([]string{"-purpose", kind, "-ttl", "1h", "-credential-out", path(name)}, extra...)...)
		if json.Unmarshal(raw, &result) != nil || !validPublicID(result.ID, "k_") {
			t.Fatal("invalid public receipt")
		}
		var cfg map[string]any
		if json.Unmarshal(read(name), &cfg) != nil {
			t.Fatal("delivery")
		}
		secrets = append(secrets, cfg["token"].(string))
		cfg["urls"] = []string{"wss://" + host + "/ws"}
		cfg["caCert"] = path("ca.pem")
		cfg["auditLog"] = path("client-audit")
		b, _ := json.Marshal(cfg)
		if err = os.WriteFile(path(name), b, 0600); err != nil {
			t.Fatal(err)
		}
		return result
	}
	agent := issue("node", "agent")
	ctrl := issue("observer", "ctrl")
	admin := issue("admin", "ctrl")
	worker := issue("worker", "agent")
	operator := issue("operator", "ctrl")
	rotated := issue("rotated", "ctrl", "-subject", operator.Subject)
	outsider := issue("outsider", "ctrl")
	var data registryData
	if json.Unmarshal(run("show"), &data) != nil {
		t.Fatal("show")
	}
	policy := registryPolicy{Revision: data.Revision, Groups: map[string][]string{"fleet": {agent.Subject}}, Grants: []grant{
		{Credential: ctrl.ID, Role: "observer", Groups: []string{"fleet"}},
		{Credential: admin.ID, Role: "admin", All: true},
	}}
	for _, key := range []credential{operator, rotated, outsider} {
		policy.Grants = append(policy.Grants, grant{Credential: key.ID, Role: "operator", Nodes: []string{worker.Subject}, Actions: []string{"exec", "own_jobs"}})
	}
	b, _ := json.Marshal(policy)
	if err = os.WriteFile(path("policy"), b, 0600); err != nil {
		t.Fatal(err)
	}
	run("check", "-policy", path("policy"))
	run("apply", "-policy", path("policy"))
	server := func() func() {
		stop := start(cmd("lykohub", append(base, "-addr", host, "-tls-selfsign", "-tls-selfsign-out", path("ca.pem"), "-tls-host", "127.0.0.1")...))
		for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if conn, err := net.DialTimeout("tcp4", host, 100*time.Millisecond); err == nil {
				conn.Close()
				return stop
			}
		}
		t.Fatal("hub not listening")
		return nil
	}
	client := func(name string, args ...string) ([]byte, error) {
		return cmd("lyko", append([]string{"--config", path(name), "--json", "--timeout", "3s"}, args...)...).Output()
	}
	stop := server()
	stopNode := start(cmd("lykod", "-config", path("node"), "-read-only"))
	for until := time.Now().Add(8 * time.Second); ; time.Sleep(40 * time.Millisecond) {
		if bytes.Contains(read("audit"), []byte("agent_online")) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("node not online")
		}
	}
	nodes, err := client("observer", "nodes")
	if err != nil || !bytes.Contains(nodes, []byte(agent.Subject)) {
		t.Fatal("observer cannot see enrolled node")
	}
	if _, err = client("observer", "keys"); err == nil {
		t.Fatal("observer read registry")
	}
	keys, err := client("admin", "keys")
	if err != nil || !bytes.Contains(keys, []byte(ctrl.ID)) {
		t.Fatal("missing public id")
	}
	receipt, err := client("admin", "-y", "revoke", ctrl.ID)
	if err != nil || !bytes.Contains(receipt, []byte("nodeCleanup")) || !bytes.Contains(receipt, []byte("unknown")) {
		t.Fatalf("missing differentiated revocation receipt: %v", err)
	}
	if _, err = client("observer", "nodes"); err == nil {
		t.Fatal("re-admitted revoked controller")
	}
	stopWorker := start(cmd("lykod", "-config", path("worker")))
	for until := time.Now().Add(8 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		nodes, err := client("operator", "nodes")
		if err == nil && bytes.Contains(nodes, []byte(worker.Subject)) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("worker not online")
		}
	}
	if out, err := client("operator", "exec", "-y", "-a", worker.Subject, "echo receipt-test"); err != nil || !bytes.Contains(out, []byte("receipt-test")) {
		t.Fatalf("strict sync exec: %v", err)
	}
	raw, err := client("operator", "exec", "--async", "-y", "-a", worker.Subject, "ping -n 30 127.0.0.1")
	var task struct{ Job string }
	if err != nil || json.Unmarshal(raw, &task) != nil || !validPublicID(task.Job, "j_") {
		t.Fatalf("start async: %v", err)
	}
	if out, err := client("outsider", "jobs", "-a", worker.Subject); err != nil || bytes.Contains(out, []byte(task.Job)) {
		t.Fatal("cross-subject list")
	}
	if _, err := client("outsider", "joblog", "-a", worker.Subject, task.Job); err == nil {
		t.Fatal("cross-subject log")
	}
	if out, err := client("rotated", "joblog", "-a", worker.Subject, task.Job); err != nil || !bytes.Contains(out, []byte("running")) {
		t.Fatalf("rotated job access: %v", err)
	}
	receipt, err = client("admin", "-y", "revoke", operator.ID)
	if err != nil || !bytes.Contains(receipt, []byte("confirmed")) {
		t.Fatalf("unconfirmed cleanup: %v", err)
	}
	if out, err := client("rotated", "jobs", "-a", worker.Subject); err != nil || !bytes.Contains(out, []byte(task.Job)) || !bytes.Contains(out, []byte("killed")) {
		t.Fatal("missing terminal task after rotation")
	}
	if _, err := client("operator", "jobs", "-a", worker.Subject); err == nil {
		t.Fatal("revoked issuer still authenticated")
	}
	stopWorker()
	stopNode()
	stop()
	server()
	if _, err = client("observer", "nodes"); err == nil {
		t.Fatal("revocation did not survive restart")
	}
	if _, err = client("admin", "keys"); err != nil {
		t.Fatal("unaffected admin lost access after restart")
	}
	for _, s := range secrets {
		for _, buf := range [][]byte{read("store"), read("audit"), read("client-audit"), run("show"), keys, receipt} {
			if bytes.Contains(buf, []byte(s)) {
				t.Fatal("secret leaked")
			}
		}
	}
}
