package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestParseREPLIntent(t *testing.T) {
	f, err := parseREPLIntent("exec", "--async --timeout 2s ping -n 20 127.0.0.1")
	if err != nil || !f.Bools["async"] || f.Values["timeout"] != "2s" || f.Body != "ping -n 20 127.0.0.1" {
		t.Fatalf("exec intent=%+v err=%v", f, err)
	}
	g, err := parseREPLIntent("get", "-r --resume C:/a/b.txt C:/dst")
	if err != nil || !g.Bools["recursive"] || !g.Bools["resume"] || len(g.Args) != 2 || g.Args[1] != "C:/dst" {
		t.Fatalf("file intent=%+v err=%v", g, err)
	}
}

func TestReplExtendedCompletion(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "report.txt"), []byte("x"), 0644)
	_ = os.Mkdir(filepath.Join(dir, "sub"), 0755)
	r := &replState{c: &ctl{agents: []wa.AgentInfo{{ID: "pc1"}}}, keyLabels: []string{"pc1", "lab2"}}

	// help 后补全命令名
	nb, nc, _ := r.complete([]rune("help sh"), 7)
	if string(nb) != "help shell" || nc != 10 {
		t.Fatalf("help completion: %q %d", string(nb), nc)
	}
	// revoke 补全已注册的标签
	nb, nc, _ = r.complete([]rune("revoke lab"), 10)
	if string(nb) != "revoke lab2" || nc != 11 {
		t.Fatalf("revoke completion: %q %d", string(nb), nc)
	}
	// put 补全本地文件路径
	line := "put " + filepath.Join(dir, "rep")
	nb, _, cands := r.complete([]rune(line), len([]rune(line)))
	if len(cands) != 0 || !strings.Contains(string(nb), "report.txt") {
		t.Fatalf("local path completion: %q %v", string(nb), cands)
	}
}
