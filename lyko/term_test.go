package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func feedAll(e *lineEditor, s string, out *strings.Builder) (string, bool, error) {
	for i := 0; i < len(s); i++ {
		line, done, err := e.handleByteLocked(s[i], out)
		if done || err != nil {
			return line, done, err
		}
	}
	return "", false, nil
}

func newEd() *lineEditor {
	e := &lineEditor{raw: true, prompt: "> "}
	e.active = true
	return e
}

func TestEditorBasicAndCursor(t *testing.T) {
	e := newEd()
	var out strings.Builder
	// 输入 abc，左移两次到 a 后，插入 X，回车 -> aXbc
	if line, done, _ := feedAll(e, "abc\x1b[D\x1b[DX", &out); done {
		t.Fatalf("unexpected done: %q", line)
	}
	line, done, err := feedAll(e, "\r", &out)
	if err != nil || !done || line != "aXbc" {
		t.Fatalf("got line=%q done=%v err=%v", line, done, err)
	}
	if e.active {
		t.Fatal("active should be false after enter")
	}
	if len(e.hist) != 1 || e.hist[0] != "aXbc" {
		t.Fatalf("history=%v", e.hist)
	}
}

func TestEditorBackspaceAndDeleteAndHomeEnd(t *testing.T) {
	e := newEd()
	var out strings.Builder
	// "abcd"，Home，Delete 两次 -> "cd"；End，退格 -> "c"
	feedAll(e, "abcd\x1b[H\x1b[3~\x1b[3~", &out)
	if string(e.buf) != "cd" {
		t.Fatalf("buf=%q", string(e.buf))
	}
	feedAll(e, "\x1b[F\x7f", &out)
	if string(e.buf) != "c" {
		t.Fatalf("buf=%q", string(e.buf))
	}
}

func TestEditorHistory(t *testing.T) {
	e := newEd()
	var out strings.Builder
	feedAll(e, "first\r", &out)
	e.active = true
	feedAll(e, "second\r", &out)
	e.active = true
	feedAll(e, "\x1b[A", &out) // second
	if string(e.buf) != "second" {
		t.Fatalf("up1 buf=%q", string(e.buf))
	}
	feedAll(e, "\x1b[A\x1b[A", &out) // first（顶部再按不动）
	if string(e.buf) != "first" {
		t.Fatalf("up2 buf=%q", string(e.buf))
	}
	feedAll(e, "\x1b[B\x1b[B\x1b[B", &out) // 回到空行
	if string(e.buf) != "" {
		t.Fatalf("down buf=%q", string(e.buf))
	}
}

func TestEditorCtrlCAndCtrlD(t *testing.T) {
	e := newEd()
	var out strings.Builder
	feedAll(e, "zzz\x03", &out) // Ctrl-C 清空
	if len(e.buf) != 0 {
		t.Fatalf("after ^C buf=%q", string(e.buf))
	}
	if !e.active {
		t.Fatal("should still be active after ^C")
	}
	// Ctrl-D 在空行 -> EOF
	_, done, err := feedAll(e, "\x04", &out)
	if !done || err != io.EOF {
		t.Fatalf("ctrl-d empty: done=%v err=%v", done, err)
	}
	// Ctrl-D 在非空行 -> 删除光标处字符
	e2 := newEd()
	var out2 strings.Builder
	feedAll(e2, "ab\x1b[D\x04", &out2) // 光标在 b 上，删除 b
	if string(e2.buf) != "a" {
		t.Fatalf("ctrl-d non-empty buf=%q", string(e2.buf))
	}
}

func TestEditorUTF8(t *testing.T) {
	e := newEd()
	var out strings.Builder
	feedAll(e, "中a", &out)
	if string(e.buf) != "中a" || e.cur != 2 {
		t.Fatalf("buf=%q cur=%d", string(e.buf), e.cur)
	}
	feedAll(e, "\x7f", &out) // 删 a
	if string(e.buf) != "中" {
		t.Fatalf("buf after bs=%q", string(e.buf))
	}
	// 宽度：中 占 2 列 + a 1 列，光标在末尾
	if got := e.colsRightLocked(); got != 0 {
		t.Fatalf("colsRight=%d", got)
	}
	e.cur = 0
	e.buf = []rune("中a")
	if got := e.colsRightLocked(); got != 3 {
		t.Fatalf("colsRight=%d, want 3", got)
	}
}

func TestEditorTabCompletion(t *testing.T) {
	e := newEd()
	e.complete = func(buf []rune, cur int) ([]rune, int, []string) {
		nb := []rune("help ")
		return nb, len(nb), nil
	}
	var out strings.Builder
	feedAll(e, "he\t", &out)
	if string(e.buf) != "help " {
		t.Fatalf("buf=%q", string(e.buf))
	}
	// 多候选：打印候选行，buf 不变
	e2 := newEd()
	e2.complete = func(buf []rune, cur int) ([]rune, int, []string) {
		return buf, cur, []string{"agents", "list"}
	}
	var out2 strings.Builder
	feedAll(e2, "l\t", &out2)
	if !strings.Contains(out2.String(), "agents  list") {
		t.Fatalf("out=%q", out2.String())
	}
}

func TestEditorAsyncOutputRedraw(t *testing.T) {
	var buf bytes.Buffer
	e := &lineEditor{raw: true, out: &buf, prompt: "sh> "}
	e.active = true
	e.buf = []rune("ec")
	e.cur = 2
	e.output("hello\n")
	s := buf.String()
	if !strings.HasPrefix(s, "\r\x1b[K") {
		t.Fatalf("missing erase prefix: %q", s)
	}
	if !strings.Contains(s, "hello\r\n") {
		t.Fatalf("missing normalized output: %q", s)
	}
	if !strings.HasSuffix(s, "sh> ec") {
		t.Fatalf("prompt not redrawn at end: %q", s)
	}
	// 非 active 时直接输出（仅做换行规范化，不带重绘）
	buf.Reset()
	e.active = false
	e.output("x\ny")
	if buf.String() != "x\r\ny" {
		t.Fatalf("inactive output=%q", buf.String())
	}
}

func TestReplCompletionAndUse(t *testing.T) {
	c := &ctl{agents: []wa.AgentInfo{{ID: "node-alpha"}, {ID: "node-alpha2"}, {ID: "lab"}}}
	r := &replState{c: c}
	// 命令补全：唯一前缀 "sh" -> "shell "
	nb, nc, cands := r.complete([]rune("sh"), 2)
	if len(cands) != 0 || string(nb) != "shell " || nc != 6 {
		t.Fatalf("cmd completion: %q %d %v", string(nb), nc, cands)
	}
	// 多候选：输入 "e" -> exec/elevate/exit，buf 不变并返回候选
	_, _, cands = r.complete([]rune("e"), 1)
	if len(cands) != 3 {
		t.Fatalf("expected 3 candidates for 'e', got %v", cands)
	}
	// use 参数补全
	nb, nc, _ = r.complete([]rune("use la"), 6)
	if string(nb) != "use lab" || nc != 7 {
		t.Fatalf("use completion: %q %d", string(nb), nc)
	}
	// use 歧义：prefix "node" 匹配 node-alpha/node-alpha2，先补到公共前缀 node-alpha
	nb, nc, cands = r.complete([]rune("use node"), 8)
	if string(nb) != "use node-alpha" || nc != 14 || len(cands) != 0 {
		t.Fatalf("partial completion: %q %d %v", string(nb), nc, cands)
	}
	// 再按 Tab：node-alpha 是完整 id，但同时也是 node-alpha2 的前缀 -> 列出两个候选
	_, _, cands = r.complete([]rune("use node-alpha"), 14)
	if len(cands) != 2 {
		t.Fatalf("ambiguous candidates=%v", cands)
	}
}

func TestEditorReverseSearch(t *testing.T) {
	e := newEd()
	var out strings.Builder
	feedAll(e, "alpha one\r", &out)
	e.active = true
	feedAll(e, "beta two\r", &out)
	e.active = true
	feedAll(e, "gamma three\r", &out)
	e.active = true
	// Ctrl-R 搜索 "beta"，回车接受并提交
	line, done, err := feedAll(e, "\x12beta\r", &out)
	if err != nil || !done || line != "beta two" {
		t.Fatalf("ctrl-r got line=%q done=%v err=%v out=%q", line, done, err, out.String())
	}
	// Ctrl-R 后 Esc 取消，恢复原缓冲
	e.active = true
	feedAll(e, "draft", &out)
	feedAll(e, "\x12alpha\x1b", &out)
	if string(e.buf) != "draft" || e.searching {
		t.Fatalf("after cancel: buf=%q searching=%v", string(e.buf), e.searching)
	}
}

func TestHistoryPersistence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hist")
	e := newEd()
	e.LoadHistory(p)
	var out strings.Builder
	feedAll(e, "first cmd\r", &out)
	e.active = true
	feedAll(e, "second cmd\r", &out)
	e.active = true
	e2 := newEd()
	e2.LoadHistory(p)
	if len(e2.hist) != 2 || e2.hist[0] != "first cmd" || e2.hist[1] != "second cmd" {
		t.Fatalf("loaded history=%v", e2.hist)
	}
	e2.ClearHistory()
	e3 := newEd()
	e3.LoadHistory(p)
	if len(e3.hist) != 0 {
		t.Fatalf("clear failed: %v", e3.hist)
	}
}
