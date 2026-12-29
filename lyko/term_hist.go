package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---------- REPL 历史持久化与 Ctrl-R 反向搜索 ----------

const maxHistLines = 1000

func defaultHistoryPath() string {
	if p := os.Getenv("LYKO_HIST"); p != "" {
		return p
	}
	if p := os.Getenv("AGCTL_HIST"); p != "" {
		return p
	}
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return ".lykos_history"
	}
	dir := filepath.Join(h, ".lykos")
	_ = os.MkdirAll(dir, 0o700)
	return filepath.Join(dir, "history")
}

func (e *lineEditor) LoadHistory(path string) {
	e.histPath = path
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(string(b), "\n")
	start := 0
	if len(lines) > maxHistLines {
		start = len(lines) - maxHistLines
	}
	for _, ln := range lines[start:] {
		ln = strings.TrimRight(strings.TrimSpace(ln), "\r")
		if ln != "" {
			e.hist = append(e.hist, ln)
		}
	}
	e.histPos = len(e.hist)
}

func (e *lineEditor) appendHistoryFile(line string) {
	if e.histPath == "" || len(line) > 4096 {
		return
	}
	f, err := os.OpenFile(e.histPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
	// 简单截断：超过上限时只保留最后 maxHistLines 行
	if len(e.hist) > maxHistLines {
		e.hist = append([]string(nil), e.hist[len(e.hist)-maxHistLines:]...)
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		for _, ln := range e.hist {
			_, _ = f.WriteString(ln + "\n")
		}
	}
}

func (e *lineEditor) ClearHistory() {
	e.hist = nil
	e.histPos = 0
	if e.histPath != "" {
		_ = os.WriteFile(e.histPath, nil, 0600)
	}
}

func (e *lineEditor) searchFindLocked() int {
	if len(e.hist) == 0 {
		return -1
	}
	q := strings.ToLower(string(e.searchQ))
	start := len(e.hist) - 1 - e.searchBack
	if start < 0 {
		start = len(e.hist) - 1
	}
	for i := start; i >= 0; i-- {
		if q == "" || strings.Contains(strings.ToLower(e.hist[i]), q) {
			return i
		}
	}
	return -1
}

func (e *lineEditor) searchDrawLocked(out *strings.Builder) {
	out.WriteString("\r\033[K(reverse-i-search)`")
	out.WriteString(string(e.searchQ))
	out.WriteString("': ")
	if i := e.searchFindLocked(); i >= 0 {
		out.WriteString(e.hist[i])
	} else {
		out.WriteString("(no match)")
	}
}

func (e *lineEditor) searchEndLocked(accept bool, out *strings.Builder) (string, bool, error) {
	idx := -1
	if accept {
		idx = e.searchFindLocked() // 先用搜索词找到命中项，再清状态
	}
	e.searching = false
	e.searchQ = nil
	e.searchBack = 0
	e.pend = nil
	if idx >= 0 {
		e.buf = []rune(e.hist[idx])
		e.cur = len(e.buf)
	} else {
		e.buf = append([]rune(nil), e.savedBeforeSearch...)
		e.cur = len(e.buf)
	}
	e.savedBeforeSearch = nil
	// Enter 接受命中项后直接提交（与常见 readline 一致）
	if accept {
		return e.handleByteLocked('\r', out)
	}
	e.drawLocked(out)
	return "", false, nil
}

func (e *lineEditor) handleSearchByteLocked(c byte, out *strings.Builder) (string, bool, error) {
	switch c {
	case '\r', '\n':
		return e.searchEndLocked(true, out)
	case 27, 3: // Esc / Ctrl-C 取消搜索（Ctrl-C 不退出 REPL）
		if c == 3 {
			out.WriteString("^C\r\n")
		}
		return e.searchEndLocked(false, out)
	case 18: // 再按 Ctrl-R 找更早的一条
		e.searchBack++
		e.searchDrawLocked(out)
		return "", false, nil
	case 127, 8:
		if len(e.searchQ) > 0 {
			e.searchQ = e.searchQ[:len(e.searchQ)-1]
		}
		e.searchDrawLocked(out)
		return "", false, nil
	}
	if c < 32 {
		return "", false, nil
	}
	e.pend = append(e.pend, c)
	if utf8.FullRune(e.pend) {
		r, _ := utf8.DecodeRune(e.pend)
		e.pend = nil
		e.searchQ = append(e.searchQ, r)
		e.searchBack = 0
		e.searchDrawLocked(out)
	}
	return "", false, nil
}

// historyLine 供 `history` 命令输出带序号的历史（最近 n 条）。
func (e *lineEditor) historyLines(n int) []string {
	if n <= 0 || n > len(e.hist) {
		n = len(e.hist)
	}
	if n == 0 {
		return nil
	}
	out := make([]string, 0, n)
	for i := len(e.hist) - n; i < len(e.hist); i++ {
		out = append(out, strconv.Itoa(i+1)+"  "+e.hist[i])
	}
	return out
}
