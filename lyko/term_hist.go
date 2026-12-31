package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	wa "github.com/carbon-wolf/lykos/common"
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
		// 历史存量不自动删除；但敏感行不再进入内存历史，避免 Ctrl-R/上下键
		// 回放已脱敏记录，或让旧文件里的明文口令继续暴露。
		if ln != "" && historyLineRecordable(ln) {
			e.hist = append(e.hist, ln)
		}
	}
	e.histPos = len(e.hist)
}

// SetHistoryGuard installs an additional predicate for whether an input line may
// be recorded in the editor's ordinary in-memory and persistent history.
func (e *lineEditor) SetHistoryGuard(fn func(line string) bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.historyGuard = fn
}

// historyLineRecordable reports whether line is safe for the ordinary history.
// Lines containing anything the shared credential rules would rewrite, a
// revoke command (case-insensitive, including assignment forms) carrying a
// hex key/prefix, or any command line containing a complete-key-sized (>=32
// contiguous hex chars) run are dropped entirely (never stored in redacted
// form and replayed later). The same predicate is used when loading existing
// history, so sensitive legacy lines are not admitted to memory or Ctrl-R
// after a reload either. History-only filtering never touches SHA/exit fields.
func historyLineRecordable(line string) bool {
	if strings.TrimSpace(line) == "" {
		return false
	}
	if revokeHistoryLineSensitive(line) {
		return false
	}
	return wa.RedactSecretPatterns(line) == line
}

// historySuppressedByPromptLocked is a defense-in-depth fallback so raw shell
// input is skipped even when a caller has not installed a history guard.
func (e *lineEditor) historySuppressedByPromptLocked() bool {
	return strings.HasPrefix(e.prompt, "unsafe-sh>")
}

// recordHistory records a submitted line (non-raw ReadLine path).
func (e *lineEditor) recordHistory(line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.recordHistoryLocked(line)
}

// recordHistoryLocked records a submitted line (caller holds e.mu).
func (e *lineEditor) recordHistoryLocked(line string) {
	defer func() { e.histPos = len(e.hist) }()
	if !historyLineRecordable(line) || e.historySuppressedByPromptLocked() {
		return
	}
	if e.historyGuard != nil && !e.historyGuard(line) {
		return
	}
	if len(e.hist) > 0 && e.hist[len(e.hist)-1] == line {
		return
	}
	e.hist = append(e.hist, line)
	e.appendHistoryFileLocked(line)
}

// appendHistoryFileLocked persists one approved line (caller holds e.mu).
func (e *lineEditor) appendHistoryFileLocked(line string) {
	if e.histPath == "" || len(line) > 4096 {
		return
	}
	f, err := os.OpenFile(e.histPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
	// 简单截断：超过上限时只保留最后 maxHistLines 行。重写时保留文件中原有
	// 的最近 raw 行，避免把只在内存中被过滤的历史存量（如旧版敏感行）自动删掉。
	if len(e.hist) > maxHistLines {
		e.hist = append([]string(nil), e.hist[len(e.hist)-maxHistLines:]...)
		if raw, err := os.ReadFile(e.histPath); err == nil {
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if len(lines) > maxHistLines {
				lines = lines[len(lines)-maxHistLines:]
			}
			_ = f.Truncate(0)
			_, _ = f.Seek(0, 0)
			for _, ln := range lines {
				if ln != "" {
					_, _ = f.WriteString(ln + "\n")
				}
			}
			return
		}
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
