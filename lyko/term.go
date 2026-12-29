package main

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/term"
)

// completer 根据当前行返回补全后的 (buf, 光标)；若 cands 非 nil，则把这些候选打印出来。
type completer func(buf []rune, cur int) ([]rune, int, []string)

// lineEditor 是 REPL 的行编辑器：
//   - 终端下进入 raw 模式：支持历史（上下）、光标移动（左右/Home/End）、退格/Delete、
//     Tab 补全、Ctrl-C 清空当前行、Ctrl-D 退出；且在"正在输入"时也能把异步输出
//     （如 shell 回显、agent 上下线）正确插到当前行上方并重绘提示符。
//   - 非终端（管道/重定向）或 AGCTL_PLAIN=1 时退化为最简单的按行读取，不输出 ANSI 控制符。
type lineEditor struct {
	mu      sync.Mutex
	in      io.Reader
	out     io.Writer
	raw     bool
	restore func()

	prompt   string
	buf      []rune
	cur      int
	active   bool
	esc      int
	pend     []byte
	hist     []string
	histPos  int
	saved    []rune
	complete completer

	br *bufio.Reader // 非 raw 模式

	// raw 模式：单条常驻 stdin 读取 goroutine 把字节送进 inCh，
	// 这样在命令执行期间 REPL 也能抢到 Ctrl-C 来中断远端命令，并把其余按键还给行编辑器。
	inCh chan byte
	pre  []byte

	histPath string
	// Ctrl-R 反向历史搜索状态
	searching         bool
	searchQ           []rune
	searchBack        int
	savedBeforeSearch []rune
}

func newLineEditor(complete completer) *lineEditor {
	e := &lineEditor{in: os.Stdin, out: os.Stdout, complete: complete, prompt: "> "}
	if os.Getenv("AGCTL_PLAIN") == "" && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		enableVT()
		if st, err := term.MakeRaw(int(os.Stdin.Fd())); err == nil {
			e.raw = true
			e.restore = func() { _ = term.Restore(int(os.Stdin.Fd()), st) }
		}
	}
	if e.raw {
		e.inCh = make(chan byte, 64)
		go func() {
			one := make([]byte, 1)
			for {
				n, err := os.Stdin.Read(one)
				if n > 0 {
					e.inCh <- one[0]
				}
				if err != nil {
					close(e.inCh)
					return
				}
			}
		}()
	} else {
		e.br = bufio.NewReader(os.Stdin)
	}
	return e
}

func (e *lineEditor) Close() {
	if e.restore != nil {
		e.restore()
	}
}

// Writer 返回可交给 fmt.Fprint 的 writer：raw 模式下自动把 \n 规范成 \r\n，
// 且当用户正在输入时会把文字插到输入行上方并重绘提示符。
func (e *lineEditor) Writer() io.Writer { return editorWriter{e} }

type editorWriter struct{ e *lineEditor }

func (w editorWriter) Write(p []byte) (int, error) {
	w.e.output(string(p))
	return len(p), nil
}

func normNL(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func (e *lineEditor) output(s string) {
	if s == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.raw && e.active {
		var b strings.Builder
		b.WriteString("\r\033[K")
		b.WriteString(normNL(s))
		if !strings.HasSuffix(s, "\n") {
			b.WriteString("\r\n")
		}
		e.drawLocked(&b)
		_, _ = io.WriteString(e.out, b.String())
		return
	}
	if e.raw {
		s = normNL(s)
	}
	_, _ = io.WriteString(e.out, s)
}

func (e *lineEditor) SetPrompt(p string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.prompt == p {
		return
	}
	e.prompt = p
	if e.raw && e.active {
		var b strings.Builder
		e.drawLocked(&b)
		_, _ = io.WriteString(e.out, b.String())
	}
}

// drawLocked 画出 "\r ESC[K" + prompt + buf + 光标回退。
func (e *lineEditor) drawLocked(b *strings.Builder) {
	b.WriteString("\r\033[K")
	b.WriteString(e.prompt)
	b.WriteString(string(e.buf))
	if back := e.colsRightLocked(); back > 0 {
		b.WriteString("\033[")
		b.WriteString(strconv.Itoa(back))
		b.WriteString("D")
	}
}

func (e *lineEditor) colsRightLocked() int {
	n := 0
	for i := e.cur; i < len(e.buf); i++ {
		n += runeCols(e.buf[i])
	}
	return n
}

// runeCols 估算一个字符在终端占几列（CJK 全角算 2）。
func runeCols(r rune) int {
	switch {
	case r == 0 || r < 32:
		return 0
	case r >= 0x1100 && r <= 0x115f,
		r >= 0x2e80 && r <= 0xa4cf && r != 0x303f,
		r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe6f,
		r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

// ReadLine 阻塞读一行（回车结束，不含换行符）。Ctrl-D（空行）或输入流结束返回 io.EOF。
func (e *lineEditor) ReadLine() (string, error) {
	if !e.raw {
		e.mu.Lock()
		p := e.prompt
		e.mu.Unlock()
		_, _ = io.WriteString(e.out, p)
		line, err := e.br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if err == io.EOF && line == "" {
			return "", err
		}
		if strings.TrimSpace(line) != "" && (len(e.hist) == 0 || e.hist[len(e.hist)-1] != line) {
			e.hist = append(e.hist, line)
			e.appendHistoryFile(line)
		}
		e.histPos = len(e.hist)
		if err != nil {
			return line, nil
		}
		return line, nil
	}

	e.mu.Lock()
	e.buf, e.cur, e.saved, e.pend = nil, 0, nil, nil
	e.histPos = len(e.hist)
	e.active = true
	var start strings.Builder
	e.drawLocked(&start)
	_, _ = io.WriteString(e.out, start.String())
	e.mu.Unlock()

	for {
		c, ok := e.nextByte()
		if !ok {
			e.mu.Lock()
			e.active = false
			e.mu.Unlock()
			return "", io.EOF
		}
		if line, done, rerr := e.feed(c); done {
			return line, rerr
		}
	}
}

// nextByte 优先消费被“取消监听器”退回的按键，再从常驻 stdin 通道读。
func (e *lineEditor) nextByte() (byte, bool) {
	if len(e.pre) > 0 {
		b := e.pre[0]
		e.pre = e.pre[1:]
		return b, true
	}
	b, ok := <-e.inCh
	return b, ok
}

// unread 把按键退回给下一次 ReadLine（命令执行期间监听 Ctrl-C 时避免丢输入）。
func (e *lineEditor) unread(b byte) {
	e.mu.Lock()
	e.pre = append(e.pre, b)
	e.mu.Unlock()
}

func (e *lineEditor) feed(c byte) (string, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out strings.Builder
	line, done, rerr := e.handleByteLocked(c, &out)
	if out.Len() > 0 {
		_, _ = io.WriteString(e.out, out.String())
	}
	return line, done, rerr
}

func (e *lineEditor) handleByteLocked(c byte, out *strings.Builder) (string, bool, error) {
	// Ctrl-R 反向历史搜索
	if e.searching {
		return e.handleSearchByteLocked(c, out)
	}
	if c == 18 { // Ctrl-R
		e.searching = true
		e.searchQ = nil
		e.searchBack = 0
		e.savedBeforeSearch = append([]rune(nil), e.buf...)
		e.searchDrawLocked(out)
		return "", false, nil
	}
	if e.esc > 0 {
		switch e.esc {
		case 1: // 收到 ESC
			e.esc = 0
			if c == '[' || c == 'O' {
				e.esc = 2
			}
			return "", false, nil
		case 2: // 收到 ESC [ / ESC O
			e.esc = 0
			switch c {
			case 'A':
				e.histUpLocked()
			case 'B':
				e.histDownLocked()
			case 'C':
				if e.cur < len(e.buf) {
					e.cur++
				}
			case 'D':
				if e.cur > 0 {
					e.cur--
				}
			case 'H':
				e.cur = 0
			case 'F':
				e.cur = len(e.buf)
			case '3':
				e.esc = 3
				return "", false, nil
			}
			e.drawLocked(out)
			return "", false, nil
		case 3: // ESC [ 3 ~
			e.esc = 0
			if c == '~' {
				e.deleteAtCursorLocked()
			}
			e.drawLocked(out)
			return "", false, nil
		}
	}

	switch c {
	case 3: // Ctrl-C：丢弃当前行，重新给提示符
		e.buf, e.cur = nil, 0
		e.histPos = len(e.hist)
		out.WriteString("^C\r\n")
		e.drawLocked(out)
		return "", false, nil
	case 4: // Ctrl-D：空行则返回 EOF，否则删光标处字符
		if len(e.buf) == 0 {
			e.active = false
			out.WriteString("\r\n")
			return "", true, io.EOF
		}
		e.deleteAtCursorLocked()
		e.drawLocked(out)
		return "", false, nil
	case '\r', '\n':
		line := string(e.buf)
		e.buf, e.cur = nil, 0
		e.active = false
		out.WriteString("\r\n")
		if strings.TrimSpace(line) != "" && (len(e.hist) == 0 || e.hist[len(e.hist)-1] != line) {
			e.hist = append(e.hist, line)
			e.appendHistoryFile(line)
		}
		e.histPos = len(e.hist)
		return line, true, nil
	case 127, 8: // 退格
		if e.cur > 0 {
			e.buf = append(e.buf[:e.cur-1], e.buf[e.cur:]...)
			e.cur--
		}
		e.drawLocked(out)
		return "", false, nil
	case '\t':
		if e.complete != nil {
			nb, nc, cands := e.complete(e.buf, e.cur)
			e.buf, e.cur = nb, nc
			if len(cands) > 0 {
				out.WriteString("\r\n")
				out.WriteString(strings.Join(cands, "  "))
				out.WriteString("\r\n")
			}
		}
		e.drawLocked(out)
		return "", false, nil
	case 27: // ESC
		e.esc = 1
		return "", false, nil
	}
	if c < 32 {
		return "", false, nil
	}
	e.pend = append(e.pend, c)
	if utf8.FullRune(e.pend) {
		r, _ := utf8.DecodeRune(e.pend)
		e.pend = nil
		e.buf = append(e.buf, 0)
		copy(e.buf[e.cur+1:], e.buf[e.cur:])
		e.buf[e.cur] = r
		e.cur++
		e.drawLocked(out)
	}
	return "", false, nil
}

func (e *lineEditor) deleteAtCursorLocked() {
	if e.cur < len(e.buf) {
		e.buf = append(e.buf[:e.cur], e.buf[e.cur+1:]...)
	}
}

func (e *lineEditor) histUpLocked() {
	if len(e.hist) == 0 || e.histPos == 0 {
		return
	}
	if e.histPos == len(e.hist) {
		e.saved = append([]rune(nil), e.buf...)
	}
	e.histPos--
	e.buf = []rune(e.hist[e.histPos])
	e.cur = len(e.buf)
}

func (e *lineEditor) histDownLocked() {
	if e.histPos >= len(e.hist) {
		return
	}
	e.histPos++
	if e.histPos == len(e.hist) {
		e.buf = append([]rune(nil), e.saved...)
	} else {
		e.buf = []rune(e.hist[e.histPos])
	}
	e.cur = len(e.buf)
}
