package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

// xferOpts 是单次文件传输的选项（并发安全：只读共享）。
type xferOpts struct {
	Resume       bool
	Compress     bool // gzip 压缩（P2P 单文件 / tar）
	Segments     int  // 单文件下载分段并发数（get，P2P）
	SkipExisting bool // 本地/远端已有同大小文件则跳过
	Overwrite    bool // 强制覆盖（优先于 SkipExisting）
	Tar          bool // 目录传输使用 tar 流式打包/解包
	Sync         bool // 目录差量同步（跳过未变化文件）
	Checksum     bool // 同步/跳过时用 sha256 比对（而非 size+mtime）
	Delete       bool // get -r --sync 时删除本地多余文件
	Progress     bool // 是否打印进度
	Parallel     int  // worker 数；0=自适应
}

func fileIsTTY(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func gzipFileTo(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func gunzipFileTo(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer zr.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, zr); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

// copyPrefix 把 src 的前 n 字节复制到新文件 dst（截断），用于断点续传准备 .part。
func copyPrefix(src, dst string, n int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(out, in, n); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ensureSpace 在写文件前检查目标磁盘剩余空间，不足则报错（留 16MB 余量）。
func ensureSpace(path string, need int64) error {
	if need <= 0 {
		return nil
	}
	free, err := diskFree(path)
	if err != nil {
		return nil // 查不到就不阻塞传输
	}
	const margin = 16 << 20
	if uint64(need)+margin > free {
		return fmt.Errorf("not enough disk space: need %s, free %s", humanBytes(need), humanBytes(int64(free)))
	}
	return nil
}

// ---------- 进度 / ETA ----------

type progressPrinter struct {
	label   string
	total   int64
	start   time.Time
	lastAt  time.Time
	lastN   int64
	enabled bool
	tty     bool
	done    bool
}

func newProgress(label string, total int64, enabled bool) *progressPrinter {
	if !enabled {
		return &progressPrinter{}
	}
	return &progressPrinter{label: label, total: total, start: time.Now(), enabled: true, tty: fileIsTTY(os.Stderr)}
}

func (p *progressPrinter) setTotal(total int64) {
	if p == nil || !p.enabled {
		return
	}
	if total > p.total {
		p.total = total
	}
}

func (p *progressPrinter) update(n int64) {
	if p == nil || !p.enabled || p.done {
		return
	}
	now := time.Now()
	iv := 200 * time.Millisecond
	if !p.tty {
		iv = time.Second
	}
	if now.Sub(p.lastAt) < iv && (p.total <= 0 || n < p.total) {
		return
	}
	p.lastAt = now
	p.render(n, false)
}

func (p *progressPrinter) finish() {
	if p == nil || !p.enabled || p.done {
		return
	}
	p.done = true
	p.render(p.lastN, true)
}

func (p *progressPrinter) render(n int64, final bool) {
	if n < p.lastN && !final {
		n = p.lastN
	}
	if n > p.lastN {
		p.lastN = n
	}
	el := time.Since(p.start).Seconds()
	if el < 0.001 {
		el = 0.001
	}
	rate := float64(n) / el
	line := fmt.Sprintf("[%s] %s", p.label, humanBytes(n))
	if p.total > 0 {
		line += fmt.Sprintf(" / %s (%.0f%%)", humanBytes(p.total), 100*float64(n)/float64(p.total))
	}
	line += fmt.Sprintf(" %s/s", humanBytes(int64(rate)))
	if p.total > 0 && rate > 0 && n < p.total {
		line += " ETA " + humanDur(time.Duration(float64(p.total-n)/rate)*time.Second)
	}
	if p.tty {
		fmt.Fprintf(os.Stderr, "\r%-78s", line)
		if final {
			fmt.Fprintln(os.Stderr)
		}
	} else {
		fmt.Fprintln(os.Stderr, line)
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit && exp < 4; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

func humanDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Seconds())
	if s >= 3600 {
		return fmt.Sprintf("%dh%02dm", s/3600, (s%3600)/60)
	}
	if s >= 60 {
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	}
	return fmt.Sprintf("%ds", s)
}
