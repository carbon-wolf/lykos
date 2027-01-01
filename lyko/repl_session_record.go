package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const (
	shellRecordVersion = 1
	shellRecordMode    = "unsafe-raw"
	shellRecordModePTY = "unsafe-raw-pty"
)

// shellRecordEvent 是本地 Shell 会话录制的一条 JSONL 事件。
// 录制是与审计独立的会话事件流：逐行模式的 input 保存脱敏命令，PTY 仅保存输入事件（发送失败时后接
// session_end 错误原因），output 保存远端返回；所有 Data/Error/Reason 在落盘前经
// common 共享脱敏规则处理，输出流额外使用跨分片 PEM 状态机。
// raw shell 入场后的输入不再经过逐行门禁，录制是事后审计材料而非安全边界。
type shellRecordEvent struct {
	Version  int    `json:"version"`
	TS       string `json:"ts"`
	Event    string `json:"event"` // session_start | input | output | session_end
	Session  string `json:"session"`
	Agent    string `json:"agent,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Data     string `json:"data,omitempty"`
	Stream   string `json:"stream,omitempty"`
	GateTier string `json:"gateTier,omitempty"`
	GateRule string `json:"gateRule,omitempty"`
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Error    string `json:"error,omitempty"`
}

type shellRecorder struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	session  string
	agent    string
	closed   bool
	redactor *wa.SecretStreamRedactor
}

// redactOutputLocked 对输出流做跨分片 PEM 私钥块脱敏（调用方持有 rec.mu）。
func (rec *shellRecorder) redactOutputLocked(stream, data string) string {
	if rec.redactor == nil {
		rec.redactor = wa.NewSecretStreamRedactor()
	}
	return rec.redactor.Redact(stream, data)
}

func defaultShellRecordDir() string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		// 不再回退到相对 CWD：无法确定用户目录时由调用方拒绝开启 raw Shell，
		// 避免把未脱敏录制写入共享/服务账户工作目录。
		return ""
	}
	return filepath.Join(h, ".lykos", "sessions")
}

func shellRecordNamePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "agent"
	}
	return out
}

// newShellRecorder 创建本地会话录制文件。类 Unix 上新建目录为 0700、文件显式设为 0600；
// Windows 上 Go 的 Chmod 只切换只读属性，不设置或校验 DACL，文件继承目标目录 ACL，
// 因此 Windows 下的保护依赖部署目录权限。CreateTemp 的 O_EXCL 语义避免覆盖旧录制。
func newShellRecorder(dir, agentID, sessionID string) (*shellRecorder, error) {
	return newShellRecorderMode(dir, agentID, sessionID, shellRecordMode)
}

func newShellRecorderMode(dir, agentID, sessionID, mode string) (*shellRecorder, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("empty shell recording directory")
	}
	if mode == "" {
		mode = shellRecordMode
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create recording directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("stat recording directory: %w", err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("recording path %q is not a directory", dir)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("recording directory %q is accessible to group/other (mode %04o); require 0700", dir, fi.Mode().Perm())
		}
	}
	prefix := fmt.Sprintf("shell-%s-%s-", shellRecordNamePart(redactSecretPatterns(agentID)), time.Now().UTC().Format("20060102T150405Z"))
	f, err := os.CreateTemp(dir, prefix+"*.jsonl")
	if err != nil {
		return nil, fmt.Errorf("create recording file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("set recording permissions: %w", err)
	}
	rec := &shellRecorder{f: f, path: f.Name(), session: sessionID, agent: agentID}
	if err := rec.write(shellRecordEvent{Event: "session_start", Mode: mode}); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("write recording start: %w", err)
	}
	return rec, nil
}

func (rec *shellRecorder) writeLocked(ev shellRecordEvent) error {
	if rec.closed || rec.f == nil {
		return errors.New("session recorder is closed")
	}
	// 录制落盘前脱敏；与审计共用模式，但不做 1024 字节截断，避免破坏终端会话流。
	if ev.Event == "output" && ev.Stream != "" {
		ev.Data = rec.redactOutputLocked(ev.Stream, ev.Data)
	} else {
		ev.Data = redactSecretPatterns(ev.Data)
	}
	ev.Error = redactSecretPatterns(ev.Error)
	ev.Reason = redactSecretPatterns(ev.Reason)
	return rec.emitLocked(ev)
}

// emitLocked 写出已经完成脱敏的事件（调用方持有 rec.mu）。
func (rec *shellRecorder) emitLocked(ev shellRecordEvent) error {
	if rec.closed || rec.f == nil {
		return errors.New("session recorder is closed")
	}
	if ev.Version == 0 {
		ev.Version = shellRecordVersion
	}
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	// Keep original IDs for routing, redact only the persistent copy.
	ev.Session = redactSecretPatterns(rec.session)
	ev.Agent = redactSecretPatterns(rec.agent)
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	n, err := rec.f.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

func (rec *shellRecorder) write(ev shellRecordEvent) error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.writeLocked(ev)
}

func (rec *shellRecorder) recordInput(line string, dec gateDecision, decision string) error {
	return rec.write(shellRecordEvent{
		Event: "input", Data: line,
		GateTier: dec.Tier, GateRule: dec.Rule, Decision: decision,
	})
}

func (rec *shellRecorder) recordOutput(stream, data string) error {
	return rec.write(shellRecordEvent{Event: "output", Stream: stream, Data: data})
}

func (rec *shellRecorder) Path() string {
	if rec == nil {
		return ""
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.path
}

func (rec *shellRecorder) close(reason, errMsg string) error {
	if rec == nil {
		return nil
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.closed {
		return nil
	}
	var errs []error
	if rec.f != nil {
		if rec.redactor != nil {
			for _, stream := range rec.redactor.Streams() {
				if data := rec.redactor.Flush(stream); data != "" {
					// 尾部已不再是流式前缀候选，直接落盘，避免再次进入跨分片状态机。
					if err := rec.emitLocked(shellRecordEvent{Event: "output", Stream: stream, Data: data}); err != nil {
						errs = append(errs, err)
					}
				}
			}
		}
		if err := rec.writeLocked(shellRecordEvent{Event: "session_end", Reason: reason, Error: errMsg}); err != nil {
			errs = append(errs, err)
		}
		if err := rec.f.Sync(); err != nil {
			errs = append(errs, err)
		}
		if err := rec.f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	rec.closed = true
	rec.f = nil
	return errors.Join(errs...)
}
