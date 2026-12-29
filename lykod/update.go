//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// doUpdateStage 在临时目录建一个待写文件，fack 里回路径；
// 随后的 fchunk/fend 复用普通上传通道写入该文件。
func (a *agent) doUpdateStage(id string) {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	// 必须暂存到运行 exe 的同目录（同卷），否则 Windows 的 os.Rename 无法跨盘移动
	exe, err := os.Executable()
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		return
	}
	tmp := filepath.Join(filepath.Dir(exe), ".u"+hex.EncodeToString(b)+".tmp")
	f, err := os.Create(tmp)
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
		return
	}
	a.mu.Lock()
	a.uploads[id] = &upload{f: f, p: tmp}
	a.mu.Unlock()
	a.send(&wa.Msg{T: "fack", ID: id, Path: tmp, OK: true})
}

// doUpdateApply 原地替换自身：先把正在运行的 exe 改名成 .old（Windows 允许重命名
// 运行中的 exe），把新文件移到原位，再直接启动新进程（带原参数），最后退出。
// 全程不用 cmd，失败时回滚并保持旧版本继续运行。
func (a *agent) doUpdateApply(m *wa.Msg) {
	tmp := m.Path
	exe, err := os.Executable()
	if err != nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
		return
	}
	if _, err := os.Stat(tmp); err != nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e6:" + err.Error()})
		return
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e7:" + err.Error()})
		return
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(old, exe)
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: fmt.Sprintf("e8:%v", err)})
		return
	}
	c := exec.Command(exe, os.Args[1:]...)
	if err := c.Start(); err != nil {
		_ = os.Remove(exe)
		_ = os.Rename(old, exe)
		a.send(&wa.Msg{T: "err", ID: m.ID, Msg: fmt.Sprintf("e9:%v", err)})
		return
	}
	a.send(&wa.Msg{T: "msg", ID: m.ID, Msg: "ok"})
	time.Sleep(300 * time.Millisecond)
	os.Exit(0)
}
