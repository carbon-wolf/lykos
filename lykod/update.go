//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// updateExecutable 返回当前 lykod 可执行文件路径；测试可注入临时目录以隔离暂存文件。
var updateExecutable = os.Executable

// doUpdateStage 在运行 exe 的同目录创建一个待写暂存文件，fack 里回路径；
// 随后的 fchunk/fend 复用普通上传通道写入该文件。
//
// 上传统一通过 registerUpload 登记：重复 ID 显式拒绝且不覆盖已有上传；
// 校验控制端声明的期望大小/摘要（旧控制端省略时仍核对写入字节数并返回实际摘要）；
// 失败/断线/闲置沿共用清理路径关闭句柄并删除暂存；只有校验全部通过才保留暂存文件
// 供 update_apply 原地替换。
func (a *agent) doUpdateStage(m *wa.Msg) {
	id := m.ID
	fail := func(msg string) { a.send(&wa.Msg{T: "err", ID: id, Msg: msg}) }
	if m.Size < 0 {
		fail("invalid size")
		return
	}
	// 必须暂存到运行 exe 的同目录（同卷），否则 Windows 的 os.Rename 无法跨盘移动
	exe, err := updateExecutable()
	if err != nil {
		fail(err.Error())
		return
	}
	fc := a.fc()
	// 独占暂存创建与清理经实例 FileCommitOps（CreateTemp/Close/Remove），测试可注入故障。
	f, err := fc.Ops.CreateTemp(filepath.Dir(exe), ".u*.tmp")
	if err != nil {
		fail(err.Error())
		return
	}
	tmp := f.Name()
	u := &upload{
		f: f, p: tmp,
		expected:   m.SHA256,
		expectSize: m.Size,
		expectSet:  m.Size > 0,
		lastActive: time.Now(),
	}
	if !a.registerUpload(id, u) {
		msg := "upload id already active"
		if cerr := fc.Ops.Close(f); cerr != nil {
			msg += "; cleanup: " + cerr.Error()
		}
		if rerr := fc.Ops.Remove(tmp); rerr != nil && !os.IsNotExist(rerr) {
			msg += "; cleanup: " + rerr.Error()
		}
		fail(msg)
		return
	}
	startUploadJanitor(a)
	if !a.send(&wa.Msg{T: "fack", ID: id, Path: tmp, OK: true}) {
		a.failUpload(id, u, "connection closed before fack")
	}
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
