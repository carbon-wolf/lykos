//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableVT 打开 Windows 控制台的 ANSI 转义序列处理（重绘提示符要用 CSI 序列）。
// 失败（例如 stdout 被重定向）直接忽略。
func enableVT() {
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		h := windows.Handle(f.Fd())
		var mode uint32
		if err := windows.GetConsoleMode(h, &mode); err == nil {
			_ = windows.SetConsoleMode(h, mode|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
		}
	}
}
