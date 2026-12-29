//go:build !windows

package main

// Unix 终端默认支持 ANSI 转义序列，无需额外开关。
func enableVT() {}
