package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- REPL 凭据管理命令 ----------

func (r *replState) serverRequest(t, idOrLabel string) (*wa.Msg, error) {
	c := r.getC()
	id := c.nextID("k")
	c.send(&wa.Msg{T: t, ID: id, Msg: idOrLabel})
	return c.waitMsg("", id, []string{t, "keys", "err"}, 10*time.Second)
}

func (r *replState) cmdKeys() {
	m, err := r.serverRequest("keys", "")
	if err != nil {
		fmt.Fprintln(console, "keys:", err)
		return
	}
	if m.T == "err" {
		fmt.Fprintln(console, "keys:", m.Msg)
		return
	}
	var keys []keyInfo
	_ = json.Unmarshal([]byte(m.D), &keys)
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.Role == "agent" && k.Label != "" && k.Label != "static" {
			labels = append(labels, k.Label)
		}
	}
	r.mu.Lock()
	r.keyLabels = labels
	r.mu.Unlock()
	printKeysTable(keys)
}

func (r *replState) cmdRevoke(target string) {
	if target == "" {
		fmt.Fprintln(console, "usage: revoke <label或key前缀>")
		return
	}
	m, err := r.serverRequest("revoke", target)
	if err != nil {
		fmt.Fprintln(console, "revoke:", err)
		return
	}
	if m.T == "err" {
		fmt.Fprintln(console, "revoke:", m.Msg)
		return
	}
	printRevokeResult(target, m.Code)
	var keys []keyInfo
	_ = json.Unmarshal([]byte(m.D), &keys)
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.Role == "agent" && k.Label != "" && k.Label != "static" {
			labels = append(labels, k.Label)
		}
	}
	r.mu.Lock()
	r.keyLabels = labels
	r.mu.Unlock()
	printKeysTable(keys)
}

// ---------- 新手友好的引导菜单 ----------

func (r *replState) ask(prompt, def string) (string, error) {
	label := prompt
	if def != "" {
		label += " [" + def + "]"
	}
	r.guidePrompt = label + ": "
	line, err := r.readLine()
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (r *replState) runGuide() {
	defer func() { r.guidePrompt = "" }()
	for {
		c := r.getC()
		fmt.Fprintln(console, "\n=== lyko 新手引导 ===")
		fmt.Fprintf(console, "当前目标: %s   在线: %s\n", c.cur, c.ids())
		fmt.Fprintln(console, "  1) 查看/选择在线节点        2) 执行命令")
		fmt.Fprintln(console, "  3) 进入不安全 raw shell    4) 上传文件到目标机")
		fmt.Fprintln(console, "  5) 从目标机下载文件        6) 系统信息 / 截屏 / 剪贴板")
		fmt.Fprintln(console, "  7) 浏览远端目录            8) 后台任务")
		fmt.Fprintln(console, "  9) 凭据管理               10) 生成新节点配置（见下方提示）")
		fmt.Fprintln(console, " 11) 优雅停止目标节点         0) 退出引导")
		ans, err := r.ask("请选择", "1")
		if err != nil {
			return
		}
		if ans == "0" || strings.EqualFold(ans, "q") || strings.EqualFold(ans, "exit") {
			fmt.Fprintln(console, "(已退出引导)")
			return
		}
		switch ans {
		case "1":
			r.handleLine("agents")
			if v, err := r.ask("输入要使用的 ID（回车跳过）", ""); err == nil && v != "" {
				r.handleLine("use " + v)
			}
		case "2":
			if r.ensureAgent() {
				if v, err := r.ask("输入要执行的命令", "whoami"); err == nil && v != "" {
					r.handleLine("exec " + v)
				}
			}
		case "3":
			if r.ensureAgent() {
				if v, err := r.ask("原始 shell 不安全且会本地录制；输入 unsafe 继续", ""); err == nil && v == "unsafe" {
					r.handleLine("shell --unsafe")
					if r.shellOn {
						return
					}
				}
			}
		case "4":
			if r.ensureAgent() {
				local, err := r.ask("本地文件路径", "")
				if err == nil && local != "" {
					remote, err := r.ask("远端保存路径", local)
					if err == nil && remote != "" {
						r.handleLine("put " + local + " " + remote)
					}
				}
			}
		case "5":
			if r.ensureAgent() {
				remote, err := r.ask("远端文件路径", "")
				if err == nil && remote != "" {
					local, err := r.ask("本地保存路径", baseName(remote))
					if err == nil && local != "" {
						r.handleLine("get " + remote + " " + local)
					}
				}
			}
		case "6":
			if r.ensureAgent() {
				sub, err := r.ask("1=系统信息 2=截屏 3=读剪贴板 4=写剪贴板", "1")
				if err == nil {
					switch sub {
					case "1":
						r.handleLine("sysinfo")
					case "2":
						path, _ := r.ask("截图保存路径（回车自动生成）", "")
						if path == "" {
							r.handleLine("screenshot")
						} else {
							r.handleLine("screenshot " + path)
						}
					case "3":
						r.handleLine("clip get")
					case "4":
						text, _ := r.ask("要写入剪贴板的文本", "")
						if text != "" {
							r.handleLine("clip set " + text)
						}
					}
				}
			}
		case "7":
			if r.ensureAgent() {
				path, err := r.ask("远端目录（回车为当前目录）", ".")
				if err == nil {
					rec, _ := r.ask("递归列出？[y/N]", "n")
					r.handleLine("ls " + path)
					_ = rec
				}
			}
		case "8":
			if r.ensureAgent() {
				r.handleLine("jobs")
				jid, _ := r.ask("查看哪个任务的输出（回车跳过）", "")
				if jid != "" {
					r.handleLine("joblog " + jid)
				}
			}
		case "9":
			sub, err := r.ask("1=凭据列表 2=吊销某台", "1")
			if err == nil {
				switch sub {
				case "1":
					r.cmdKeys()
				case "2":
					r.cmdKeys()
					label, _ := r.ask("要吊销的标签或 key 前缀", "")
					if label != "" {
						r.handleLine("revoke " + label)
					}
				}
			}
		case "10":
			fmt.Fprintln(console, "请在新建终端运行：lyko generate")
			fmt.Fprintln(console, "不带参数即可进入交互式配置向导，自动登记独立 key 并生成 lykod-<label>.json。")
			fmt.Fprintln(console, "把 lykod 与配置文件放到目标机运行后，回到这里输入 nodes 即可看到上线。")
		case "11":
			if r.ensureAgent() {
				r.handleLine("stop")
			}
		default:
			fmt.Fprintf(console, "无效选择 %q\n", ans)
		}
		if r.quit {
			return
		}
		cont, err := r.ask("继续引导？[Y/n]", "Y")
		if err != nil || strings.EqualFold(cont, "n") || strings.EqualFold(cont, "no") {
			return
		}
	}
}
