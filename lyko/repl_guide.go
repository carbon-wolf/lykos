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
	id := c.nextRequestID("k")
	// Register the subscription before sending: the reply has an owner from the
	// start, with no lazy 1024-slot mailbox and no msgCh mirror. After release a
	// late frame for this tracked id is dropped and counted instead of reaching
	// asyncMsg as a raw hub err.
	sub, err := c.openRequest(id, "", "keys", "revoke", "err")
	if err != nil {
		return nil, err
	}
	defer sub.release()
	// One explicit 10s budget is shared by the send and the reply wait. A send
	// failure is reported promptly (never waiting for a reply that could not be
	// requested), except when an already-available reply was injected by the
	// legacy connection-less test fixture (task-29 L4).
	budget := c.deadlineBudget(10 * time.Second)
	if _, serr := c.writeTracked(budget, &wa.Msg{T: t, ID: id, Msg: idOrLabel}); serr != nil {
		if pre, ok, rerr := sub.tryRecv(); rerr == nil && ok {
			return pre, nil
		}
		return nil, fmt.Errorf("send %s request: %w", t, serr)
	}
	return sub.next(budget)
}

// printReplError prints a prefixed REPL error using a redacted display copy.
func printReplError(prefix, msg string) {
	fmt.Fprintln(console, prefix, redactLongHexForDisplay(msg))
}

func (r *replState) cmdKeys() {
	m, err := r.serverRequest("keys", "")
	if err != nil {
		printReplError("keys:", err.Error())
		return
	}
	if m.T == "err" {
		printReplError("keys:", m.Msg)
		return
	}
	var keys []keyInfo
	_ = json.Unmarshal([]byte(m.D), &keys)
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		if strings.HasPrefix(k.Prefix, "k_") && strings.HasPrefix(k.Where, "s_") {
			labels = append(labels, k.Prefix)
		} else if k.Role == "agent" && k.Label != "" && k.Label != "static" {
			labels = append(labels, k.Label)
		}
	}
	r.mu.Lock()
	r.keyLabels = labels
	r.mu.Unlock()
	printKeysTable(keys)
}

type revokeOutcome struct {
	removed int
	ok      bool
	code    int
	errText string
}

func (r *replState) cmdRevoke(target string) revokeOutcome {
	if target == "" {
		fmt.Fprintln(console, "usage: revoke <label或key前缀>")
		return revokeOutcome{code: exitUsage}
	}
	m, err := r.serverRequest("revoke", target)
	if err != nil {
		safe := revokeDisplayText(err.Error(), target)
		printReplError("revoke:", safe)
		return revokeOutcome{code: errCode(err), errText: safe}
	}
	if m.T == "err" {
		safe := revokeDisplayText(m.Msg, target)
		printReplError("revoke:", safe)
		return revokeOutcome{code: exitFailed, errText: safe}
	}
	printRevokeReceipt(target, m)
	var keys []keyInfo
	_ = json.Unmarshal([]byte(m.D), &keys)
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		if strings.HasPrefix(k.Prefix, "k_") && strings.HasPrefix(k.Where, "s_") {
			labels = append(labels, k.Prefix)
		} else if k.Role == "agent" && k.Label != "" && k.Label != "static" {
			labels = append(labels, k.Label)
		}
	}
	r.mu.Lock()
	r.keyLabels = labels
	r.mu.Unlock()
	printKeysTable(keys)
	return revokeOutcome{removed: m.Code, ok: true, code: exitOK}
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
					r.handleLine("keys")
				case "2":
					r.handleLine("keys")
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
			fmt.Fprintf(console, "无效选择 %q\n", RedactForOutput(ans))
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
