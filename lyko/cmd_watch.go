package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// `agctl watch`：阻塞等待新 agent 上线（自动化脚本后台挂起用）。
// 每上线一台就输出一行 JSON（含 inline 的 --exec 执行结果），达到 --count 或 --timeout 退出。
// 设 AGCTL_WEBHOOK 时同时向该 URL POST 一条上线提醒（企微机器人 URL 自动转成 text 格式）。

type watchOut struct {
	OK      bool     `json:"ok"`
	Event   string   `json:"event"`
	Agent   jAgent   `json:"agent"`
	Command string   `json:"command,omitempty"`
	Result  *execOut `json:"result,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func webhookNotify(ev watchOut) {
	url := os.Getenv("LYKO_WEBHOOK")
	if url == "" {
		url = os.Getenv("AGCTL_WEBHOOK")
	}
	if url == "" {
		return
	}
	body, _ := json.Marshal(ev)
	if strings.Contains(url, "qyapi.weixin.qq.com") {
		body, _ = json.Marshal(map[string]any{
			"msgtype": "text",
			"text": map[string]string{
				"content": fmt.Sprintf("agent online: %s (%s@%s, %s)", ev.Agent.ID, ev.Agent.User, ev.Agent.Host, ev.Agent.Integrity),
			},
		})
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: 5 * time.Second}
	if resp, err := cl.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func matchWatchPrefix(id, prefix string) bool {
	if prefix == "" {
		return true
	}
	return id == prefix || strings.HasPrefix(id, prefix)
}

func runWatch(o *options, jsonOut bool) int {
	var watchGateDec gateDecision
	var watchDecision string
	if o.watchExec != "" {
		watchGateDec = evaluateExec(o.watchExec)
		watchDecision = enforceGateCLI(watchGateDec, o.agent, o, jsonOut, activeAudit)
	}
	c, err := dial(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure)
	if err != nil {
		failOut(jsonOut, exitNoAgent, "dial: "+err.Error(), "")
	}
	timeout := 30 * time.Minute
	if o.timeoutSet && o.timeout > 0 {
		timeout = o.timeout
	}
	count := o.watchCount
	if count <= 0 {
		count = 1
	}
	deadline := time.Now().Add(timeout)
	seen := map[string]bool{}
	emitted := 0
	for _, a := range c.awaitAgents(2 * time.Second) {
		seen[a.ID] = true
		if o.watchAny && matchWatchPrefix(a.ID, o.agent) {
			emitWatch(watchOut{OK: true, Event: "online", Agent: toJAgent(a)}, jsonOut)
			emitted++
			if emitted >= count {
				return exitOK
			}
		}
	}
	for emitted < count {
		wait := time.Until(deadline)
		if wait <= 0 {
			if jsonOut {
				emit(errOut{OK: false, Error: "watch timeout"})
			} else {
				fmt.Fprintln(os.Stderr, "watch timeout")
			}
			return exitTimeout
		}
		timer := time.NewTimer(wait)
		select {
		case m, ok := <-c.msgCh:
			timer.Stop()
			if !ok {
				nc, derr := dial(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure)
				if derr != nil {
					if jsonOut {
						emit(errOut{OK: false, Error: "watch disconnected: " + derr.Error()})
					}
					return exitNoAgent
				}
				c = nc
				continue
			}
			if m.T != "agents" {
				continue
			}
			for _, a := range m.List {
				if seen[a.ID] {
					continue
				}
				seen[a.ID] = true
				if !matchWatchPrefix(a.ID, o.agent) {
					continue
				}
				ev := watchOut{OK: true, Event: "online", Agent: toJAgent(a)}
				if o.watchExec != "" {
					res, code := c.doExecJSON(a.ID, o.watchExec, 30*time.Second, 1<<20)
					ev.Command = o.watchExec
					ev.Result = res
					if code != exitOK {
						ev.Error = res.Error
					}
					activeAudit.Log(clientAuditEntry{
						Source: "watch", Agent: a.ID, Action: "exec", Target: o.watchExec,
						GateTier: watchGateDec.Tier, GateRule: watchGateDec.Rule, Decision: watchDecision,
						OK: code == exitOK, ExitCode: code, ElapsedMs: res.ElapsedMs, Error: res.Error,
					})
				}
				emitWatch(ev, jsonOut)
				emitted++
				if emitted >= count {
					return exitOK
				}
			}
		case <-timer.C:
			if jsonOut {
				emit(errOut{OK: false, Error: "watch timeout"})
			} else {
				fmt.Fprintln(os.Stderr, "watch timeout")
			}
			return exitTimeout
		}
	}
	return exitOK
}

func emitWatch(ev watchOut, jsonOut bool) {
	if jsonOut {
		emit(ev)
	} else {
		fmt.Printf("[online] %s user=%s host=%s integrity=%s elev=%v\n",
			ev.Agent.ID, ev.Agent.User, ev.Agent.Host, ev.Agent.Integrity, ev.Agent.Elevated)
		if ev.Result != nil {
			fmt.Fprint(os.Stdout, ev.Result.Stdout)
			fmt.Fprint(os.Stdout, ev.Result.Stderr)
		}
	}
	webhookNotify(ev)
}
