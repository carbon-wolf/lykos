package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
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

// watchIntentFromOptions produces the same read-only parsedIntent shape the
// CLI/REPL parsers produce, so runWatch validates its command-specific options
// (count/timeout/path policy/confirm) through the shared intent helpers instead
// of trusting unvalidated options. Main normally already ran parseCLIIntent;
// direct callers/tests still get the same rejection before any gate/dial.
func watchIntentFromOptions(o *options) (parsedIntent, error) {
	if o == nil {
		return parsedIntent{}, fmt.Errorf("watch requires options")
	}
	in := parsedIntent{
		Source: "cli", Action: "watch", InvokedAs: "watch", Known: true, Implemented: true,
		Bools: map[string]bool{}, Values: map[string]string{}, Lists: map[string][]string{},
	}
	if o.dryRun {
		return parsedIntent{}, fmt.Errorf("--dry-run is not supported by command \"watch\"; nothing was executed")
	}
	if o.relay || o.urelay {
		return parsedIntent{}, fmt.Errorf("--relay/--urelay are not supported by command \"watch\"; nothing was executed")
	}
	if o.agent != "" {
		in.Values["agent"] = o.agent
	}
	if o.watchAny {
		in.Bools["any"] = true
	}
	if o.watchCount != 0 {
		in.Values["count"] = strconv.Itoa(o.watchCount)
		if err := validateIntentFlagValue("watch", "count", in.Values["count"]); err != nil {
			return parsedIntent{}, err
		}
	}
	if o.watchExec != "" {
		in.Values["exec"] = o.watchExec
	}
	if o.yes {
		in.Bools["yes"] = true
	}
	if o.timeoutSet && o.timeout > 0 {
		in.Values["timeout"] = o.timeout.String()
		if err := validateIntentFlagValue("watch", "timeout", in.Values["timeout"]); err != nil {
			return parsedIntent{}, err
		}
	}
	in.Path = pathPolicy{RelayOnly: o.relay, URelayOnly: o.urelay}
	if err := in.Path.validate(); err != nil {
		return parsedIntent{}, err
	}
	return in, nil
}

func runWatch(o *options, jsonOut bool) int {
	wi, werr := watchIntentFromOptions(o)
	if werr != nil {
		failOut(jsonOut, exitUsage, werr.Error(), o.agent)
	}
	watchExec := wi.Values["exec"]
	watchAny := wi.Bools["any"]
	watchYes := wi.Bools["yes"]
	watchCount := wi.intVal("count", 1)
	if watchCount <= 0 {
		watchCount = 1
	}
	watchTimeout := wi.durationVal("timeout", 30*time.Minute)
	if watchTimeout <= 0 {
		watchTimeout = 30 * time.Minute
	}
	var watchGateDec gateDecision
	var watchDecision string
	if watchExec != "" {
		watchGateDec = evaluateExec(watchExec)
		gateOpts := *o
		gateOpts.yes = watchYes
		watchDecision = enforceGateCLI(watchGateDec, o.agent, &gateOpts, jsonOut, activeAudit)
	}
	c, err := dialWithSnapshots(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure, true)
	if err != nil {
		failOut(jsonOut, exitNoAgent, "dial: "+err.Error(), "")
	}
	defer func() { _ = c.conn.Close() }()
	reportGap := func() int {
		const msg = "watch incomplete: agent snapshot queue overflow"
		if jsonOut {
			emit(errOut{OK: false, Error: msg})
		} else {
			fmt.Fprintln(os.Stderr, msg)
		}
		return exitFailed
	}
	timeout := watchTimeout
	count := watchCount
	deadline := time.Now().Add(timeout)
	seen := map[string]bool{}
	emitted := 0
	initial := c.awaitAgents(2 * time.Second)
	if c.agentGaps.Load() != 0 {
		return reportGap()
	}
	for _, a := range initial {
		if c.agentGaps.Load() != 0 {
			return reportGap()
		}
		seen[a.ID] = true
		if watchAny && matchWatchPrefix(a.ID, o.agent) {
			emitWatch(watchOut{OK: true, Event: "online", Agent: toJAgent(a)}, jsonOut)
			emitted++
			if emitted >= count {
				if c.agentGaps.Load() != 0 {
					return reportGap()
				}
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
		case <-c.doneCh:
			timer.Stop()
			if c.agentGaps.Load() != 0 {
				return reportGap()
			}
			nc, derr := dialWithSnapshots(o.urls, o.ips, o.user, o.pass, o.tok, o.caCert, o.insecure, true)
			if derr != nil {
				if jsonOut {
					emit(errOut{OK: false, Error: "watch disconnected: " + derr.Error()})
				}
				return exitNoAgent
			}
			c = nc
			continue
		case m := <-c.agCh:
			timer.Stop()
			if c.agentGaps.Load() != 0 {
				return reportGap()
			}
			if m.T != "agents" {
				continue
			}
			for _, a := range c.takeSnapshot(m) {
				if c.agentGaps.Load() != 0 {
					return reportGap()
				}
				if seen[a.ID] {
					continue
				}
				seen[a.ID] = true
				if !matchWatchPrefix(a.ID, o.agent) {
					continue
				}
				ev := watchOut{OK: true, Event: "online", Agent: toJAgent(a)}
				if watchExec != "" {
					res, code := c.doExecJSON(a.ID, watchExec, 30*time.Second, 1<<20)
					ev.Command = watchExec
					ev.Result = res
					if code != exitOK {
						ev.Error = res.Error
					}
					activeAudit.Log(clientAuditEntry{
						Source: "watch", Agent: a.ID, Action: "exec", Target: watchExec,
						GateTier: watchGateDec.Tier, GateRule: watchGateDec.Rule, Decision: watchDecision,
						OK: code == exitOK, ExitCode: code, ElapsedMs: res.ElapsedMs, Error: res.Error,
					})
				}
				emitWatch(ev, jsonOut)
				emitted++
				if emitted >= count {
					if c.agentGaps.Load() != 0 {
						return reportGap()
					}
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
	if c.agentGaps.Load() != 0 {
		return reportGap()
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
