package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// runKeys 实现 `agctl keys`（只读列出注册表；只改服务端 keysfile，不影响 -auth 静态控制端 key）。
func runKeys(o *options, jsonOut bool, revokeTo string) int {
	if revokeTo != "" {
		code, errText := runRevoke(o, jsonOut, revokeTo)
		if code != exitOK {
			failOut(jsonOut, code, errText, "")
		}
		return exitOK
	}
	c := mustDial(o, jsonOut)
	id := c.nextRequestID("k")
	budget := c.deadlineBudget(10 * time.Second)
	sub, oerr := c.openRequest(id, "", "keys", "err")
	if oerr != nil {
		failOut(jsonOut, exitFailed, "request could not be registered: "+oerr.Error(), "")
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "keys", ID: id}); serr != nil {
		failOut(jsonOut, errCode(serr), serr.Error(), "")
	}
	m, werr := sub.next(budget)
	if werr != nil {
		failOut(jsonOut, errCode(werr), werr.Error(), "")
	}
	if m.T == "err" {
		failOut(jsonOut, exitFailed, m.Msg, "")
	}
	keys := []keyInfo{}
	_ = json.Unmarshal([]byte(m.D), &keys)
	if jsonOut {
		out := struct {
			OK      bool      `json:"ok"`
			Removed int       `json:"removed,omitempty"`
			Count   int       `json:"count"`
			Keys    []keyInfo `json:"keys"`
		}{OK: true, Removed: m.Code, Count: len(keys), Keys: keys}
		emit(out)
		return exitOK
	}
	printKeysTable(keys)
	return exitOK
}

// runRevoke performs one exact revoke request. The original target is sent
// unchanged; every output/error copy is built through revokeDisplayText /
// revokeDisplayTarget so full hex keys never reach display or error output.
// It returns the exit code and an already-safe error text without exiting, so
// callers can append the failure to the client audit log first.
func runRevoke(o *options, jsonOut bool, target string) (int, string) {
	c := mustDial(o, jsonOut)
	id := c.nextRequestID("k")
	budget := c.deadlineBudget(10 * time.Second)
	sub, oerr := c.openRequest(id, "", "keys", "err")
	if oerr != nil {
		return exitFailed, revokeDisplayText("request could not be registered: "+oerr.Error(), target)
	}
	defer sub.release()
	if _, serr := c.writeTracked(budget, &wa.Msg{T: "revoke", ID: id, Msg: target}); serr != nil {
		return exitFailed, revokeDisplayText("send revoke: "+serr.Error(), target)
	}
	m, werr := sub.next(budget)
	if werr != nil {
		return errCode(werr), revokeDisplayText(werr.Error(), target)
	}
	if m.T == "err" {
		return exitFailed, revokeDisplayText(m.Msg, target)
	}
	keys := []keyInfo{}
	_ = json.Unmarshal([]byte(m.D), &keys)
	var status *registryRevokeStatus
	if cleanup := registryCleanup(m); cleanup != "" {
		status = &registryRevokeStatus{Persisted: true, HubDenied: true, NodeCleanup: cleanup}
	}
	if jsonOut {
		out := struct {
			OK       bool                  `json:"ok"`
			Removed  int                   `json:"removed,omitempty"`
			Count    int                   `json:"count"`
			Keys     []keyInfo             `json:"keys"`
			Registry *registryRevokeStatus `json:"registry,omitempty"`
		}{OK: true, Removed: m.Code, Count: len(keys), Keys: keys, Registry: status}
		emit(out)
	} else {
		printRevokeReceipt(target, m)
		printKeysTable(keys)
	}
	return exitOK, ""
}

func printRevokeResult(target string, removed int) {
	// 仅展示副本按 revoke 操作类型脱敏（hex 目标只显示短前缀+省略，label 走共享脱敏）；
	// 实际 revoke 请求使用的仍是调用方传入的原始 target。
	shown := revokeDisplayTarget(target)
	if removed == 0 {
		fmt.Printf("revoke: nothing matched %q\n", shown)
		return
	}
	fmt.Printf("revoke: removed %d key(s) matching %q\n", removed, shown)
}

func printKeysTable(keys []keyInfo) {
	if len(keys) > 0 && strings.HasPrefix(keys[0].Prefix, "k_") {
		fmt.Printf("%-28s %-8s %-20s %s\n", "CREDENTIAL ID", "PURPOSE", "LABEL", "SUBJECT ID")
	} else {
		fmt.Printf("%-10s %-8s %-20s %s\n", "PREFIX", "ROLE", "LABEL", "WHERE")
	}
	for _, k := range keys {
		fmt.Printf("%-10s %-8s %-20s %s\n", k.Prefix, k.Role, k.Label, k.Where)
	}
}

type registryRevokeStatus struct {
	Persisted   bool   `json:"persisted"`
	HubDenied   bool   `json:"hubDenied"`
	NodeCleanup string `json:"nodeCleanup"`
}

func registryCleanup(m *wa.Msg) string {
	switch m.State {
	case wa.RegistryRevoked:
		return "unknown"
	case wa.RegistryConfirmed:
		return "confirmed"
	}
	return ""
}

func printRevokeReceipt(target string, m *wa.Msg) {
	if cleanup := registryCleanup(m); cleanup != "" {
		fmt.Printf("revoke: %s persisted, hub access denied, node cleanup %s (removed %d)\n", revokeDisplayTarget(target), cleanup, m.Code)
		return
	}
	printRevokeResult(target, m.Code)
}
