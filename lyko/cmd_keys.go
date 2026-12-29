package main

import (
	"encoding/json"
	"fmt"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// runKeys 实现 `agctl keys` 与 `agctl revoke <label或key前缀>`（只改服务端 keysfile，不影响 -auth 静态控制端 key）。
func runKeys(o *options, jsonOut bool, revokeTo string) int {
	c := mustDial(o, jsonOut)
	id := c.nextID("k")
	if revokeTo != "" {
		c.send(&wa.Msg{T: "revoke", ID: id, Msg: revokeTo})
	} else {
		c.send(&wa.Msg{T: "keys", ID: id})
	}
	m, werr := c.waitMsg("", id, []string{"keys", "err"}, 10*time.Second)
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
	} else {
		if revokeTo != "" {
			printRevokeResult(revokeTo, m.Code)
		}
		printKeysTable(keys)
	}
	return exitOK
}

func printRevokeResult(target string, removed int) {
	if removed == 0 {
		fmt.Printf("revoke: nothing matched %q\n", target)
		return
	}
	fmt.Printf("revoke: removed %d key(s) matching %q\n", removed, target)
}

func printKeysTable(keys []keyInfo) {
	fmt.Printf("%-10s %-8s %-20s %s\n", "PREFIX", "ROLE", "LABEL", "WHERE")
	for _, k := range keys {
		fmt.Printf("%-10s %-8s %-20s %s\n", k.Prefix, k.Role, k.Label, k.Where)
	}
}
