package main

import (
	"net"
	"os"
	"strings"

	wa "github.com/carbon-wolf/lykos/common"
)

// ctrlMsgMutating reports whether a controller message is disallowed for ctrl-ro.
// Fail-closed: anything outside common.ReadOnlyAllowed (including unknown types)
// is treated as mutating.
func ctrlMsgMutating(m *wa.Msg) bool {
	return !wa.ReadOnlyAllowed(m)
}

func auditSummaryForMsg(m *wa.Msg) string {
	var summary string
	switch m.T {
	case "exec", "exec_async":
		summary = m.Cmd
	case "get", "put", "ls", "stat", "tar", "tarput":
		summary = m.Path
	case "pf":
		summary = m.Cmd + " " + m.Path
	case "revoke":
		// Revoke targets are handled by operation type on the hub itself,
		// independent of any client-side preprocessing: a hex key/prefix is
		// reduced to a short prefix, while a non-hex label keeps its business
		// text after the shared credential rules.
		return redactHubRevokeTarget(m.Msg)
	case "addkey":
		summary = m.Msg
	default:
		summary = m.Cmd
	}
	// 在生成摘要时即先脱敏，日志落盘前还会再次按共享规则处理，避免任何出口回显原文。
	return redactAuditSummary(summary)
}

// redactHubRevokeTarget builds the hub display/audit copy for one revoke
// target. The operation-typed rule (pure hex -> short prefix; otherwise shared
// redaction + mask >=32-char hex runs while keeping label/0x/trailing text)
// lives once in common/redact.go and is shared with the control client; the
// hub additionally applies its historical trim/shared-redaction/512 cap and
// never relies on client preprocessing.
func redactHubRevokeTarget(target string) string {
	return redactAuditSummary(wa.RevokeDisplayTarget(target))
}

// redactHubAuditSummaryForAction is the hub audit logger's own defense in
// depth: even if a caller passes a raw revoke target in Summary, Action=revoke
// still applies the shared operation-typed copy later. Non-revoke summaries
// (including file SHA values) keep their original semantics.
func redactHubAuditSummaryForAction(action, summary string) string {
	if strings.EqualFold(strings.TrimSpace(action), "revoke") {
		return redactAuditSummary(wa.RevokeDisplayTarget(summary))
	}
	return redactAuditSummary(summary)
}

func shouldAuditCtrlMsg(t string) bool {
	switch t {
	case "exec", "exec_async", "kill", "job_kill", "shell_start", "shell_stop",
		"get", "put", "tar", "tarput", "pf", "vnc",
		"elevate", "update_stage", "update_apply", "bye",
		"addkey", "revoke", "clip":
		return true
	default:
		return false
	}
}

func selfSignHosts(addr, extra string) []string {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil && h != "" {
		hosts = append(hosts, h)
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		host = strings.Trim(host, "[]")
		if host != "" && host != "0.0.0.0" && host != "::" {
			hosts = append(hosts, host)
		}
	}
	for _, h := range strings.Split(extra, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}
