package main

import (
	"net"
	"net/http"
	"os"
	"strings"

	wa "github.com/carbon-wolf/lykos/common"
)

// realClientIP resolves the client IP from reverse proxy headers or RemoteAddr.
func realClientIP(r *http.Request) string {
	clean := func(v string) (string, bool) {
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSpace(v)
		if ip := net.ParseIP(v); ip != nil {
			return ip.String(), true
		}
		return "", false
	}
	for _, h := range []string{"X-Real-IP", "X-Forwarded-For"} {
		if v := r.Header.Get(h); v != "" {
			if ip, ok := clean(v); ok {
				return ip
			}
		}
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

// ctrlMsgMutating reports whether a controller message is disallowed for ctrl-ro.
// Fail-closed: anything outside common.ReadOnlyAllowed (including unknown types)
// is treated as mutating.
func ctrlMsgMutating(m *wa.Msg) bool {
	return !wa.ReadOnlyAllowed(m)
}

func auditSummaryForMsg(m *wa.Msg) string {
	switch m.T {
	case "exec", "exec_async":
		return m.Cmd
	case "get", "put", "ls", "stat", "tar", "tarput":
		return m.Path
	case "pf":
		return m.Cmd + " " + m.Path
	case "addkey", "revoke":
		return m.Msg
	default:
		return m.Cmd
	}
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
