package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

// ctrl 来源白名单（S3）。
//
// 来源判定只取实际 TCP 对端（http.Request.RemoteAddr）。X-Real-IP /
// X-Forwarded-For 等 HTTP 头在直连与 L4 TCP 透传部署中都没有受信代理核实，
// 因此不参与白名单判定、审计或日志。若前置 L4 代理使 hub 只能看到代理对端，
// 真实来源限制必须放在可信入口（代理/防火墙）上，hub 侧白名单此时只能约束
// 代理地址。会改写来源或终结 TLS 的非透明 HTTP 代理不在支持范围内。
// IPv6 链路本地对端允许携带 zone（如 [fe80::1%eth0]:port）：地址按 net/netip
// 解析，白名单匹配去掉 zone 后按网络地址进行，审计/日志保留带 zone 的文本。
//
// 配置语义：
//   - 未显式传 -allowfile 且默认文件缺失/不可读/没有有效规则：保持历史兼容，
//     不启用控制端来源限制（告警，不拒绝启动）。
//   - 显式传 -allowfile：文件必须可读且至少有一条有效 CIDR/IP；否则拒绝启动。
//     直接构造 hub 时若 access.err 非空，所有控制端连接一律 403 并写同因审计。
//   - 混合有效/非法行时应用有效规则并告警非法行数；显式配置下空文件、仅注释
//     或全非法行都视为配置失败。

type cidrList []*net.IPNet

func (l cidrList) contains(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.WithZone("")
	var p net.IP
	if addr.Is4() {
		p = net.IP(addr.AsSlice())
	} else {
		b := addr.As16()
		p = b[:]
	}
	for _, n := range l {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

type accessPolicy struct {
	path         string
	explicit     bool
	configured   bool
	entries      cidrList
	invalidLines int
	err          error
	warning      string
}

func parseAllowRule(line string) (*net.IPNet, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, false
	}
	if _, n, err := net.ParseCIDR(line); err == nil {
		if v4 := n.IP.To4(); v4 != nil {
			n.IP = v4
		} else {
			n.IP = n.IP.To16()
		}
		return n, true
	}
	ip := net.ParseIP(line)
	if ip == nil {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, true
	}
	return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, true
}

func loadAccessPolicy(path string, explicit bool) accessPolicy {
	p := accessPolicy{path: path, explicit: explicit}
	if strings.TrimSpace(path) == "" {
		if explicit {
			p.err = errors.New("explicit allowfile path is empty")
		} else {
			p.warning = "allowfile path is empty; ctrl source allowlist disabled"
		}
		return p
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if explicit {
			p.err = fmt.Errorf("explicit allowfile %q cannot be read: %w", path, err)
		} else if !errors.Is(err, os.ErrNotExist) {
			p.warning = fmt.Sprintf("allowfile %q could not be read (%v); ctrl source allowlist disabled", path, err)
		}
		return p
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for i, line := range strings.Split(s, "\n") {
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if n, ok := parseAllowRule(line); ok {
			p.entries = append(p.entries, n)
		} else {
			p.invalidLines++
		}
	}
	p.configured = len(p.entries) > 0
	if !p.configured {
		if explicit {
			p.err = fmt.Errorf("explicit allowfile %q contains no valid CIDR/IP rules", path)
		} else {
			p.warning = fmt.Sprintf("allowfile %q contains no valid CIDR/IP rules; ctrl source allowlist disabled", path)
		}
	}
	return p
}

// resolveAccessPolicy is the startup decision helper: an explicit allowfile
// that cannot be read or has no valid rules returns a non-nil error (main
// refuses to start), while an unset default path with missing/invalid content
// stays compatible (nil error, disabled policy).
func resolveAccessPolicy(path string, explicit bool) (accessPolicy, error) {
	p := loadAccessPolicy(path, explicit)
	return p, p.err
}

// peerClientIP extracts the normalized IP of the actual TCP peer from
// http.Request.RemoteAddr. Forwarding headers are deliberately ignored. IPv6
// link-local addresses keep their zone in the returned string for audit/log;
// policy matching strips it (see cidrList.contains).
func peerClientIP(remoteAddr string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = strings.Trim(remoteAddr, "[]")
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return "", errors.New("cannot parse peer address")
	}
	return addr.String(), nil
}

type sourceDecision struct {
	allowed bool
	reason  string
}

func (p accessPolicy) evaluate(ip string) sourceDecision {
	if p.err != nil {
		return sourceDecision{reason: "allowlist configuration error"}
	}
	if !p.configured || len(p.entries) == 0 {
		return sourceDecision{allowed: true}
	}
	if ip == "" {
		return sourceDecision{reason: "unknown peer address"}
	}
	if !p.entries.contains(ip) {
		return sourceDecision{reason: "not in allowlist"}
	}
	return sourceDecision{allowed: true}
}

// rejectAuth is the single decision/log/audit exit for rejected handshakes.
func (h *hub) rejectAuth(w http.ResponseWriter, status int, role, clientIP, body, reason string) {
	http.Error(w, body, status)
	log.Printf("reject %s from %s: %s", role, clientIP, reason)
	h.audit.Log(hubAuditEntry{Event: "auth_reject", Role: role, ClientIP: clientIP, Reason: reason})
}

// allowCtrlSource is the single source-policy decision entry for ctrl handshakes.
func (h *hub) allowCtrlSource(w http.ResponseWriter, role, clientIP string, ipErr error) bool {
	if ipErr != nil {
		h.rejectAuth(w, http.StatusForbidden, role, clientIP, "forbidden", "unknown peer address")
		return false
	}
	d := h.access.evaluate(clientIP)
	if !d.allowed {
		h.rejectAuth(w, http.StatusForbidden, role, clientIP, "forbidden", d.reason)
		return false
	}
	return true
}
