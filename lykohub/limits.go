package main

import (
	"net/http"
	"time"
)

const (
	defaultMaxAgents = 1000
	defaultMaxCtrls  = 128
)

// acquireConn 在 WebSocket 升级前按角色原子预占连接名额（含尚未发送 hello/ctrl 的连接），
// 防止已认证客户端批量建连绕过上限；0 表示该角色不限制。
func (h *hub) acquireConn(w http.ResponseWriter, role, clientIP string) bool {
	h.mu.Lock()
	if h.shuttingDown.Load() {
		h.mu.Unlock()
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return false
	}
	if role == "ctrl" {
		if h.maxCtrls > 0 && h.connCtrls >= h.maxCtrls {
			h.mu.Unlock()
			h.audit.Log(hubAuditEntry{Event: "conn_reject", Role: "ctrl", ClientIP: clientIP, Reason: "max controller connections reached"})
			http.Error(w, "too many controller connections", http.StatusServiceUnavailable)
			return false
		}
		h.connCtrls++
	} else {
		if h.maxAgents > 0 && h.connAgents >= h.maxAgents {
			h.mu.Unlock()
			h.audit.Log(hubAuditEntry{Event: "conn_reject", Role: "agent", ClientIP: clientIP, Reason: "max agent connections reached"})
			http.Error(w, "too many agent connections", http.StatusServiceUnavailable)
			return false
		}
		h.connAgents++
	}
	h.mu.Unlock()
	return true
}

func (h *hub) releaseConn(role string) {
	h.mu.Lock()
	if role == "ctrl" {
		if h.connCtrls > 0 {
			h.connCtrls--
		}
	} else if h.connAgents > 0 {
		h.connAgents--
	}
	if h.connAgents+h.connCtrls == 0 && h.connectionsDrained != nil {
		close(h.connectionsDrained)
		h.connectionsDrained = nil
	}
	h.mu.Unlock()
}

func (h *hub) waitNoConnections(timeout time.Duration) bool {
	h.mu.Lock()
	if h.connAgents+h.connCtrls == 0 {
		h.mu.Unlock()
		return true
	}
	if h.connectionsDrained == nil {
		h.connectionsDrained = make(chan struct{})
	}
	drained := h.connectionsDrained
	h.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-drained:
		return true
	case <-timer.C:
		agents, ctrls := h.activeConnCount()
		return agents+ctrls == 0
	}
}

func (h *hub) activeConnCount() (agents, ctrls int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.connAgents, h.connCtrls
}

// healthz 仅返回最小存活状态，不暴露节点/控制端数量或凭据信息。
func (h *hub) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if h.shuttingDown.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"ok":false}` + "\n"))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	}
}
