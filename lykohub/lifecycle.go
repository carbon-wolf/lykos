package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

// Track upgraded connections before reading the first application frame.
func (h *hub) trackConn(c *websocket.Conn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shuttingDown.Load() {
		return false
	}
	if h.openConns == nil {
		h.openConns = make(map[*websocket.Conn]struct{})
	}
	h.openConns[c] = struct{}{}
	return true
}

func (h *hub) untrackConn(c *websocket.Conn) {
	h.mu.Lock()
	delete(h.openConns, c)
	h.mu.Unlock()
}

// closeAllConnections stops admission and closes every upgraded socket, including
// those still waiting for their first frame. Later upgrades are closed by ws.
func (h *hub) closeAllConnections() {
	h.mu.Lock()
	h.shuttingDown.Store(true)
	conns := make([]*websocket.Conn, 0, len(h.openConns))
	for c := range h.openConns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// runServer 启动控制面并在收到 SIGINT/SIGTERM 时优雅停机：拒绝新连接、关闭在途
// WebSocket、停止 UDP 中继，并在连接清理完成后同步当前审计文件。
func runServer(srv *http.Server, h *hub, useTLS bool, certFile, keyFile string, stopRelay func()) {
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- srv.ListenAndServeTLS(certFile, keyFile)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("received signal %v, shutting down...", sig)
		h.closeAllConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		shutdownErr := srv.Shutdown(ctx)
		cancel()
		if shutdownErr != nil {
			log.Printf("graceful shutdown: %v", shutdownErr)
			_ = srv.Close()
		}
		drained := h.waitNoConnections(2 * time.Second)
		if stopRelay != nil {
			stopRelay()
		}
		if !drained {
			log.Printf("connection cleanup timed out; skipping audit sync")
		} else if err := h.audit.Sync(); err != nil {
			log.Printf("sync audit log: %v", err)
		}
		log.Printf("lykohub stopped")
	}
}

// addrIsLoopback reports whether addr only binds loopback interfaces. An empty
// host (":8082", "", or a bare port) means "all interfaces" and is NOT loopback.
func addrIsLoopback(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
