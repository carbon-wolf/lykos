package main

import (
	wa "github.com/carbon-wolf/lykos/common"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestConPTYInvalidAdmission(t *testing.T) {
	for _, size := range []string{"", "0,0", "80,0", "-1,80", "80,25,3", "9999999,1"} {
		a := n1Agent()
		a.handle(&wa.Msg{T: "shell_start", State: "pty", ID: "bad", D: size})
		m := n1NextReply(t, a)
		a.handle(&wa.Msg{T: "shell_stop", ID: "bad"})
		if m.T != "err" {
			t.Fatalf("invalid size %q started a shell", size)
		}
	}
	for _, block := range []string{"ro", "no-shell"} {
		a := n1Agent()
		a.readOnly = block == "ro"
		a.noShell = block == "no-shell"
		a.handle(&wa.Msg{T: "shell_start", State: "pty", ID: "bad", D: "80,25"})
		n1ExpectErr(t, a, "bad")
	}
}
func TestConPTYTerminal(t *testing.T) {
	a := n1Agent()
	const id = "console"
	a.handle(&wa.Msg{T: "shell_start", State: "pty", ID: id, D: "80,25"})
	defer a.handle(&wa.Msg{T: "shell_stop", ID: id})
	a.handle(&wa.Msg{T: "sin", State: "resize", ID: id, D: "100,30"})
	a.handle(&wa.Msg{T: "sin", ID: id, D: "set CHECK=test\recho %CHECK%-"})
	a.handle(&wa.Msg{T: "sin", ID: id, D: "终端\r"})
	a.handle(&wa.Msg{T: "sin", ID: id, D: "exit\r"})
	var buf strings.Builder
	for {
		m := n1NextReply(t, a)
		if m.ID != id || m.T == "err" {
			t.Fatalf("unexpected message %q: %s", m.T, m.Msg)
		}
		if m.T == "shell_exit" {
			break
		}
		if m.T != "sout" || !utf8.ValidString(m.D) {
			t.Fatal("broken UTF-8 terminal stream")
		}
		buf.WriteString(m.D)
	}
	if !strings.Contains(buf.String(), "test-终端") || !strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("not a UTF-8 VT session: %q", buf.String())
	}
}
func TestConPTYDisconnect(t *testing.T) {
	ds := n1StartDisconnectServer(t)
	a := n1Agent()
	a.id = "node-test"
	wsURL := "ws" + strings.TrimPrefix(ds.srv.URL, "http")
	errCh := make(chan error, 1)
	go func() { errCh <- a.run([]string{wsURL}, "", "", "", "", true, nil) }()
	sc := ds.accept(t)
	defer sc.Close()
	ds.waitMsg(t, 10*time.Second, "hello", func(m *wa.Msg) bool { return m.T == "hello" })
	ds.send(t, sc, &wa.Msg{T: "shell_start", ID: "p", State: "pty", D: "80,24"})
	ds.waitMsg(t, 10*time.Second, "console output", func(m *wa.Msg) bool { return m.T == "sout" && m.ID == "p" })
	_ = sc.Close()
	n1RunReturnsWithin(t, errCh, "PTY disconnect", 10*time.Second)
}

func TestConPTYStopReleasesResources(t *testing.T) {
	a := n1Agent()
	a.handle(&wa.Msg{T: "shell_start", ID: "stop", State: "pty", D: "80,25"})
	a.mu.Lock()
	p := a.consoles["stop"]
	a.mu.Unlock()
	if p == nil {
		t.Fatal("console did not start")
	}
	a.handle(&wa.Msg{T: "shell_stop", ID: "stop"})
	a.handle(&wa.Msg{T: "shell_stop", ID: "stop"})
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not release terminal")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.consoles) != 0 {
		t.Fatal("orphaned terminal")
	}
}
