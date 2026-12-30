//go:build windows

package main

import (
	"io"
	"testing"

	"github.com/gorilla/websocket"

	wa "github.com/carbon-wolf/lykos/common"
)

type recordingShellInput struct {
	writes int
	closed bool
}

func (w *recordingShellInput) Write(p []byte) (int, error) {
	w.writes++
	return len(p), nil
}

func (w *recordingShellInput) Close() error {
	w.closed = true
	return nil
}

func TestReadOnlyClassifiesShellInputAsMutating(t *testing.T) {
	a := &agent{}
	for _, m := range []*wa.Msg{
		{T: "shell_start", ID: "sh-1"},
		{T: "sin", ID: "sh-1", D: "whoami"},
	} {
		if !a.isMutating(m) {
			t.Fatalf("message %q must be classified as mutating for read-only mode", m.T)
		}
	}
}

func TestReadOnlyBlocksShellSinBeforeWritingStdin(t *testing.T) {
	stdin := &recordingShellInput{}
	a := &agent{
		conn:     &websocket.Conn{},
		readOnly: true,
		shellIn:  map[string]io.WriteCloser{"sh-1": stdin},
		hiQ:      make(chan []byte, 1),
		wDone:    make(chan struct{}),
	}
	msg := &wa.Msg{T: "sin", Agent: "node1", ID: "sh-1", D: "rm -rf /"}

	a.handle(msg)

	if stdin.writes != 0 || stdin.closed {
		t.Fatalf("read-only agent wrote to shell stdin: writes=%d closed=%v", stdin.writes, stdin.closed)
	}
	select {
	case b := <-a.hiQ:
		reply, err := wa.DecodeMsg(b)
		if err != nil {
			t.Fatalf("decode read-only error reply: %v", err)
		}
		if reply.T != "err" || reply.ID != msg.ID || reply.Msg == "" {
			t.Fatalf("unexpected read-only error reply: %+v", reply)
		}
	default:
		t.Fatal("read-only agent did not return an error for sin")
	}
}
