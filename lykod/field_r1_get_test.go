//go:build windows

package main

import (
	wa "github.com/carbon-wolf/lykos/common"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFieldR1RateWaitReleasesFile(t *testing.T) {
	for _, event := range []string{"disconnect", "owner-loss", "deadline"} {
		t.Run(event, func(t *testing.T) {
			a := n1Agent()
			a.readOnly = true
			path := filepath.Join(t.TempDir(), "held")
			if err := os.WriteFile(path, make([]byte, 96*1024), 0600); err != nil {
				t.Fatal(err)
			}
			req := &wa.Msg{T: "get", ID: "h123", Path: path, Rate: 1024}
			if event == "deadline" {
				req.State = "get-budget-v1:250ms"
			}
			a.handle(req)
			for _, want := range []string{"fbegin", "fchunk"} {
				if got := n1NextReply(t, a); got.T != want {
					t.Fatalf("got %s want %s", got.T, want)
				}
			}
			switch event {
			case "disconnect":
				close(a.wDone)
			case "owner-loss":
				a.handle(&wa.Msg{T: "get_cancel", ID: req.ID})
			}
			until := time.Now().Add(2 * time.Second)
			for {
				// Windows disallows this rename until os.Open's read handle is closed.
				if err := os.Rename(path, path+".released"); err == nil {
					break
				}
				if time.Now().After(until) {
					t.Fatal("download retained its file during the rate wait")
				}
				time.Sleep(10 * time.Millisecond)
			}
			for _, m := range n1Drain(t, a) {
				if m.T == "fend" || m.T == "fchunk" {
					t.Fatal("continued transfer after cancellation")
				}
			}
		})
	}
}
