//go:build windows

package main

import (
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestFieldAuditJobFrame(t *testing.T) {
	for _, both := range []bool{false, true} {
		a := newTestAgent(t)
		j := &job{id: "one", state: "exited"}
		j.appendOut(make([]byte, jobBufMax), false)
		if both {
			j.appendOut(make([]byte, jobBufMax), true)
		}
		a.jobs[j.id] = j
		a.doJobPoll(&wa.Msg{ID: "poll", Job: j.id})
		b := <-a.hiQ
		m, err := wa.DecodeMsg(b)
		if err != nil {
			t.Fatal(err)
		}
		if both && !m.Resume {
			t.Error("missing next page flag")
		}
		if m.Resume {
			a.doJobPoll(&wa.Msg{ID: "poll2", Job: j.id, Offset: jobBufMax})
			next := recvAgentMsg(t, a, 0)
			if next.Resume || next.E == "" || next.D != "" {
				t.Fatal("second page must contain only stderr")
			}
		}
		t.Logf("two streams=%t encoded bytes=%d hub limit=%d", both, len(b), 2<<20)
		if len(b) > 2<<20 {
			t.Error("job output does not fit hub message limit")
		}
	}
}

func TestFieldAuditCommitUnknown(t *testing.T) {
	res := wa.CommitResult{Outcome: wa.CommitUnknown}
	if p2pCommitFailureCode(res) != "commit-unknown" {
		t.Error("lost unknown commit")
	}
}
