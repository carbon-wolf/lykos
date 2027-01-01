//go:build unix

package common

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStageIdentityLifetime(t *testing.T) {
	fc := NewFileCommitter(DefaultFileCommitOps())
	for _, action := range []string{"commit", "abort", "verify failure"} {
		t.Run(action, func(t *testing.T) {
			s, err := fc.NewStage(filepath.Join(t.TempDir(), "output"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Abort()
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			pin := s.identity
			if pin == nil {
				t.Fatal("writer close lost staging identity")
			}
			if fi, err := pin.Stat(); err != nil || !os.SameFile(fi, s.createInfo) {
				t.Fatalf("pin does not refer to original file: %v", err)
			}
			switch action {
			case "commit":
				if r := s.Commit(CommitExpectation{}); r.Outcome != CommitCommitted {
					t.Fatalf("commit: %+v", r)
				}
			case "abort":
				if err := s.Abort(); err != nil {
					t.Fatal(err)
				}
			case "verify failure":
				if r := s.Commit(CommitExpectation{WantSize: 1}); r.Outcome != CommitNotCommitted {
					t.Fatalf("size mismatch: %+v", r)
				}
			}
			if _, err := pin.Stat(); err == nil {
				t.Fatal("identity descriptor still open after finalization")
			}
		})
	}
}
