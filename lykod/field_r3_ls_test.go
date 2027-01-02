//go:build windows

package main

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// Synthetic entries let the test drive a listing past the 2 MiB frame limit
// without creating tens of thousands of real files.
type r3FakeInfo struct {
	name string
	size int64
}

func (f r3FakeInfo) Name() string       { return f.name }
func (f r3FakeInfo) Size() int64        { return f.size }
func (f r3FakeInfo) Mode() fs.FileMode  { return 0o644 }
func (f r3FakeInfo) ModTime() time.Time { return time.Unix(1700000000, 0) }
func (f r3FakeInfo) IsDir() bool        { return false }
func (f r3FakeInfo) Sys() any           { return nil }

type r3FakeEntry struct{ name string }

func (f r3FakeEntry) Name() string               { return f.name }
func (f r3FakeEntry) IsDir() bool                { return false }
func (f r3FakeEntry) Type() fs.FileMode          { return 0 }
func (f r3FakeEntry) Info() (fs.FileInfo, error) { return r3FakeInfo{name: f.name, size: 1}, nil }

// A recursive listing whose encoded response would exceed the hub read limit
// must fail explicitly on the node. Otherwise the hub drops the whole agent
// connection on the oversized frame and every in-flight route dies instead of
// this single request reporting a clear oversize error.
func TestFieldR3RecursiveListingTooLargeIsExplicitError(t *testing.T) {
	dir := t.TempDir()
	oldWalk := walkDirFn
	t.Cleanup(func() { walkDirFn = oldWalk })

	long := strings.Repeat("x", 140)
	visited := 0
	makeWalk := func(n int) {
		visited = 0
		walkDirFn = func(root string, fn fs.WalkDirFunc) error {
			if err := fn(root, r3FakeEntry{name: filepath.Base(root)}, nil); err != nil {
				return err
			}
			for i := 0; i < n; i++ {
				visited++
				name := fmt.Sprintf("file-%06d-%s.bin", i, long)
				if err := fn(filepath.Join(root, name), r3FakeEntry{name: name}, nil); err != nil {
					return err
				}
			}
			return nil
		}
	}

	// Positive control: a large but in-limit listing still succeeds completely.
	makeWalk(2000)
	a := n1Agent()
	a.handle(&wa.Msg{T: "ls", ID: "ls-ok", Path: dir, Recursive: true})
	rep := n1NextReply(t, a)
	if rep.T != "ls" || rep.ID != "ls-ok" || !rep.OK || rep.State != "complete" || len(rep.Entries) != 2000 {
		t.Fatalf("in-limit recursive listing failed: T=%s OK=%v State=%s entries=%d", rep.T, rep.OK, rep.State, len(rep.Entries))
	}
	if n := len(wa.EncodeMsg(rep)); n > wa.MaxWSMessage {
		t.Fatalf("positive control already over limit: %d", n)
	}
	n1ExpectNoReply(t, a)

	// Over limit: explicit err, no partial "complete" listing, no oversized frame.
	makeWalk(30000)
	a.handle(&wa.Msg{T: "ls", ID: "ls-big", Path: dir, Recursive: true})
	big := n1NextReply(t, a)
	if big.T != "err" || big.ID != "ls-big" || !strings.Contains(big.Msg, "too large") {
		t.Fatalf("oversized listing must return explicit err, got type=%s id=%s state=%s entries=%d", big.T, big.ID, big.State, len(big.Entries))
	}
	if visited >= 30000 {
		t.Fatalf("visited all %d entries after the frame limit was exceeded", visited)
	}
	if len(wa.EncodeMsg(big)) > wa.MaxWSMessage {
		t.Fatal("error reply exceeds frame limit")
	}
	n1ExpectNoReply(t, a)
}

// Non-recursive listings share the same bound: a directory with too many
// entries returns an explicit error rather than an unwritable frame.
func TestFieldR3FlatListingTooLargeIsExplicitError(t *testing.T) {
	long := strings.Repeat("y", 200)
	entries := make([]wa.Entry, 0, 12000)
	for i := 0; i < 12000; i++ {
		entries = append(entries, wa.Entry{Name: fmt.Sprintf("e-%06d-%s", i, long), Size: 1, MTime: 1700000000})
	}
	if !lsEncodingTooLarge("ls-big", "dir", entries) {
		t.Fatal("expected flat listing over the frame limit to be detected")
	}
	if lsEncodingTooLarge("ls-ok", "dir", entries[:100]) {
		t.Fatal("small listing misclassified as too large")
	}
	// The reply that would have been sent after the check is still within the
	// limit for normal listings; the oversized one must not be sendable at all.
	if n := len(wa.EncodeMsg(&wa.Msg{T: "ls", ID: "ls-big", Path: "dir", Entries: entries, OK: true, State: "complete"})); n <= wa.MaxWSMessage {
		t.Fatalf("fixture not actually over limit: %d", n)
	}
}
