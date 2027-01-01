//go:build unix

package common

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// SameFile compares device and inode. Once the last descriptor closes, an
// unlink followed by a create can reuse both immediately. Hold a separate
// reference so the writer can still report Sync and Close errors in order.
func (s *CommitStage) pinIdentity() (*os.File, error) {
	f, err := s.fc.Ops.OpenFile(s.tempPath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("pin staging file: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat pinned staging file: %w", err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(s.createInfo, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("staging path %s no longer belongs to this attempt", s.tempPath)
	}
	return f, nil
}
