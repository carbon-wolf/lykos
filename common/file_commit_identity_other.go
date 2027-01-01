//go:build !unix

package common

import "os"

// A second ordinary open handle on Windows would block rename and removal.
// Keep the existing file ID checks without holding a Unix inode reference.
func (s *CommitStage) pinIdentity() (*os.File, error) { return nil, nil }
