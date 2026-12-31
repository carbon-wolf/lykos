package common

// Shared, test-framework-free contract table for FileCommit. It lives in the
// production package so lyko and lykod tests can import the exact same table
// and drive it with their own instance FileCommitOps and clock. Nothing in
// this file uses the testing package.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileCommitContractFault identifies a fault injected by the shared runner.
type FileCommitContractFault uint8

const (
	FileCommitNoFault FileCommitContractFault = iota
	FileCommitWriteError
	FileCommitWriteShort
	FileCommitSyncError
	FileCommitCloseError
	FileCommitVerifyError
	FileCommitVerifyWrongSize
	FileCommitVerifyWrongSHA
	FileCommitVerifyEmptySHA
	FileCommitRenameError
	FileCommitRenameErrorTargetChanged
	FileCommitRenameErrorTargetUnknown
	FileCommitRemoveError
	FileCommitCheckTargetError
)

// FileCommitTargetMutation is a local target change applied after staging
// began and before Commit.
type FileCommitTargetMutation uint8

const (
	FileCommitTargetUnchanged FileCommitTargetMutation = iota
	FileCommitTargetOverwriteSameSize
	FileCommitTargetCreate
	FileCommitTargetRemove
	FileCommitTargetMakeDir
)

// FileCommitContractCase is one shared scenario. Expect selects the commit
// expectation: "" uses the staged content's length and digest, "wrong-size"
// uses length+1, "wrong-sha" uses a different digest, and "unspecified" leaves
// both unset.
type FileCommitContractCase struct {
	Name              string
	InitialExists     bool
	InitialContent    string
	StagedContent     string
	Expect            string
	Fault             FileCommitContractFault
	TargetMutation    FileCommitTargetMutation
	AbortBeforeCommit bool
	CommitTwice       bool
	// MetadataOnlyBaseline passes a supplied baseline for an existing regular
	// target without SHA256. Constructors must reject it (or bind a SHA); the
	// shared contract expects a fail-closed NotCommitted rejection.
	MetadataOnlyBaseline bool

	WantOutcome       CommitOutcome
	WantErrorContains string
	WantConflict      bool
	WantCleanupError  bool
	WantTempLeft      bool
	WantTargetExists  bool
	WantTargetIsDir   bool
	WantTargetContent string
	WantRepeatedEqual bool
}

// FileCommitContractObservation is what the runner observed.
type FileCommitContractObservation struct {
	Result              CommitResult
	WriteErr            error
	AbortErr            error
	RepeatedCommitEqual bool
	TargetExists        bool
	TargetIsDir         bool
	TargetContent       string
	NeighborContent     string
	TempLeft            []string
	CreateDirs          []string
	RenameCalls         []string
	RemoveCalls         []string
	TargetRemoved       bool
}

// FileCommitContractSentinel is written to the neighbor file; every case must
// leave it byte-for-byte unchanged.
const FileCommitContractSentinel = "neighbor-sentinel-bytes-unchanged"

func sha256ContractBytes(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// FileCommitContractCases returns the single shared scenario table.
func FileCommitContractCases() []FileCommitContractCase {
	return []FileCommitContractCase{
		{
			Name: "empty-file-create", StagedContent: "",
			WantOutcome: CommitCommitted, WantTargetExists: true, WantTargetContent: "",
		},
		{
			Name: "empty-file-replace", InitialExists: true, InitialContent: "old-nonempty", StagedContent: "",
			WantOutcome: CommitCommitted, WantTargetExists: true, WantTargetContent: "",
		},
		{
			Name: "create-new-file", StagedContent: "new payload",
			WantOutcome: CommitCommitted, WantTargetExists: true, WantTargetContent: "new payload",
		},
		{
			Name: "metadata-only-baseline-rejected", InitialExists: true, InitialContent: "old-baseline",
			MetadataOnlyBaseline: true, WantOutcome: CommitNotCommitted, WantErrorContains: "sha256",
			WantTargetExists: true, WantTargetContent: "old-baseline",
		},
		{
			Name: "replace-existing", InitialExists: true, InitialContent: "old-good", StagedContent: "new content",
			WantOutcome: CommitCommitted, WantTargetExists: true, WantTargetContent: "new content",
		},
		{
			Name: "unspecified-expectation-still-verifies-disk", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Expect: "unspecified", WantOutcome: CommitCommitted, WantTargetExists: true, WantTargetContent: "abcd",
		},
		{
			Name: "target-created-during-download", StagedContent: "data", TargetMutation: FileCommitTargetCreate,
			WantOutcome: CommitConflict, WantConflict: true, WantErrorContains: "created during download",
			WantTargetExists: true, WantTargetContent: "created-during-download",
		},
		{
			Name: "target-removed-during-download", InitialExists: true, InitialContent: "old-good", StagedContent: "data",
			TargetMutation: FileCommitTargetRemove,
			WantOutcome:    CommitConflict, WantConflict: true, WantErrorContains: "removed during download",
			WantTargetExists: false,
		},
		{
			Name: "target-content-changed-same-size-mtime", InitialExists: true, InitialContent: "old-baseline", StagedContent: "new-content!",
			TargetMutation: FileCommitTargetOverwriteSameSize,
			WantOutcome:    CommitConflict, WantConflict: true, WantErrorContains: "changed before replace",
			WantTargetExists: true, WantTargetContent: "Xld-baseline",
		},
		{
			Name: "target-became-directory", InitialExists: true, InitialContent: "old-good", StagedContent: "data",
			TargetMutation: FileCommitTargetMakeDir,
			WantOutcome:    CommitConflict, WantConflict: true, WantErrorContains: "changed before replace",
			WantTargetExists: true, WantTargetIsDir: true,
		},
		{
			Name: "expectation-wrong-size", InitialExists: true, InitialContent: "old-good", StagedContent: "abc",
			Expect: "wrong-size", WantOutcome: CommitNotCommitted, WantErrorContains: "size mismatch",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "expectation-wrong-sha", InitialExists: true, InitialContent: "old-good", StagedContent: "abc",
			Expect: "wrong-sha", WantOutcome: CommitNotCommitted, WantErrorContains: "sha256 mismatch",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "verify-op-error", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitVerifyError, WantOutcome: CommitNotCommitted, WantErrorContains: "verify local temp",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "verify-op-wrong-size-is-cross-checked", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitVerifyWrongSize, WantOutcome: CommitNotCommitted, WantErrorContains: "size mismatch on disk",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "verify-op-wrong-sha-is-cross-checked", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitVerifyWrongSHA, WantOutcome: CommitNotCommitted, WantErrorContains: "sha256 mismatch on disk",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "verify-op-empty-sha-is-rejected", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitVerifyEmptySHA, WantOutcome: CommitNotCommitted, WantErrorContains: "no sha256 evidence",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "sync-error", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitSyncError, WantOutcome: CommitNotCommitted, WantErrorContains: "sync local temp",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "close-error", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitCloseError, WantOutcome: CommitNotCommitted, WantErrorContains: "close local temp",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "write-error", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitWriteError, WantOutcome: CommitNotCommitted, WantErrorContains: "injected write failure",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "short-write", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitWriteShort, WantOutcome: CommitNotCommitted, WantErrorContains: "short write",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "rename-error-keeps-old", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitRenameError, WantOutcome: CommitNotCommitted, WantErrorContains: "rename local file",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "rename-error-after-target-changed", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitRenameErrorTargetChanged, WantOutcome: CommitConflict, WantConflict: true,
			WantErrorContains: "changed before replace", WantTargetExists: true, WantTargetContent: "changed-during-rename",
		},
		{
			Name: "rename-error-with-unknown-target", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitRenameErrorTargetUnknown, WantOutcome: CommitUnknown,
			WantErrorContains: "target state unknown", WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "check-target-rejects-before-replace", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitCheckTargetError, WantOutcome: CommitNotCommitted, WantErrorContains: "not safe to replace",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "cleanup-failure-diagnostic", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			Fault: FileCommitRemoveError, Expect: "wrong-sha",
			WantOutcome: CommitNotCommitted, WantErrorContains: "sha256 mismatch", WantCleanupError: true, WantTempLeft: true,
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "abort-before-commit", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			AbortBeforeCommit: true, WantOutcome: CommitNotCommitted, WantErrorContains: "aborted",
			WantTargetExists: true, WantTargetContent: "old-good",
		},
		{
			Name: "commit-twice-abort-after-commit-is-noop", InitialExists: true, InitialContent: "old-good", StagedContent: "abcd",
			CommitTwice: true, WantOutcome: CommitCommitted, WantRepeatedEqual: true,
			WantTargetExists: true, WantTargetContent: "abcd",
		},
	}
}

// RunFileCommitContractCase executes one shared case in millDir (an existing
// empty directory created by the caller). baseOps is copied and wrapped; the
// runner never mutates package globals. now is returned by the injected clock.
func RunFileCommitContractCase(millDir string, baseOps FileCommitOps, now time.Time, c FileCommitContractCase) (FileCommitContractObservation, error) {
	var obs FileCommitContractObservation
	target := filepath.Join(millDir, "contract-target.bin")
	neighbor := filepath.Join(millDir, "contract-neighbor.txt")
	if err := os.WriteFile(neighbor, []byte(FileCommitContractSentinel), 0o644); err != nil {
		return obs, fmt.Errorf("write neighbor sentinel: %w", err)
	}
	if c.InitialExists {
		if err := os.WriteFile(target, []byte(c.InitialContent), 0o644); err != nil {
			return obs, fmt.Errorf("write initial target: %w", err)
		}
	}
	base := NewFileCommitter(baseOps)
	ops := base.Ops
	if baseOps.Now == nil {
		ops.Now = func() time.Time { return now }
	} else {
		// The shared table owns the clock so repeated runs are deterministic.
		ops.Now = func() time.Time { return now }
	}

	renameAttempted := false
	origCreateTemp := ops.CreateTemp
	ops.CreateTemp = func(dir, pattern string) (*os.File, error) {
		f, err := origCreateTemp(dir, pattern)
		if err == nil {
			obs.CreateDirs = append(obs.CreateDirs, dir)
		}
		return f, err
	}
	origWrite := ops.Write
	ops.Write = func(h CommitHandle, p []byte) (int, error) {
		switch c.Fault {
		case FileCommitWriteError:
			return 0, errors.New("injected write failure")
		case FileCommitWriteShort:
			if len(p) > 1 {
				return origWrite(h, p[:len(p)-1])
			}
			return 0, nil
		}
		return origWrite(h, p)
	}
	origSync := ops.Sync
	ops.Sync = func(h CommitHandle) error {
		if c.Fault == FileCommitSyncError {
			return errors.New("injected sync failure")
		}
		return origSync(h)
	}
	origClose := ops.Close
	ops.Close = func(h CommitHandle) error {
		if c.Fault == FileCommitCloseError {
			_ = origClose(h)
			return errors.New("injected close failure")
		}
		return origClose(h)
	}
	origVerify := ops.Verify
	ops.Verify = func(path string, wantSize int64, wantSHA string) (int64, string, error) {
		switch c.Fault {
		case FileCommitVerifyError:
			return 0, "", errors.New("injected verify failure")
		case FileCommitVerifyWrongSize:
			sz, sha, err := origVerify(path, -1, "")
			return sz + 1, sha, err
		case FileCommitVerifyWrongSHA:
			sz, _, err := origVerify(path, -1, "")
			return sz, strings.Repeat("00", 32), err
		case FileCommitVerifyEmptySHA:
			sz, _, err := origVerify(path, -1, "")
			return sz, "", err
		}
		return origVerify(path, wantSize, wantSHA)
	}
	var origRename func(string, string) error
	origRename = ops.Rename
	ops.Rename = func(from, to string) error {
		obs.RenameCalls = append(obs.RenameCalls, from+" -> "+to)
		renameAttempted = true
		switch c.Fault {
		case FileCommitRenameError:
			return errors.New("injected rename failure")
		case FileCommitRenameErrorTargetChanged:
			if err := os.WriteFile(target, []byte("changed-during-rename"), 0o644); err != nil {
				return err
			}
			return errors.New("injected rename failure after target change")
		case FileCommitRenameErrorTargetUnknown:
			return errors.New("injected rename failure with unknown state")
		}
		return origRename(from, to)
	}
	origRemove := ops.Remove
	ops.Remove = func(path string) error {
		obs.RemoveCalls = append(obs.RemoveCalls, path)
		if path == target {
			obs.TargetRemoved = true
		}
		if c.Fault == FileCommitRemoveError {
			return errors.New("injected remove failure")
		}
		return origRemove(path)
	}
	origLstat := ops.Lstat
	ops.Lstat = func(path string) (os.FileInfo, error) {
		if c.Fault == FileCommitRenameErrorTargetUnknown && renameAttempted && path == target {
			return nil, errors.New("injected target snapshot failure")
		}
		return origLstat(path)
	}
	origCheck := ops.CheckTarget
	ops.CheckTarget = func(p string) error {
		if c.Fault == FileCommitCheckTargetError {
			return errors.New("injected target safety rejection")
		}
		if origCheck != nil {
			return origCheck(p)
		}
		return nil
	}

	fc := NewFileCommitter(ops)
	var stage *CommitStage
	var err error
	if c.MetadataOnlyBaseline {
		fi, lerr := ops.Lstat(target)
		if lerr != nil {
			return obs, fmt.Errorf("stat metadata-only baseline target: %w", lerr)
		}
		meta := FileSnapshot{
			Known: true, Exists: true, IsRegular: fi.Mode().IsRegular(),
			Size: fi.Size(), ModTimeNS: fi.ModTime().UnixNano(), Mode: fi.Mode(),
		}
		stage, err = fc.NewStageWithBaseline(target, meta)
		if err != nil {
			obs.Result = CommitResult{Outcome: CommitNotCommitted, Target: target, Err: err, At: now}
		}
	} else {
		stage, err = fc.NewStage(target)
		if err != nil {
			return obs, fmt.Errorf("prepare stage: %w", err)
		}
	}

	if stage != nil {
		// Apply target mutation after staging started.
		switch c.TargetMutation {
		case FileCommitTargetOverwriteSameSize:
			oldInfo, serr := os.Stat(target)
			if serr != nil {
				return obs, fmt.Errorf("stat mutation target: %w", serr)
			}
			mut := "X" + c.InitialContent
			if len(c.InitialContent) > 0 {
				mut = "X" + c.InitialContent[1:]
			} else {
				mut = "X"
			}
			if err := os.WriteFile(target, []byte(mut), 0o644); err != nil {
				return obs, fmt.Errorf("mutate target: %w", err)
			}
			if err := os.Chtimes(target, oldInfo.ModTime(), oldInfo.ModTime()); err != nil {
				return obs, fmt.Errorf("restore target mtime: %w", err)
			}
		case FileCommitTargetCreate:
			if err := os.WriteFile(target, []byte("created-during-download"), 0o644); err != nil {
				return obs, fmt.Errorf("create target during staging: %w", err)
			}
		case FileCommitTargetRemove:
			if err := os.Remove(target); err != nil {
				return obs, fmt.Errorf("remove target during staging: %w", err)
			}
		case FileCommitTargetMakeDir:
			if err := os.Remove(target); err != nil {
				return obs, fmt.Errorf("remove target before mkdir mutation: %w", err)
			}
			if err := os.Mkdir(target, 0o755); err != nil {
				return obs, fmt.Errorf("mkdir target mutation: %w", err)
			}
		}

		// Write staged content (two chunks when possible so short-write faults hit).
		content := []byte(c.StagedContent)
		var writeErr error
		if len(content) > 1 {
			half := len(content) / 2
			writeErr = stage.WriteAll(content[:half])
			if writeErr == nil {
				writeErr = stage.WriteAll(content[half:])
			}
		} else if len(content) == 1 {
			writeErr = stage.WriteAll(content)
		}

		exp := CommitExpectation{WantSize: int64(len(content)), WantSHA: sha256ContractBytes(c.StagedContent)}
		switch c.Expect {
		case "wrong-size":
			exp.WantSize = int64(len(content)) + 1
		case "wrong-sha":
			exp.WantSHA = sha256ContractBytes("not-the-content")
		case "unspecified":
			exp.WantSize = -1
			exp.WantSHA = ""
		}

		if writeErr != nil {
			obs.WriteErr = writeErr
			obs.AbortErr = stage.Abort()
			obs.Result = CommitResult{Outcome: CommitNotCommitted, Target: target, Err: writeErr, CleanupErr: obs.AbortErr, At: now}
		} else if c.AbortBeforeCommit {
			obs.AbortErr = stage.Abort()
			obs.Result = stage.Commit(exp)
		} else if c.CommitTwice {
			first := stage.Commit(exp)
			second := stage.Commit(exp)
			obs.RepeatedCommitEqual = first.Outcome == second.Outcome && first.Size == second.Size && first.SHA256 == second.SHA256 &&
				((first.Err == nil && second.Err == nil) || (first.Err != nil && second.Err != nil && first.Err.Error() == second.Err.Error()))
			obs.AbortErr = stage.Abort()
			obs.Result = first
		} else {
			obs.Result = stage.Commit(exp)
		}

	}
	if neighborBytes, rerr := os.ReadFile(neighbor); rerr != nil {
		return obs, fmt.Errorf("read neighbor after run: %w", rerr)
	} else {
		obs.NeighborContent = string(neighborBytes)
	}
	if info, serr := os.Lstat(target); serr == nil {
		obs.TargetExists = true
		obs.TargetIsDir = info.IsDir()
		if info.Mode().IsRegular() {
			b, rerr := os.ReadFile(target)
			if rerr != nil {
				return obs, fmt.Errorf("read target after run: %w", rerr)
			}
			obs.TargetContent = string(b)
		}
	} else if !os.IsNotExist(serr) {
		return obs, fmt.Errorf("stat target after run: %w", serr)
	}
	entries, rerr := os.ReadDir(millDir)
	if rerr != nil {
		return obs, fmt.Errorf("read scratch dir: %w", rerr)
	}
	for _, e := range entries {
		name := e.Name()
		if name == filepath.Base(target) || name == filepath.Base(neighbor) {
			continue
		}
		obs.TempLeft = append(obs.TempLeft, name)
	}

	// Runner invariants that every case must satisfy.
	if obs.NeighborContent != FileCommitContractSentinel {
		return obs, fmt.Errorf("neighbor file changed: %q", obs.NeighborContent)
	}
	if obs.TargetRemoved {
		return obs, fmt.Errorf("target path was passed to Remove (must never delete target before/after rename)")
	}
	for _, d := range obs.CreateDirs {
		if filepath.Clean(d) != filepath.Clean(millDir) {
			return obs, fmt.Errorf("staging temp created in %q, want target dir %q", d, millDir)
		}
	}
	if obs.Result.At != now {
		return obs, fmt.Errorf("result clock = %v, want injected %v", obs.Result.At, now)
	}
	return obs, nil
}

// Check compares the observation with the case's expected facts.
func (c FileCommitContractCase) Check(obs FileCommitContractObservation) error {
	r := obs.Result
	if r.Outcome != c.WantOutcome {
		return fmt.Errorf("outcome = %s, want %s (err=%v cleanup=%v)", r.Outcome, c.WantOutcome, r.Err, r.CleanupErr)
	}
	if c.WantErrorContains != "" {
		if r.Err == nil || !strings.Contains(r.Err.Error(), c.WantErrorContains) {
			return fmt.Errorf("error = %v, want substring %q", r.Err, c.WantErrorContains)
		}
	} else if r.Err != nil {
		return fmt.Errorf("unexpected error: %v", r.Err)
	}
	if errors.Is(r.Err, ErrCommitConflict) != c.WantConflict {
		return fmt.Errorf("errors.Is(ErrCommitConflict)=%v, want %v (err=%v)", errors.Is(r.Err, ErrCommitConflict), c.WantConflict, r.Err)
	}
	if (r.CleanupErr != nil) != c.WantCleanupError {
		return fmt.Errorf("cleanup error = %v, want present=%v", r.CleanupErr, c.WantCleanupError)
	}
	if (len(obs.TempLeft) > 0) != c.WantTempLeft {
		return fmt.Errorf("leftover temp files = %v, want leftover=%v", obs.TempLeft, c.WantTempLeft)
	}
	if obs.TargetExists != c.WantTargetExists {
		return fmt.Errorf("target exists = %v, want %v", obs.TargetExists, c.WantTargetExists)
	}
	if obs.TargetIsDir != c.WantTargetIsDir {
		return fmt.Errorf("target isDir = %v, want %v", obs.TargetIsDir, c.WantTargetIsDir)
	}
	if !c.WantTargetIsDir && obs.TargetContent != c.WantTargetContent {
		return fmt.Errorf("target content = %q, want %q", obs.TargetContent, c.WantTargetContent)
	}
	if c.WantOutcome == CommitCommitted {
		if len(obs.RenameCalls) != 1 {
			return fmt.Errorf("rename calls = %d, want 1", len(obs.RenameCalls))
		}
		if r.SHA256 != sha256ContractBytes(c.StagedContent) || r.Size != int64(len(c.StagedContent)) {
			return fmt.Errorf("committed size/sha = %d/%s, want %d/%s", r.Size, r.SHA256, len(c.StagedContent), sha256ContractBytes(c.StagedContent))
		}
		if r.CleanupErr != nil {
			return fmt.Errorf("committed result has cleanup error: %v", r.CleanupErr)
		}
	} else if len(obs.RenameCalls) > 1 {
		return fmt.Errorf("rename attempted %d times on non-committed result", len(obs.RenameCalls))
	}
	if c.WantRepeatedEqual && !obs.RepeatedCommitEqual {
		return fmt.Errorf("repeated Commit returned a different result")
	}
	return nil
}
