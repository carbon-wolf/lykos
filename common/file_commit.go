package common

// FileCommit is the single shared contract used by every receiver that
// replaces a local file (lyko downloads/tar/screenshot and, from N1.1 B7b,
// lykod uploads/tar/update). It owns one exclusive staging file per target,
// verifies the actual on-disk size and full sha256 after ordered completion,
// compares the target's initial and final snapshots, and replaces the target
// without deleting it first.
//
// All filesystem calls and the clock go through a FileCommitter instance's
// FileCommitOps. There is no package-level hook: callers inject an instance
// (copy DefaultFileCommitOps and override fields) and never mutate global
// state. The only package-level state is the per-target commit serialization
// table required by the contract; its entries are reclaimed when the last
// holder/waiter leaves.
//
// Residual boundaries (documented, not solved here):
//   - The in-process per-target lock cannot stop another process from changing
//     the path between the final snapshot and rename.
//   - Atomic replacement relies on the platform's Rename semantics. The target
//     is never removed before rename; if rename fails the old target is kept
//     and verified when readable.
//   - Snapshot content comparison is only as strong as the baseline's digest.
//     Callers that need same-size/same-mtime content changes detected must
//     capture the baseline with SHA (NewStage does when the target exists and
//     is a regular file).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ErrCommitConflict marks a refusal because the target no longer matches its
// initial baseline (or could not be proven to match it). Callers must stop and
// must not retry the write or fall back to another writer.
var ErrCommitConflict = errors.New("file commit conflict")

// FileSnapshot is the shared target/staging fact set. Known=false means the
// snapshot could not be read; Known=true with Exists=false means absence was
// proven. Those two cases must never be conflated. SHA256 (lowercase hex) is
// valid only when HasSHA is true; an existing regular target is hashed by
// NewStage so ordinary single-file receives also get content-level baseline
// comparison. A baseline supplied for an existing regular target MUST carry a
// SHA (HasSHA=true): metadata-only size/mtime baselines are rejected by
// NewStageWithBaseline/AdoptStage and never match in SameAs, because a
// concurrent same-size/same-mtime edit would otherwise be overwritten.
// Identity is reserved for an optional platform identity.
type FileSnapshot struct {
	Known     bool
	Exists    bool
	IsDir     bool
	IsRegular bool
	IsSymlink bool
	Size      int64
	ModTimeNS int64
	Mode      os.FileMode
	SHA256    string
	HasSHA    bool
	Identity  string
	Err       string
}

// SameAs compares a current snapshot against the initial baseline. The second
// result is a diagnostic reason when they differ. Missing evidence never
// matches: an unknown snapshot, a metadata-only baseline for an existing
// regular target, or a baseline digest that cannot be recomputed is treated as
// a difference so callers refuse to replace.
func (b FileSnapshot) SameAs(cur FileSnapshot) (bool, string) {
	if !b.Known {
		return false, "baseline target snapshot is unknown"
	}
	if !cur.Known {
		if cur.Err != "" {
			return false, "current target snapshot is unknown: " + cur.Err
		}
		return false, "current target snapshot is unknown"
	}
	if b.Exists != cur.Exists {
		if cur.Exists {
			return false, "file was created during download"
		}
		return false, "file was removed during download"
	}
	if !b.Exists {
		return true, ""
	}
	if b.IsSymlink != cur.IsSymlink {
		if cur.IsSymlink {
			return false, "target is now a symlink/reparse point"
		}
		return false, "target is no longer a symlink/reparse point"
	}
	if b.IsDir != cur.IsDir || b.IsRegular != cur.IsRegular {
		return false, "target type changed"
	}
	if !b.IsRegular {
		return false, "target is not a regular file"
	}
	if b.Size != cur.Size || b.ModTimeNS != cur.ModTimeNS {
		return false, "size or mtime differs from approved plan baseline"
	}
	if b.Mode != 0 && cur.Mode != 0 && b.Mode != cur.Mode {
		return false, "file mode differs from baseline"
	}
	if b.Identity != "" && cur.Identity != "" && b.Identity != cur.Identity {
		return false, "file identity differs from baseline"
	}
	if !b.HasSHA || b.SHA256 == "" {
		return false, "baseline digest is unavailable for existing regular target"
	}
	if !cur.HasSHA {
		if cur.Err != "" {
			return false, "current target digest is unavailable: " + cur.Err
		}
		return false, "current target digest is unavailable"
	}
	if !strings.EqualFold(b.SHA256, cur.SHA256) {
		return false, "content differs from approved plan baseline"
	}
	return true, ""
}

// CommitOutcome classifies a commit. The zero value means "not committed" so a
// missing result can never be mistaken for success.
type CommitOutcome uint8

const (
	CommitNotCommitted CommitOutcome = iota // staged data rejected or writer failed; target kept
	CommitCommitted                         // verified staging file replaced/created the target
	CommitConflict                          // target no longer matches its baseline; target kept
	CommitUnknown                           // rename error with target state unverifiable
)

func (o CommitOutcome) String() string {
	switch o {
	case CommitNotCommitted:
		return "not-committed"
	case CommitCommitted:
		return "committed"
	case CommitConflict:
		return "conflict"
	case CommitUnknown:
		return "unknown"
	default:
		return fmt.Sprintf("outcome(%d)", uint8(o))
	}
}

// CommitResult is the explicit result of one Commit call. CleanupErr carries
// diagnostics when aborting/cleaning the owned staging file failed; a cleanup
// failure never converts a failed commit into success.
type CommitResult struct {
	Outcome    CommitOutcome
	Target     string
	Size       int64
	SHA256     string
	Err        error
	CleanupErr error
	At         time.Time
}

// OK reports a fully committed file with no failure evidence.
func (r CommitResult) OK() bool {
	return r.Outcome == CommitCommitted && r.Err == nil
}

// CommitUnknownCode preserves an indeterminate result in existing error fields.
const CommitUnknownCode = "commit-unknown"

// CommitExpectation carries what the caller already knows about the expected
// final file. WantSize < 0 and an empty WantSHA mean "not supplied"; Commit
// still verifies and returns the actual size and full sha256.
type CommitExpectation struct {
	// BeforeReplace is checked after waiting for the target lock and final snapshot.
	BeforeReplace func() error
	WantSize      int64
	WantSHA       string
	// Mode, when non-zero, is applied to the staged file before verification
	// and replacement (tar preserves the extracted file permissions). ModTime,
	// when non-zero, is applied similarly (tar keeps archive mtimes).
	Mode    os.FileMode
	ModTime time.Time
}

// CommitHandle is the narrow handle subset the commit contract needs to write,
// flush and close. *os.File implements it; lykod's uploadFile interface matches
// it so node code can adopt its existing exclusive staging handle.
type CommitHandle interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// FileCommitOps is the per-instance filesystem + clock seam. Nil fields are
// filled with real OS defaults by NewFileCommitter. CheckTarget is optional and
// runs inside the per-target commit serialization region (tar uses it to
// re-check its root/parent-chain safety before replacing a file).
type FileCommitOps struct {
	Lstat       func(path string) (os.FileInfo, error)
	Open        func(path string) (*os.File, error)
	CreateTemp  func(dir, pattern string) (*os.File, error)
	OpenFile    func(path string, flag int, perm os.FileMode) (*os.File, error)
	Write       func(h CommitHandle, p []byte) (int, error)
	Sync        func(h CommitHandle) error
	Close       func(h CommitHandle) error
	Verify      func(path string, wantSize int64, wantSHA string) (int64, string, error)
	Rename      func(oldpath, newpath string) error
	Remove      func(path string) error
	RemoveAll   func(path string) error
	MkdirTemp   func(dir, pattern string) (string, error)
	MkdirAll    func(path string, perm os.FileMode) error
	Chmod       func(path string, mode os.FileMode) error
	Chtimes     func(path string, atime, mtime time.Time) error
	CheckTarget func(target string) error
	Now         func() time.Time
}

// DefaultFileCommitOps returns real-OS operations and the wall clock. Callers
// may copy the struct and replace individual fields without affecting others.
func DefaultFileCommitOps() FileCommitOps {
	return FileCommitOps{
		Lstat:      os.Lstat,
		Open:       os.Open,
		CreateTemp: os.CreateTemp,
		OpenFile:   os.OpenFile,
		Write:      func(h CommitHandle, p []byte) (int, error) { return h.Write(p) },
		Sync:       func(h CommitHandle) error { return h.Sync() },
		Close:      func(h CommitHandle) error { return h.Close() },
		Verify:     VerifyFileOnDisk,
		Rename:     os.Rename,
		Remove:     os.Remove,
		RemoveAll:  os.RemoveAll,
		MkdirTemp:  os.MkdirTemp,
		MkdirAll:   os.MkdirAll,
		Chmod:      os.Chmod,
		Chtimes:    os.Chtimes,
		Now:        time.Now,
	}
}

// FileCommitter is one injectable instance of the FileCommit contract. It is
// safe for concurrent use by several staging files; target-level serialization
// is handled by the shared per-target lock table.
type FileCommitter struct {
	Ops FileCommitOps
}

// NewFileCommitter fills any nil operations with DefaultFileCommitOps.
func NewFileCommitter(ops FileCommitOps) *FileCommitter {
	def := DefaultFileCommitOps()
	if ops.Lstat == nil {
		ops.Lstat = def.Lstat
	}
	if ops.Open == nil {
		ops.Open = def.Open
	}
	if ops.CreateTemp == nil {
		ops.CreateTemp = def.CreateTemp
	}
	if ops.OpenFile == nil {
		ops.OpenFile = def.OpenFile
	}
	if ops.Write == nil {
		ops.Write = def.Write
	}
	if ops.Sync == nil {
		ops.Sync = def.Sync
	}
	if ops.Close == nil {
		ops.Close = def.Close
	}
	if ops.Verify == nil {
		ops.Verify = def.Verify
	}
	if ops.Rename == nil {
		ops.Rename = def.Rename
	}
	if ops.Remove == nil {
		ops.Remove = def.Remove
	}
	if ops.RemoveAll == nil {
		ops.RemoveAll = def.RemoveAll
	}
	if ops.MkdirTemp == nil {
		ops.MkdirTemp = def.MkdirTemp
	}
	if ops.MkdirAll == nil {
		ops.MkdirAll = def.MkdirAll
	}
	if ops.Chmod == nil {
		ops.Chmod = def.Chmod
	}
	if ops.Chtimes == nil {
		ops.Chtimes = def.Chtimes
	}
	if ops.Now == nil {
		ops.Now = def.Now
	}
	return &FileCommitter{Ops: ops}
}

// Snapshot captures the target's facts. Known is false only when reading
// metadata failed; absence is Known=true/Exists=false. When withSHA is true
// and the target exists as a regular non-symlink file, the full sha256 is
// computed; a read failure leaves HasSHA=false and records Err.
func (fc *FileCommitter) Snapshot(path string, withSHA bool) FileSnapshot {
	fi, err := fc.Ops.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			return FileSnapshot{Known: true, Exists: false}
		}
		return FileSnapshot{Known: false, Err: err.Error()}
	}
	s := FileSnapshot{
		Known:     true,
		Exists:    true,
		IsDir:     fi.IsDir(),
		IsRegular: fi.Mode().IsRegular(),
		IsSymlink: fi.Mode()&os.ModeSymlink != 0,
		Size:      fi.Size(),
		ModTimeNS: fi.ModTime().UnixNano(),
		Mode:      fi.Mode(),
	}
	if withSHA && s.IsRegular && !s.IsSymlink {
		f, oerr := fc.Ops.Open(path)
		if oerr != nil {
			s.Err = "open for digest: " + oerr.Error()
			return s
		}
		h := sha256.New()
		_, cerr := io.Copy(h, f)
		kerr := f.Close()
		if cerr != nil {
			s.Err = "read for digest: " + cerr.Error()
			return s
		}
		if kerr != nil {
			s.Err = "close after digest: " + kerr.Error()
			return s
		}
		s.SHA256 = hex.EncodeToString(h.Sum(nil))
		s.HasSHA = true
	}
	return s
}

// Verify reads the file's actual length and full sha256 and cross-checks the
// returned facts even if an injected Verify op reported no error.
func (fc *FileCommitter) Verify(path string, wantSize int64, wantSHA string) (int64, string, error) {
	size, sha, err := fc.Ops.Verify(path, wantSize, wantSHA)
	if err != nil {
		return size, sha, err
	}
	if wantSize >= 0 && size != wantSize {
		return size, sha, fmt.Errorf("size mismatch on disk: got %d, want %d", size, wantSize)
	}
	sha = strings.ToLower(strings.TrimSpace(sha))
	if sha == "" {
		return size, sha, errors.New("verification returned no sha256 evidence")
	}
	if wantSHA != "" && !strings.EqualFold(sha, wantSHA) {
		return size, sha, fmt.Errorf("sha256 mismatch on disk: got %s, want %s", sha, strings.ToLower(wantSHA))
	}
	return size, sha, nil
}

// CommitStage is one exclusively owned staging file. It is created by
// NewStage/NewStageWithBaseline (target commit), NewScratch (intermediate
// staging such as a gzip receive stream), or AdoptStage (an already-created
// exclusive staging file handed over by its owner).
type CommitStage struct {
	fc *FileCommitter

	target     string
	tempPath   string
	baseline   FileSnapshot
	createInfo os.FileInfo
	identity   *os.File // pins the original inode across writer Close, until finalization

	// mu protects the handle/writer state and terminal fields; finalMu
	// serializes Commit and Abort so repeated finalization acts at most once.
	mu       sync.Mutex
	finalMu  sync.Mutex
	handle   CommitHandle
	closed   bool
	closeErr error
	synced   bool

	terminal   bool
	committed  bool
	removed    bool
	cleanupErr error
	result     *CommitResult
}

// Path returns the owned staging path.
func (s *CommitStage) Path() string { return s.tempPath }

// Target returns the final target path (empty for scratch stages).
func (s *CommitStage) Target() string { return s.target }

// Baseline returns the initial target snapshot used for conflict comparison.
func (s *CommitStage) Baseline() FileSnapshot { return s.baseline }

// File returns the underlying *os.File when the stage was created via
// CreateTemp/Adopt with an *os.File; nil for wrapped handles.
func (s *CommitStage) File() *os.File {
	f, _ := s.handle.(*os.File)
	return f
}

// Handle returns the current write handle (may be nil after close/adopt-nil).
func (s *CommitStage) Handle() CommitHandle { return s.handle }

// NewStage captures the target baseline (with full sha256 when it exists as a
// regular file) and creates an exclusive staging file in the target directory.
func (fc *FileCommitter) NewStage(target string) (*CommitStage, error) {
	return fc.NewStageWithBaseline(target, FileSnapshot{})
}

// NewStageWithBaseline creates an exclusive staging file in the target
// directory using the caller's baseline snapshot (e.g. the start-of-download
// snapshot shared across transport fallback, or a sync plan's approved
// baseline). A zero/unknown baseline means "capture it now"; a supplied
// baseline is used as-is so attempts that fail in another transport cannot
// silently re-baseline away a concurrent local edit. A supplied baseline for
// an existing regular target must carry a SHA (HasSHA=true); metadata-only
// size/mtime baselines are rejected fail-closed.
func (fc *FileCommitter) NewStageWithBaseline(target string, baseline FileSnapshot) (*CommitStage, error) {
	if strings.TrimSpace(target) == "" {
		return nil, errors.New("file commit: empty target path")
	}
	base := baseline
	if !base.Known {
		base = fc.Snapshot(target, true)
		if !base.Known {
			return nil, fmt.Errorf("snapshot local target: %s", base.Err)
		}
		if base.Exists && base.IsRegular && !base.HasSHA {
			return nil, fmt.Errorf("hash local target baseline: %s", base.Err)
		}
	}
	if base.Exists && (!base.IsRegular || base.IsSymlink) {
		return nil, fmt.Errorf("local target is not a regular file: %s", target)
	}
	if base.Exists && base.IsRegular && (!base.HasSHA || base.SHA256 == "") {
		return nil, fmt.Errorf("file commit: baseline for existing regular target %s lacks sha256; refusing metadata-only baseline", target)
	}
	return fc.newStageFile(target, base)
}

func (fc *FileCommitter) newStageFile(target string, base FileSnapshot) (*CommitStage, error) {
	dir := filepath.Dir(target)
	pattern := "." + sanitizeCommitBase(filepath.Base(target)) + ".commit-*"
	return fc.createStage(dir, pattern, target, base)
}

func (fc *FileCommitter) createStage(dir, pattern, target string, base FileSnapshot) (*CommitStage, error) {
	f, err := fc.Ops.CreateTemp(dir, pattern)
	if err != nil {
		return nil, fmt.Errorf("create exclusive staging file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		// Without the handle identity we cannot safely unlink this path.
		return nil, errors.Join(fmt.Errorf("stat staging file: %w", err), fc.Ops.Close(f))
	}
	s := &CommitStage{fc: fc, target: target, tempPath: f.Name(), baseline: base, handle: f, createInfo: info}
	s.identity, err = s.pinIdentity()
	if err != nil {
		// Keep the original descriptor open during the ownership check.
		return nil, errors.Join(err, s.removeOwnedTemp(), fc.Ops.Close(f))
	}
	return s, nil
}

// NewScratch creates an exclusive intermediate staging file with no target.
// It cannot be committed; its owner must Close it after ordered completion and
// Abort it to remove only this owned path.
func (fc *FileCommitter) NewScratch(dir, pattern string) (*CommitStage, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	if strings.TrimSpace(pattern) == "" {
		pattern = ".commit-scratch-*"
	}
	return fc.createStage(dir, pattern, "", FileSnapshot{})
}

// AdoptStage takes ownership of an existing exclusive staging file created by
// another component (lykod uploads). stagePath must be in the target's
// directory. Passing a non-nil handle allows Commit to close it; pass nil when
// the caller already closed/synced it. The caller must not use/remove the path
// after adoption; Abort may remove only this owned file (identity guarded).
// A supplied baseline for an existing regular target must carry a SHA;
// metadata-only baselines are rejected fail-closed.
func (fc *FileCommitter) AdoptStage(target, stagePath string, h CommitHandle, baseline FileSnapshot) (*CommitStage, error) {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(stagePath) == "" {
		return nil, errors.New("file commit: empty target or staging path")
	}
	if !commitSameDir(filepath.Dir(target), filepath.Dir(stagePath)) {
		return nil, fmt.Errorf("adopted staging file %s is not in target directory %s", stagePath, filepath.Dir(target))
	}
	fi, err := fc.Ops.Lstat(stagePath)
	if err != nil {
		return nil, fmt.Errorf("stat adopted staging file: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("adopted staging path is not a regular file: %s", stagePath)
	}
	base := baseline
	if !base.Known {
		base = fc.Snapshot(target, true)
		if !base.Known {
			return nil, fmt.Errorf("snapshot local target: %s", base.Err)
		}
		if base.Exists && base.IsRegular && !base.HasSHA {
			return nil, fmt.Errorf("hash local target baseline: %s", base.Err)
		}
	}
	if base.Exists && (!base.IsRegular || base.IsSymlink) {
		return nil, fmt.Errorf("local target is not a regular file: %s", target)
	}
	if base.Exists && base.IsRegular && (!base.HasSHA || base.SHA256 == "") {
		return nil, fmt.Errorf("file commit: baseline for existing regular target %s lacks sha256; refusing metadata-only baseline", target)
	}
	if info := commitHandleInfo(h); info != nil && !os.SameFile(info, fi) {
		return nil, fmt.Errorf("adopted staging path %s does not match handle", stagePath)
	}
	s := &CommitStage{
		fc: fc, target: target, tempPath: stagePath, baseline: base,
		handle: h, closed: h == nil, createInfo: fi,
	}
	s.identity, err = s.pinIdentity()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Write writes to the staged handle through the instance Write op.
func (s *CommitStage) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return 0, errors.New("file commit: staging file is already finalized")
	}
	if s.closed || s.handle == nil {
		return 0, errors.New("file commit: staging file is closed")
	}
	n, err := s.fc.Ops.Write(s.handle, p)
	s.synced = false
	return n, err
}

// WriteAll writes p and treats a short write without error as a failure.
func (s *CommitStage) WriteAll(p []byte) error {
	n, err := s.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return fmt.Errorf("short write to local temp: wrote %d of %d bytes", n, len(p))
	}
	return nil
}

// Sync flushes the open staged handle through the instance Sync op.
func (s *CommitStage) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal {
		return errors.New("file commit: staging file is already finalized")
	}
	if s.closed || s.handle == nil {
		if s.closeErr != nil {
			return s.closeErr
		}
		return errors.New("file commit: staging file is closed")
	}
	if err := s.fc.Ops.Sync(s.handle); err != nil {
		return fmt.Errorf("sync local temp: %w", err)
	}
	s.synced = true
	return nil
}

// Close closes the staged handle once and returns the stored close error on
// repeated calls. Commit also closes an open handle after syncing it.
func (s *CommitStage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	if s.terminal {
		return nil
	}
	if s.handle == nil {
		s.closed = true
		return nil
	}
	s.closed = true
	s.closeErr = s.fc.Ops.Close(s.handle)
	return s.closeErr
}

// finishWriter performs the ordered Sync -> Close sequence unless the caller
// already closed the handle (in which case that close error is returned).
func (s *CommitStage) finishWriter() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		if s.closeErr != nil {
			return fmt.Errorf("close local temp: %w", s.closeErr)
		}
		return nil
	}
	if s.handle == nil {
		s.closed = true
		return nil
	}
	if !s.synced {
		if err := s.fc.Ops.Sync(s.handle); err != nil {
			return fmt.Errorf("sync local temp: %w", err)
		}
		s.synced = true
	}
	s.closed = true
	s.closeErr = s.fc.Ops.Close(s.handle)
	if s.closeErr != nil {
		return fmt.Errorf("close local temp: %w", s.closeErr)
	}
	return nil
}

// checkOwnership is also used before metadata changes and just before rename.
// Like the target snapshot, it cannot exclude an external race after Lstat.
func (s *CommitStage) checkOwnership() error {
	fi, err := s.fc.Ops.Lstat(s.tempPath)
	if err != nil {
		return fmt.Errorf("stat staging file: %w", err)
	}
	if s.createInfo == nil || !os.SameFile(s.createInfo, fi) {
		return fmt.Errorf("staging path %s no longer belongs to this attempt", s.tempPath)
	}
	return nil
}

func (s *CommitStage) releaseIdentity() {
	if s.identity != nil {
		_ = s.identity.Close()
		s.identity = nil
	}
}

// removeOwnedTemp removes the staging file only while it is still the exact
// file created/adopted by this stage (os.SameFile). If the path vanished it is
// considered consumed (e.g. rename succeeded); if it was replaced by someone
// else it is never deleted and a diagnostic is returned.
func (s *CommitStage) removeOwnedTemp() error {
	s.mu.Lock()
	if s.removed {
		s.mu.Unlock()
		return nil
	}
	temp := s.tempPath
	s.mu.Unlock()
	if temp == "" {
		s.mu.Lock()
		s.removed = true
		s.mu.Unlock()
		return nil
	}
	if err := s.checkOwnership(); err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			s.mu.Lock()
			s.removed = true
			s.mu.Unlock()
			return nil
		}
		return fmt.Errorf("refusing to remove staging file: %w", err)
	}
	if err := s.fc.Ops.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) && !os.IsNotExist(err) {
		return fmt.Errorf("remove staging file %s: %w", temp, err)
	}
	s.mu.Lock()
	s.removed = true
	s.mu.Unlock()
	return nil
}

// abortResources closes any open handle without syncing (the data is being
// discarded) and removes only this stage's owned temporary file.
func (s *CommitStage) abortResources() error {
	var errs []error
	s.mu.Lock()
	if !s.closed && s.handle != nil {
		s.closed = true
		if err := s.fc.Ops.Close(s.handle); err != nil {
			errs = append(errs, fmt.Errorf("close local temp: %w", err))
		}
	}
	s.mu.Unlock()
	if err := s.removeOwnedTemp(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Abort finalizes the stage without committing: it closes the writer and
// removes only the still-owned staging file. It is idempotent; repeated calls
// (or Abort after a successful commit) do not touch the target or any file
// recreated at the old staging path, and return the stored diagnostics.
func (s *CommitStage) Abort() error {
	s.finalMu.Lock()
	defer s.finalMu.Unlock()
	s.mu.Lock()
	if s.terminal {
		err := s.cleanupErr
		s.mu.Unlock()
		return err
	}
	s.terminal = true
	s.mu.Unlock()
	defer s.releaseIdentity()
	cerr := s.abortResources()
	res := CommitResult{
		Outcome: CommitNotCommitted, Target: s.target, Err: errors.New("file commit: staging file was aborted"),
		CleanupErr: cerr, At: s.fc.Ops.Now(),
	}
	s.mu.Lock()
	s.result = &res
	s.cleanupErr = cerr
	s.mu.Unlock()
	return cerr
}

// Commit finalizes the staged file: ordered Sync+Close (when not already
// closed), actual on-disk size+SHA verification, per-target serialized
// re-snapshot and baseline comparison, then Rename over the target without
// deleting it first. On every non-committed outcome the staged temporary file
// is cleaned up (only while it still belongs to this stage) and diagnostics are
// returned in CleanupErr. Commit is single-shot; repeated calls return the
// stored result.
func (s *CommitStage) Commit(exp CommitExpectation) CommitResult {
	s.finalMu.Lock()
	defer s.finalMu.Unlock()

	s.mu.Lock()
	if s.terminal {
		r := s.resultLocked()
		s.mu.Unlock()
		return r
	}
	target := s.target
	s.mu.Unlock()
	if target == "" {
		return CommitResult{
			Outcome: CommitNotCommitted, Err: errors.New("file commit: staging file has no target"),
			At: s.fc.Ops.Now(),
		}
	}

	defer s.releaseIdentity()
	fail := func(outcome CommitOutcome, err error, size int64, sha string) CommitResult {
		cerr := s.abortResources()
		res := CommitResult{
			Outcome: outcome, Target: target, Size: size, SHA256: sha, Err: err,
			CleanupErr: cerr, At: s.fc.Ops.Now(),
		}
		s.mu.Lock()
		s.terminal = true
		s.committed = false
		s.result = &res
		s.cleanupErr = cerr
		s.mu.Unlock()
		return res
	}

	// Defense in depth for stages constructed inside this package: an existing
	// regular target may never be protected only by size/mtime metadata.
	if s.baseline.Exists && s.baseline.IsRegular && (!s.baseline.HasSHA || s.baseline.SHA256 == "") {
		return fail(CommitNotCommitted, errors.New("file commit: baseline for existing regular target lacks sha256; refusing metadata-only baseline"), 0, "")
	}
	if err := s.finishWriter(); err != nil {
		return fail(CommitNotCommitted, err, 0, "")
	}
	if err := s.checkOwnership(); err != nil {
		return fail(CommitNotCommitted, err, 0, "")
	}
	if exp.Mode != 0 {
		if err := s.fc.Ops.Chmod(s.tempPath, exp.Mode); err != nil {
			return fail(CommitNotCommitted, fmt.Errorf("set local temp mode: %w", err), 0, "")
		}
	}
	if !exp.ModTime.IsZero() {
		if err := s.fc.Ops.Chtimes(s.tempPath, exp.ModTime, exp.ModTime); err != nil {
			return fail(CommitNotCommitted, fmt.Errorf("set local temp mtime: %w", err), 0, "")
		}
	}
	gotSize, gotSHA, verr := s.fc.Verify(s.tempPath, exp.WantSize, exp.WantSHA)
	if verr != nil {
		return fail(CommitNotCommitted, fmt.Errorf("verify local temp: %w", verr), gotSize, gotSHA)
	}

	unlock := lockFileCommitTarget(target)
	locked := true
	release := func() {
		if locked {
			unlock()
			locked = false
		}
	}
	defer release()

	if s.fc.Ops.CheckTarget != nil {
		if err := s.fc.Ops.CheckTarget(target); err != nil {
			release()
			return fail(CommitNotCommitted, fmt.Errorf("local target is not safe to replace: %w", err), gotSize, gotSHA)
		}
	}
	cur := s.fc.Snapshot(target, s.baseline.HasSHA)
	if ok, why := s.baseline.SameAs(cur); !ok {
		release()
		return fail(CommitConflict, fmt.Errorf("%w: local target changed before replace: %s", ErrCommitConflict, why), gotSize, gotSHA)
	}
	if exp.BeforeReplace != nil {
		if err := exp.BeforeReplace(); err != nil {
			release()
			return fail(CommitNotCommitted, err, gotSize, gotSHA)
		}
	}
	if err := s.checkOwnership(); err != nil {
		release()
		return fail(CommitNotCommitted, err, gotSize, gotSHA)
	}
	if rerr := s.fc.Ops.Rename(s.tempPath, target); rerr != nil {
		cur2 := s.fc.Snapshot(target, s.baseline.HasSHA)
		outcome := CommitNotCommitted
		err := fmt.Errorf("rename local file: %w", rerr)
		if !cur2.Known {
			outcome = CommitUnknown
			err = fmt.Errorf("rename local file: %w (target state unknown: %s)", rerr, cur2.Err)
		} else if ok, why := s.baseline.SameAs(cur2); !ok {
			outcome = CommitConflict
			err = fmt.Errorf("%w: rename local file: %v; local target changed before replace: %s", ErrCommitConflict, rerr, why)
		}
		release()
		return fail(outcome, err, gotSize, gotSHA)
	}
	release()
	res := CommitResult{
		Outcome: CommitCommitted, Target: target, Size: gotSize, SHA256: gotSHA, At: s.fc.Ops.Now(),
	}
	s.mu.Lock()
	s.terminal = true
	s.committed = true
	s.removed = true // rename consumed the staging path
	s.result = &res
	s.mu.Unlock()
	return res
}

func (s *CommitStage) resultLocked() CommitResult {
	if s.result != nil {
		return *s.result
	}
	return CommitResult{
		Outcome: CommitNotCommitted, Target: s.target,
		Err: errors.New("file commit: staging file already finalized"), CleanupErr: s.cleanupErr,
		At: s.fc.Ops.Now(),
	}
}

// VerifyFileOnDisk re-reads a regular file and checks its actual size and full
// sha256 (wantSize < 0 and wantSHA == "" mean "report without comparing").
func VerifyFileOnDisk(path string, wantSize int64, wantSHA string) (int64, string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, "", fmt.Errorf("not a regular file: %s", path)
	}
	if wantSize >= 0 && fi.Size() != wantSize {
		return fi.Size(), "", fmt.Errorf("size mismatch on disk: got %d, want %d", fi.Size(), wantSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return fi.Size(), "", err
	}
	h := sha256.New()
	n, cerr := io.Copy(h, f)
	kerr := f.Close()
	if cerr != nil {
		return fi.Size(), "", cerr
	}
	if kerr != nil {
		return fi.Size(), "", kerr
	}
	if n != fi.Size() {
		return n, "", fmt.Errorf("file size changed during verification: read %d of %d bytes", n, fi.Size())
	}
	sha := hex.EncodeToString(h.Sum(nil))
	if wantSHA != "" && !strings.EqualFold(sha, wantSHA) {
		return fi.Size(), sha, fmt.Errorf("sha256 mismatch on disk: got %s, want %s", sha, strings.ToLower(wantSHA))
	}
	return fi.Size(), sha, nil
}

func commitHandleInfo(h CommitHandle) os.FileInfo {
	if sf, ok := h.(interface{ Stat() (os.FileInfo, error) }); ok {
		if fi, err := sf.Stat(); err == nil {
			return fi
		}
	}
	return nil
}

func sanitizeCommitBase(name string) string {
	if name == "" {
		return "download"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '*' || r == '?' || r == ':' || r == '/' || r == '\\' || r < 0x20:
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func commitSameDir(a, b string) bool {
	aa, err := filepath.Abs(a)
	if err != nil {
		aa = a
	}
	bb, err := filepath.Abs(b)
	if err != nil {
		bb = b
	}
	aa = filepath.Clean(aa)
	bb = filepath.Clean(bb)
	if runtime.GOOS == "windows" {
		aa = strings.ToLower(aa)
		bb = strings.ToLower(bb)
	}
	return aa == bb
}

// ---- per-target commit serialization ----
//
// All FileCommitter instances in one process share this table so two receive
// paths targeting the same file serialize their re-snapshot+rename region.
// Different targets never share a lock. Entries are reference counted
// (holders + waiters) and removed when the last one leaves.

type commitTargetEntry struct {
	token chan struct{}
	refs  int
}

var commitTargetLocks = struct {
	mu sync.Mutex
	m  map[string]*commitTargetEntry
}{m: map[string]*commitTargetEntry{}}

func commitTargetKey(target string) string {
	abs, err := filepath.Abs(target)
	if err != nil {
		abs = target
	}
	abs = filepath.Clean(abs)
	dir := filepath.Dir(abs)
	if resolved, rerr := filepath.EvalSymlinks(dir); rerr == nil {
		abs = filepath.Join(resolved, filepath.Base(abs))
	}
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return abs
}

func lockFileCommitTarget(target string) func() {
	key := commitTargetKey(target)
	commitTargetLocks.mu.Lock()
	e := commitTargetLocks.m[key]
	if e == nil {
		e = &commitTargetEntry{token: make(chan struct{}, 1)}
		commitTargetLocks.m[key] = e
	}
	e.refs++
	commitTargetLocks.mu.Unlock()
	e.token <- struct{}{}
	return func() {
		<-e.token
		commitTargetLocks.mu.Lock()
		e.refs--
		if e.refs == 0 && commitTargetLocks.m[key] == e {
			delete(commitTargetLocks.m, key)
		}
		commitTargetLocks.mu.Unlock()
	}
}

func commitTargetLockCount() int {
	commitTargetLocks.mu.Lock()
	defer commitTargetLocks.mu.Unlock()
	return len(commitTargetLocks.m)
}
