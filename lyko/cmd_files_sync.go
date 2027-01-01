package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// 目录同步/删除的控制端执行路径（F4）。测试可替换以下钩子做故障注入。
var (
	syncFetchRemoteManifest func(c *ctl, agentID, remoteDir string, timeout time.Duration) ([]manifestEntry, error)
	syncScanLocalTree       = scanLocalTree
	syncDownloadFile        func(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts) (*fileOut, int)
	syncRemoveFile          = os.Remove
	syncCheckDeleteFile     = syncCurrentLocalFile
)

// syncManifestWithin keeps the legacy test seam while production calls share
// the enclosing sync-delete operation's absolute budget.
func syncManifestWithin(c *ctl, agentID, remoteDir string, timeout time.Duration, budget waitBudget) ([]manifestEntry, error) {
	if !budget.valid() || budget.expired() {
		return nil, errTimeout
	}
	if syncFetchRemoteManifest == nil {
		return c.fetchRemoteManifestWithin(agentID, remoteDir, budget)
	}
	return syncFetchRemoteManifest(c, agentID, remoteDir, treeLegacyTimeout(budget, timeout))
}

// syncDownloadWithin is the proxy-safe wrapper for the existing fake-downloader
// tests. Default production code uses the caller's exact budget and never
// starts a new request after expiry.
func syncDownloadWithin(c *ctl, agentID, remote, local string, exp *fileExpectation, rate int, timeout time.Duration, opts xferOpts, budget waitBudget) (*fileOut, int) {
	if !budget.valid() || budget.expired() {
		return &fileOut{Agent: agentID, Remote: remote, Local: local, Error: errTimeout.Error()}, exitTimeout
	}
	if syncDownloadFile == nil {
		return c.getJSONWithExpectationWithin(agentID, remote, local, 0, rate, timeout, opts, exp, budget)
	}
	return syncDownloadFile(c, agentID, remote, local, exp, rate, treeLegacyTimeout(budget, timeout), opts)
}

// scanLocalTree 完整扫描本地根目录：任何遍历/stat/hash 错误都终止（不跳过）；
// 拒绝符号链接/重解析点与非常规文件；输出按路径排序，文件带 sha256 与纳秒 mtime。
func scanLocalTree(root string) ([]manifestEntry, error) {
	fi, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("scan local root %q: %w", root, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("local root %q is a symlink/reparse point; refusing sync-delete plan", root)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("local root %q is not a directory", root)
	}
	var out []manifestEntry
	werr := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("walk local %q: %w", p, err)
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return fmt.Errorf("local relative path %q: %w", p, rerr)
		}
		canon, cerr := canonicalRelPath(rel)
		if cerr != nil {
			return fmt.Errorf("local path %q: %w", p, cerr)
		}
		if !pathInsideRoot(root, p) {
			return fmt.Errorf("local path %q escapes local root %q", p, root)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("local path %q is a symlink/reparse point; refusing sync-delete plan", rel)
		}
		info, ierr := d.Info()
		if ierr != nil {
			return fmt.Errorf("local stat %q: %w", p, ierr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local path %q is a symlink/reparse point; refusing sync-delete plan", rel)
		}
		if info.IsDir() {
			out = append(out, manifestEntry{Path: canon, Dir: true, MTime: info.ModTime().UnixNano()})
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("local path %q is not a regular file; refusing sync-delete plan", rel)
		}
		sha, herr := sha256File(p)
		if herr != nil {
			return fmt.Errorf("hash local %q: %w", p, herr)
		}
		out = append(out, manifestEntry{Path: canon, Size: info.Size(), MTime: info.ModTime().UnixNano(), SHA256: strings.ToLower(sha)})
		return nil
	})
	if werr != nil {
		return nil, werr
	}
	sortManifestEntries(out)
	return out, nil
}

// fetchRemoteManifest 读取完整递归清单（必须有节点完整性证明），并对每个远端
// 文件执行 stat+hash 核对：长度/mtime 与清单一致且 SHA256 非空，否则拒绝计划。
func (c *ctl) fetchRemoteManifestWithin(agentID, remoteDir string, budget waitBudget) ([]manifestEntry, error) {
	if !budget.valid() || budget.expired() {
		return nil, errTimeout
	}
	root := cleanRemoteRoot(remoteDir)
	lr, code := c.listDirWithin(agentID, remoteDir, true, budget)
	if code != exitOK {
		if budget.expired() {
			return nil, fmt.Errorf("list remote %q: %w", root, errTimeout)
		}
		return nil, fmt.Errorf("list remote %q: %s", root, lr.Error)
	}
	entries, err := manifestEntriesFromListing(lr, true)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if entries[i].Dir {
			continue
		}
		if budget.expired() {
			return nil, errTimeout
		}
		rp := joinRemote(root, entries[i].Path)
		st, sc := c.statWithin(agentID, rp, true, budget.capped(30*time.Second))
		if sc != exitOK {
			if budget.expired() {
				return nil, fmt.Errorf("stat remote %q: %w", rp, errTimeout)
			}
			return nil, fmt.Errorf("stat remote %q: %s", rp, st.Error)
		}
		if budget.expired() {
			return nil, errTimeout
		}
		if st.Dir {
			return nil, fmt.Errorf("remote %q changed type during planning (file became directory)", rp)
		}
		if st.Size != entries[i].Size || st.MTime != entries[i].MTime {
			return nil, fmt.Errorf("remote %q changed during planning (size/mtime mismatch)", rp)
		}
		if strings.TrimSpace(st.SHA256) == "" {
			return nil, fmt.Errorf("remote node did not provide sha256 for %q; refusing to plan delete", rp)
		}
		entries[i].SHA256 = strings.ToLower(st.SHA256)
	}
	return entries, nil
}

// planSyncDelete 构建可交给门禁的确定性删除计划（不产生任何写入/删除）。必须显式
// 指定存在且非当前目录的本地根；远端必须是带完整性证明的清单且每个文件有摘要。
func (c *ctl) planSyncDelete(agentID, remoteDir, localDir string, timeout time.Duration, opts xferOpts) (*syncPlan, error) {
	if opts.Tar {
		return nil, errors.New("sync --delete is not supported with --tar")
	}
	if !opts.Sync || !opts.Delete {
		return nil, errors.New("planSyncDelete requires both --sync and --delete")
	}
	localRoot, rerr := resolveLocalRoot(localDir, true)
	if rerr != nil {
		return nil, rerr
	}
	root := cleanRemoteRoot(remoteDir)
	remote, ferr := syncManifestWithin(c, agentID, root, timeout, c.budgetFrom(timeout, true))
	if ferr != nil {
		return nil, ferr
	}
	for i := range remote {
		cp, cerr := canonicalRelPath(remote[i].Path)
		if cerr != nil || cp != remote[i].Path {
			return nil, fmt.Errorf("manifest entry %q is not canonical", remote[i].Path)
		}
		if !remote[i].Dir && strings.TrimSpace(remote[i].SHA256) == "" {
			return nil, fmt.Errorf("remote entry %q has no sha256; refusing to plan", remote[i].Path)
		}
	}
	local, serr := syncScanLocalTree(localRoot)
	if serr != nil {
		return nil, serr
	}
	p, perr := computeSyncPlan(agentID, root, localRoot, remote, local)
	if perr != nil {
		return nil, perr
	}
	// Bind this exact approval candidate to the connection generation and REPL
	// target epoch that built it; getTreeSyncDelete re-checks the binding before
	// download, at the first-delete barrier and before every remove. These are
	// session bindings only: PlanSHA256 stays the deterministic content digest
	// computed by computeSyncPlan (same logical plan -> same gate/exec/audit digest).
	p.ConnGen = syncGenerationDigest(c.currentGeneration())
	p.TargetEpoch = c.targetEpochValue()
	return p, nil
}

// syncGenerationDigest fingerprints the exact ctl instance, websocket conn and
// doneCh generation without exposing raw pointers in audit/JSON output. Any
// reconnect (new ctl or replaced conn/doneCh) yields a different value.
func syncGenerationDigest(g ctlGeneration) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("lykos-ctl-generation-v1|%p|%p|%p", g.ctl, g.conn, g.doneCh)))
	return hex.EncodeToString(sum[:])
}

// syncPlanBindingError verifies the approved plan is still bound to the live
// connection generation and current REPL target epoch. A closed/broken/replaced
// generation or any target switch (epoch change) invalidates the plan; callers
// must abort before touching the filesystem and require a re-plan/re-approval.
func syncPlanBindingError(c *ctl, p *syncPlan) error {
	if c == nil || p == nil {
		return errors.New("approved plan or connection is missing")
	}
	if strings.TrimSpace(p.ConnGen) == "" {
		return errors.New("approved plan has no connection generation binding (legacy/unsealed plan); re-plan and re-approve required")
	}
	gen := c.currentGeneration()
	if syncGenerationDigest(gen) != p.ConnGen || !gen.validFor(c) {
		return errors.New("approved plan connection generation no longer matches the live connection (reconnected/replaced/closed); re-plan and re-approve required")
	}
	if p.TargetEpoch != c.targetEpochValue() {
		return fmt.Errorf("approved plan target epoch changed after approval (%d -> %d); re-plan and re-approve required", p.TargetEpoch, c.targetEpochValue())
	}
	return nil
}

// ensureLocalSafeNoSymlinks 确保 root 到 target 的路径上没有符号链接/重解析点，
// 中间组件是真实目录，最终目标（若存在）不是目录或链接。缺失的尾段允许由下载创建。
func ensureLocalSafeNoSymlinks(root, target string) error {
	if !pathInsideRoot(root, target) {
		return fmt.Errorf("local target %q escapes root %q", target, root)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	cur := root
	for i, seg := range parts {
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil // remaining components will be created fresh
			}
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local path component %q is a symlink/reparse point", cur)
		}
		if i < len(parts)-1 {
			if !fi.IsDir() {
				return fmt.Errorf("local path component %q is not a directory", cur)
			}
			continue
		}
		if fi.IsDir() {
			return fmt.Errorf("local target %q is a directory", cur)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("local target %q is not a regular file", cur)
		}
	}
	return nil
}

// ensureLocalDirSafeNoSymlinks 预检目录提交目标：root 若存在必须是真实目录；
// 从 root 到 target 的每个已存在组件都必须是真实目录，拒绝任何 symlink/重解析点
// 或非目录；尚不存在的尾段允许随后由 MkdirAll 创建。
func ensureLocalDirSafeNoSymlinks(root, target string) error {
	if filepath.Clean(target) == filepath.Clean(root) {
		fi, err := os.Lstat(root)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local root %q is a symlink/reparse point", root)
		}
		if !fi.IsDir() {
			return fmt.Errorf("local root %q is not a directory", root)
		}
		return nil
	}
	if !pathInsideRoot(root, target) {
		return fmt.Errorf("local directory target %q escapes root %q", target, root)
	}
	fi, err := os.Lstat(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("local root %q is a symlink/reparse point", root)
	}
	if !fi.IsDir() {
		return fmt.Errorf("local root %q is not a directory", root)
	}
	rel, rerr := filepath.Rel(root, target)
	if rerr != nil {
		return rerr
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		lfi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil
			}
			return lerr
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local directory component %q is a symlink/reparse point", cur)
		}
		if !lfi.IsDir() {
			return fmt.Errorf("local directory component %q is not a directory", cur)
		}
	}
	return nil
}

// syncCurrentLocalFile 重新读取一个计划删除项的当前状态：路径不得逃逸/经过链接，
// 必须是常规文件，返回最新长度、sha256 与纳秒 mtime 供“未变化”比较。
func syncCurrentLocalFile(root string, it syncPlanItem) (manifestEntry, error) {
	lp := filepath.Join(root, filepath.FromSlash(it.Path))
	if filepath.Clean(lp) != filepath.Clean(it.Local) || !pathInsideRoot(root, lp) {
		return manifestEntry{}, errors.New("planned delete target does not match local root")
	}
	if err := ensureLocalSafeNoSymlinks(root, lp); err != nil {
		return manifestEntry{}, err
	}
	fi, err := os.Lstat(lp)
	if err != nil {
		return manifestEntry{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return manifestEntry{}, errors.New("file is now a symlink/reparse point")
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return manifestEntry{}, errors.New("no longer a regular file")
	}
	sum, serr := sha256File(lp)
	if serr != nil {
		return manifestEntry{}, serr
	}
	return manifestEntry{Path: it.Path, Size: fi.Size(), MTime: fi.ModTime().UnixNano(), SHA256: strings.ToLower(sum)}, nil
}

func syncCancelled(c *ctl) bool {
	if c == nil || c.doneCh == nil {
		return false
	}
	select {
	case <-c.doneCh:
		return true
	default:
		return false
	}
}

// verifyDownloadBaseline 在执行替换前复核下载目标的本地基态是否仍与计划生成时
// 一致（不存在，或 size/sha256/mtime 完全相同）。任何变化都跳过该下载且不覆盖，
// 由调用方将整次同步置为失败并放弃全部删除。
func verifyDownloadBaseline(root string, it syncPlanItem) error {
	lp := filepath.Join(root, filepath.FromSlash(it.Path))
	if filepath.Clean(lp) != filepath.Clean(it.Local) || !pathInsideRoot(root, lp) {
		return errors.New("planned download target does not match local root")
	}
	fi, err := os.Lstat(lp)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if it.BaseExists {
			return errors.New("local baseline changed since plan: file no longer exists")
		}
		return ensureLocalSafeNoSymlinks(root, lp)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("local baseline changed since plan: target is now a symlink/reparse point")
	}
	if !fi.Mode().IsRegular() {
		return errors.New("local baseline changed since plan: target is not a regular file")
	}
	if !it.BaseExists {
		return errors.New("local baseline changed since plan: target was created")
	}
	if fi.Size() != it.BaseSize || fi.ModTime().UnixNano() != it.BaseMTime {
		return errors.New("local baseline changed since plan: size or mtime mismatch")
	}
	sum, herr := sha256File(lp)
	if herr != nil {
		return herr
	}
	if !strings.EqualFold(sum, it.BaseSHA256) {
		return errors.New("local baseline changed since plan: content mismatch")
	}
	return ensureLocalSafeNoSymlinks(root, lp)
}

// verifyRetainedLocalFile 复核一个应存在于本地的计划项（原先跳过的 keep 项或本次
// 已下载的 download 项）：必须是根内路径上的常规文件（父链无链接/重解析点），且
// 当前长度与内容摘要仍与批准计划（以及计划绑定的远端快照）完全一致。缺失、类型
// 变化、读取/哈希失败或内容变化都返回错误，由调用方整批放弃删除并要求重新规划。
func verifyRetainedLocalFile(root string, it syncPlanItem) error {
	cur, err := syncCurrentLocalFile(root, it)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("file is missing")
		}
		return err
	}
	if cur.Size != it.Size {
		return fmt.Errorf("size changed (expected %d, got %d)", it.Size, cur.Size)
	}
	if !strings.EqualFold(cur.SHA256, it.SHA256) {
		return errors.New("sha256 changed")
	}
	return nil
}

// verifyPlanCoversRemote 核对批准计划的应存在集合（keep + download 项）与最新取得
// 的完整远端清单逐文件一一对应：远端每个文件都必须在计划里有同路径、同长度、同
// 摘要、同 mtime 的期望项，计划里也不能存在远端已经没有的期望项。这样即使计划被
// 重签后漏掉某个跳过文件，或远端清单漏项/多出计划外文件，首次删除前也会整批拒删。
func verifyPlanCoversRemote(plan *syncPlan, fresh []manifestEntry) error {
	planned := map[string]syncPlanItem{}
	for _, it := range plan.Items {
		if it.Action != syncActionKeep && it.Action != syncActionDownload {
			continue
		}
		if _, dup := planned[it.Path]; dup {
			return fmt.Errorf("approved plan lists expected file %q more than once", it.Path)
		}
		planned[it.Path] = it
	}
	freshFiles := map[string]manifestEntry{}
	for _, e := range fresh {
		if e.Dir {
			continue
		}
		if _, dup := freshFiles[e.Path]; dup {
			return fmt.Errorf("fresh remote manifest lists file %q more than once", e.Path)
		}
		freshFiles[e.Path] = e
	}
	planPaths := make([]string, 0, len(planned))
	for path := range planned {
		planPaths = append(planPaths, path)
	}
	sort.Strings(planPaths)
	for _, path := range planPaths {
		it := planned[path]
		e, ok := freshFiles[path]
		if !ok {
			return fmt.Errorf("fresh remote manifest is missing planned file %q", path)
		}
		if e.Size != it.Size || !strings.EqualFold(e.SHA256, it.SHA256) || e.MTime != it.MTime {
			return fmt.Errorf("fresh remote manifest entry %q does not match the approved plan", path)
		}
	}
	freshPaths := make([]string, 0, len(freshFiles))
	for path := range freshFiles {
		freshPaths = append(freshPaths, path)
	}
	sort.Strings(freshPaths)
	for _, path := range freshPaths {
		if _, ok := planned[path]; !ok {
			return fmt.Errorf("approved plan does not cover remote file %q (expected-file set incomplete)", path)
		}
	}
	return nil
}

func auditSyncDeletePlan(source string, plan *syncPlan, agentID, decision string, ok bool, exitCode int, errMsg string, elapsed time.Duration) {
	if activeAudit == nil {
		return
	}
	if source == "" {
		source = "cli"
	}
	target := ""
	if plan != nil {
		target = plan.gateTarget()
	}
	activeAudit.Log(clientAuditEntry{
		Source: source, Agent: agentID, Action: "sync-delete", Target: target,
		GateTier: tierConfirm, GateRule: "sync-delete", Decision: decision,
		OK: ok, ExitCode: exitCode, ElapsedMs: elapsed.Milliseconds(), Error: errMsg,
	})
}

// getTreeSyncDelete 是目录同步删除的唯一入口。执行已批准计划：先下载并按计划摘要
// 校验，再复查批准对象（计划根/agent/批准摘要/连接代次/目标 epoch）与新取得的完整
// 远端清单是否仍覆盖计划全集；首次删除前复核本地全部应保留文件（原先跳过的 keep
// 项与本次已下载项）仍存在且长度/摘要未变。删除阶段仅遍历计划内项，逐项复核父链、
// 当前基线与取消状态；任一项失败、取消或绑定失效立即停止，不再尝试后续项，每项
// 最多一次 remove（禁止自动重跑）。未尝试的剩余项计入 DeleteNotDone，部分完成
// 精确计数。任何下载失败、保留文件缺失/变化、远端变化、清单不完整或批准失效时
// 首次 remove 调用为 0。
func (c *ctl) getTreeSyncDelete(agentID, remoteDir, localDir string, rate int, timeout time.Duration, opts xferOpts) (*treeOut, int) {
	return c.getTreeSyncDeleteWithin(agentID, remoteDir, localDir, rate, timeout, opts, c.budgetFrom(timeout, true))
}

// getTreeSyncDeleteWithin shares one absolute budget across downloads, the
// pre-delete remote recheck, local retain verification and every remove.
func (c *ctl) getTreeSyncDeleteWithin(agentID, remoteDir, localDir string, rate int, timeout time.Duration, opts xferOpts, budget waitBudget) (*treeOut, int) {
	start := time.Now()
	res := &treeOut{Agent: agentID, Remote: remoteDir, Local: localDir}
	plan := opts.DeletePlan
	downloads := make([]syncPlanItem, 0)
	keeps := make([]syncPlanItem, 0)
	deletes := make([]syncPlanItem, 0)
	if plan != nil {
		for _, it := range plan.Items {
			switch it.Action {
			case syncActionKeep:
				keeps = append(keeps, it)
			case syncActionDownload:
				downloads = append(downloads, it)
			case syncActionDelete:
				deletes = append(deletes, it)
			}
		}
	}
	res.DeletePlanned = len(deletes)
	abortAllDeletes := func() {
		res.Deleted = 0
		res.DeleteFailed = 0
		res.DeleteNotDone = len(deletes)
	}
	localRoot, verr := validateApprovedSyncPlan(plan, agentID, remoteDir, localDir)
	if verr != nil {
		res.DeleteNotDone = len(deletes)
		res.Error = verr.Error()
		auditSyncDeletePlan(opts.AuditSource, plan, agentID, syncAuditDecisionAborted, false, exitDenied, verr.Error(), time.Since(start))
		return res, exitDenied
	}
	// 批准对象还必须在计划生成时的同一连接代次/目标 epoch 内执行；仅凭计划摘要
	// 或 agent 字符串不能授权重连后的旧计划。
	if gerr := syncPlanBindingError(c, plan); gerr != nil {
		res.DeleteNotDone = len(deletes)
		res.Error = gerr.Error()
		auditSyncDeletePlan(opts.AuditSource, plan, agentID, syncAuditDecisionAborted, false, exitDenied, gerr.Error(), time.Since(start))
		return res, exitDenied
	}
	res.Local = localRoot
	res.PlanSHA256 = plan.PlanSHA256
	res.Skipped = plan.Skipped
	fail := func(msg string, code int, decision string) (*treeOut, int) {
		res.OK = false
		res.Error = msg
		auditSyncDeletePlan(opts.AuditSource, plan, agentID, decision, false, code, msg, time.Since(start))
		return res, code
	}
	if blocked, timedOut := treeDispatchBlocked(c, budget); blocked {
		abortAllDeletes()
		if timedOut {
			res.TimedOut = true
			return fail("sync delete timeout before dispatch: wait budget exhausted; no files were downloaded or deleted", exitTimeout, syncAuditDecisionAborted)
		}
		return fail("connection closed before sync delete dispatch; no files were downloaded or deleted", exitNoAgent, syncAuditDecisionAborted)
	}

	// 1) 下载阶段：每项按计划期望长度+摘要校验，任何失败都不进入删除阶段。
	if len(downloads) > 0 {
		nw := opts.Parallel
		if nw <= 0 {
			nw = autoWorkers(len(downloads), 0)
		}
		if nw > len(downloads) {
			nw = len(downloads)
		}
		if nw < 1 {
			nw = 1
		}
		workerOpts := opts
		workerOpts.Resume = false
		workerOpts.SkipExisting = false
		workerOpts.Sync = false
		workerOpts.Tar = false
		workerOpts.Delete = false
		workerOpts.Progress = false
		workerOpts.Segments = 0
		workerOpts.Parallel = 0
		workerOpts.DeletePlan = nil
		work := make(chan syncPlanItem, len(downloads))
		for _, it := range downloads {
			work <- it
		}
		close(work)
		var mu sync.Mutex
		var wg sync.WaitGroup
		dlCode := exitFailed
		blockDownload := func(path string) bool {
			blocked, timedOut := treeDispatchBlocked(c, budget)
			if !blocked {
				return false
			}
			mu.Lock()
			if timedOut {
				res.Errors = append(res.Errors, path+": wait budget exhausted before download; request not sent")
				if dlCode == exitFailed || dlCode == exitOK {
					dlCode = exitTimeout
				}
			} else {
				res.Errors = append(res.Errors, path+": cancelled before download")
				if dlCode == exitFailed || dlCode == exitOK {
					dlCode = exitNoAgent
				}
			}
			mu.Unlock()
			return true
		}
		for i := 0; i < nw; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for it := range work {
					if blockDownload(it.Path) {
						continue
					}
					if lerr := ensureLocalSafeNoSymlinks(localRoot, it.Local); lerr != nil {
						mu.Lock()
						res.Errors = append(res.Errors, it.Path+": download target unsafe: "+lerr.Error())
						mu.Unlock()
						continue
					}
					if berr := verifyDownloadBaseline(localRoot, it); berr != nil {
						mu.Lock()
						res.Errors = append(res.Errors, it.Path+": download skipped: "+berr.Error())
						mu.Unlock()
						continue
					}
					if blockDownload(it.Path) {
						continue
					}
					if merr := os.MkdirAll(filepath.Dir(it.Local), 0755); merr != nil {
						mu.Lock()
						res.Errors = append(res.Errors, it.Path+": create local parent: "+merr.Error())
						mu.Unlock()
						continue
					}
					exp := &fileExpectation{
						Size: it.Size, SHA256: it.SHA256,
						CheckBase: true, BaseExists: it.BaseExists, BaseSize: it.BaseSize,
						BaseMTime: it.BaseMTime, BaseSHA256: it.BaseSHA256,
					}
					r, rcode := syncDownloadWithin(c, agentID, it.Remote, it.Local, exp, rate, timeout, workerOpts, budget)
					mu.Lock()
					if r != nil && r.OK {
						if r.Size != it.Size || !strings.EqualFold(r.SHA256, it.SHA256) {
							res.Errors = append(res.Errors, it.Path+": downloaded result does not match approved plan size/sha256")
						} else {
							if !r.Skipped {
								res.Files++
								res.Bytes += r.Size
							}
						}
					} else {
						msg := "download failed"
						if r != nil && r.Error != "" {
							msg = r.Error
						}
						res.Errors = append(res.Errors, it.Path+": "+msg)
						if rcode == exitNoAgent || rcode == exitTimeout {
							dlCode = rcode
						}
					}
					mu.Unlock()
					if r != nil && r.OK && r.Size == it.Size && strings.EqualFold(r.SHA256, it.SHA256) && it.MTime > 0 {
						mt := time.Unix(it.MTime, 0)
						_ = os.Chtimes(it.Local, mt, mt)
					}
				}
			}()
		}
		wg.Wait()
		if len(res.Errors) > 0 {
			abortAllDeletes()
			code := exitFailed
			if dlCode == exitNoAgent || dlCode == exitTimeout {
				code = dlCode
			}
			if budget.expired() || code == exitTimeout {
				code = exitTimeout
				res.TimedOut = true
			}
			msg := fmt.Sprintf("download phase failed; %d planned delete(s) not performed", len(deletes))
			return fail(msg, code, syncAuditDecisionAborted)
		}
	}

	if budget.expired() {
		abortAllDeletes()
		res.TimedOut = true
		return fail("sync delete timeout before deletion barrier; all planned deletions were aborted", exitTimeout, syncAuditDecisionAborted)
	}

	// 2a) 下载期间连接代次/目标 epoch 可能变化：首次删除前重新核对批准对象
	// （计划根、agent、批准摘要及连接代次/目标 epoch）。失效则整批拒删。
	if _, rerr := validateApprovedSyncPlan(plan, agentID, remoteDir, localDir); rerr != nil {
		abortAllDeletes()
		return fail("approved plan is no longer valid at the delete barrier; deletions aborted (re-plan and re-approve): "+rerr.Error(), exitFailed, syncAuditDecisionAborted)
	}
	if gerr := syncPlanBindingError(c, plan); gerr != nil {
		abortAllDeletes()
		return fail("approved plan binding is no longer valid at the delete barrier; deletions aborted (re-plan and re-approve): "+gerr.Error(), exitFailed, syncAuditDecisionAborted)
	}

	// 2b) 复查远端清单：必须仍可完整校验且与批准计划的远端快照完全一致。
	freshRemote, ferr := syncManifestWithin(c, agentID, cleanRemoteRoot(remoteDir), timeout, budget)
	if ferr != nil {
		abortAllDeletes()
		if budget.expired() || errors.Is(ferr, errTimeout) {
			res.TimedOut = true
			return fail("remote recheck timed out; deletions aborted (re-plan and re-approve): "+ferr.Error(), exitTimeout, syncAuditDecisionAborted)
		}
		return fail("remote recheck failed; deletions aborted (re-plan and re-approve): "+ferr.Error(), exitFailed, syncAuditDecisionAborted)
	}
	if budget.expired() {
		abortAllDeletes()
		res.TimedOut = true
		return fail("sync delete timeout after remote recheck; all planned deletions were aborted", exitTimeout, syncAuditDecisionAborted)
	}
	if remoteManifestDigest(freshRemote) != plan.RemoteSnapshot {
		abortAllDeletes()
		return fail("remote manifest changed after the approved plan was built; deletions aborted (re-plan and re-approve)", exitFailed, syncAuditDecisionAborted)
	}
	if cerr := verifyPlanCoversRemote(plan, freshRemote); cerr != nil {
		abortAllDeletes()
		return fail("approved plan no longer covers the complete remote manifest; deletions aborted (re-plan and re-approve): "+cerr.Error(), exitFailed, syncAuditDecisionAborted)
	}

	// 2b) 首次删除前复核本地全部应保留文件：原先跳过的 keep 项与本次下载落盘的
	// download 项都必须仍然存在、是常规文件、且大小/摘要与批准计划一致。任何缺失、
	// 变化或无法核对都整批放弃删除（首次 remove 调用为 0）并要求重新规划。
	for _, it := range keeps {
		if budget.expired() {
			abortAllDeletes()
			res.TimedOut = true
			return fail("sync delete timeout during retained-file verification; all planned deletions were aborted", exitTimeout, syncAuditDecisionAborted)
		}
		if verr := verifyRetainedLocalFile(localRoot, it); verr != nil {
			abortAllDeletes()
			return fail(fmt.Sprintf("retained skipped file %q changed since the approved plan; deletions aborted (re-plan and re-approve): %v", it.Path, verr), exitFailed, syncAuditDecisionAborted)
		}
	}
	for _, it := range downloads {
		if budget.expired() {
			abortAllDeletes()
			res.TimedOut = true
			return fail("sync delete timeout during downloaded-file verification; all planned deletions were aborted", exitTimeout, syncAuditDecisionAborted)
		}
		if verr := verifyRetainedLocalFile(localRoot, it); verr != nil {
			abortAllDeletes()
			return fail(fmt.Sprintf("downloaded file %q does not match the approved plan after download; deletions aborted (re-plan and re-approve): %v", it.Path, verr), exitFailed, syncAuditDecisionAborted)
		}
	}

	if budget.expired() {
		abortAllDeletes()
		res.TimedOut = true
		return fail("sync delete timeout before first removal; all planned deletions were aborted", exitTimeout, syncAuditDecisionAborted)
	}

	// 3) 删除阶段：仅计划项，逐项复核父链/当前基线与取消状态；任一项失败、取消或
	// 绑定失效立即停止，不再尝试后续项；未尝试的剩余项计入 DeleteNotDone。
	hadErr := false
	for i, it := range deletes {
		remaining := len(deletes) - i
		// Hashing may outlive the approved connection or target selection.
		canRemove := func() bool {
			if blocked, timedOut := treeDispatchBlocked(c, budget); blocked {
				res.DeleteNotDone += remaining
				res.DeleteStoppedAt = it.Path
				if timedOut {
					res.TimedOut = true
					res.Errors = append(res.Errors, fmt.Sprintf("wait budget exhausted before deleting %q; %d remaining planned deletion(s) were not attempted", it.Path, remaining))
				} else {
					res.Errors = append(res.Errors, fmt.Sprintf("cancelled/connection closed before deleting %q; %d remaining planned deletion(s) were not attempted", it.Path, remaining))
				}
				return false
			}
			if gerr := syncPlanBindingError(c, plan); gerr != nil {
				res.DeleteNotDone += remaining
				res.DeleteStoppedAt = it.Path
				res.Errors = append(res.Errors, fmt.Sprintf("approved plan binding invalid before deleting %q; %d remaining planned deletion(s) were not attempted: %v", it.Path, remaining, gerr))
				return false
			}
			return true
		}
		if !canRemove() {
			hadErr = true
			break
		}
		cur, cerr := syncCheckDeleteFile(localRoot, it)
		if cerr != nil {
			res.DeleteNotDone++
			if os.IsNotExist(cerr) {
				continue // 已不存在：未由本次删除完成，但无需再删
			}
			res.DeleteNotDone += len(deletes) - i - 1
			res.DeleteStoppedAt = it.Path
			res.Errors = append(res.Errors, it.Path+": delete skipped: "+cerr.Error())
			hadErr = true
			break
		}
		if cur.Size != it.Size || !strings.EqualFold(cur.SHA256, it.SHA256) || cur.MTime != it.MTime {
			res.DeleteNotDone++
			res.DeleteNotDone += len(deletes) - i - 1
			res.DeleteStoppedAt = it.Path
			res.Errors = append(res.Errors, it.Path+": delete skipped: file changed since plan (size/sha256/mtime mismatch)")
			hadErr = true
			break
		}
		if !canRemove() {
			hadErr = true
			break
		}
		if rerr := syncRemoveFile(it.Local); rerr != nil {
			res.DeleteFailed++
			res.DeleteNotDone += len(deletes) - i - 1
			res.DeleteStoppedAt = it.Path
			res.Errors = append(res.Errors, it.Path+": delete failed: "+rerr.Error())
			hadErr = true
			break
		}
		res.Deleted++
	}
	if hadErr || len(res.Errors) > 0 {
		msg := fmt.Sprintf("sync delete incomplete: planned=%d deleted=%d failed=%d notDone=%d; no automatic retry", res.DeletePlanned, res.Deleted, res.DeleteFailed, res.DeleteNotDone)
		if res.DeleteStoppedAt != "" {
			msg += fmt.Sprintf("; stopped at %q (remaining planned deletion(s) not attempted)", res.DeleteStoppedAt)
		}
		code := exitFailed
		if res.TimedOut {
			code = exitTimeout
		}
		return fail(msg, code, syncAuditDecisionPartial)
	}
	res.OK = true
	auditSyncDeletePlan(opts.AuditSource, plan, agentID, syncAuditDecisionApplied, true, exitOK, "", time.Since(start))
	return res, exitOK
}
