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
)

// ---------- 目录同步/删除的确定性变更计划（F4） ----------

const (
	syncPlanVersion = 1

	syncActionDownload = "download"
	syncActionKeep     = "keep"
	syncActionDelete   = "delete"

	// 审计 Decision 取值（本模块自行记录执行结果；门禁用 GateRule=sync-delete）。
	syncAuditDecisionApplied = "plan_applied"
	syncAuditDecisionPartial = "plan_partial_failure"
	syncAuditDecisionAborted = "plan_aborted"
)

// manifestEntry 是校验/规范化后的清单条目。Path 为规范化的相对路径（"/" 分隔），
// SHA256 仅文件条目在 stat 校验后填充（小写）。
type manifestEntry struct {
	Path   string
	Dir    bool
	Size   int64
	MTime  int64
	SHA256 string
}

// syncPlanItem 是计划中的一项：keep（原本与远端一致、执行前必须仍在本地的保留项）、
// 下载目标或删除目标（绝对 Local 路径 + 摘要证据）。
type syncPlanItem struct {
	Action string `json:"action"` // keep | download | delete
	Path   string `json:"path"`   // 相对根目录的规范路径
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	MTime  int64  `json:"mtime,omitempty"` // keep/download：远端 mtime；delete：本地 mtime(ns)
	Remote string `json:"remote,omitempty"`
	Local  string `json:"local,omitempty"`
	// 以下是 download 项在生成计划时的本地目标基线（不存在或 size/sha256/mtime）。
	// 执行替换前必须复核本地仍与基线一致；用户编辑过则跳过并报错，绝不覆盖。
	BaseExists bool   `json:"baseExists,omitempty"`
	BaseSize   int64  `json:"baseSize,omitempty"`
	BaseMTime  int64  `json:"baseMTime,omitempty"`
	BaseSHA256 string `json:"baseSha256,omitempty"`
}

// syncPlan 是门禁与审计绑定的确定性变更计划。PlanSHA256 只覆盖确定性的内容：
// 版本、远端/本地根、远端清单快照摘要与全部条目（动作/路径/大小/摘要/时间/绝对目标），
// 不包含 ConnGen/TargetEpoch 等会话绑定字段，因此同一逻辑计划跨进程、跨 ctl 实例
// 或重连后重新规划得到的摘要一致，门禁展示、执行结果与审计可绑定同一 plan 摘要。
// Items 保留应存在文件全集：远端清单的每个文件都是 keep（原本已一致、删除前必须
// 仍在本地且未变）或 download（本次按计划下载并校验）项；本地多出的文件才是 delete 项。
// ConnGen/TargetEpoch 把计划绑定到生成它时的连接代次与 REPL 目标 epoch：
// 重连、更换 ctl 实例或目标切换后旧计划不得再执行删除（须重新规划并批准）；这两个
// 字段不进入 PlanSHA256，由执行入口、首次删除屏障与每个 remove 前的
// syncPlanBindingError 与当前 live 连接状态逐一比对。
type syncPlan struct {
	Version        int            `json:"version"`
	Agent          string         `json:"agent,omitempty"`
	RemoteRoot     string         `json:"remoteRoot"`
	LocalRoot      string         `json:"localRoot"`
	RemoteSnapshot string         `json:"remoteSnapshotSha256"`
	PlanSHA256     string         `json:"planSha256"`
	Skipped        int            `json:"skipped,omitempty"`
	Items          []syncPlanItem `json:"items,omitempty"`
	ConnGen        string         `json:"connGen,omitempty"`
	TargetEpoch    uint64         `json:"targetEpoch,omitempty"`
}

func sortManifestEntries(es []manifestEntry) {
	sort.Slice(es, func(i, j int) bool { return es[i].Path < es[j].Path })
}

func countPlanAction(items []syncPlanItem, action string) int {
	n := 0
	for _, it := range items {
		if it.Action == action {
			n++
		}
	}
	return n
}

// digest 计算计划的规范化摘要；条目排序与字段编码确定，不受 map 迭代顺序影响。
func (p *syncPlan) digest() string {
	var b strings.Builder
	fmt.Fprintf(&b, "lykos-sync-plan-v%d\nremote=%q\nlocal=%q\nremoteSnapshot=%s\n", p.Version, p.RemoteRoot, p.LocalRoot, p.RemoteSnapshot)
	items := append([]syncPlanItem(nil), p.Items...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].Action != items[j].Action {
			return items[i].Action < items[j].Action
		}
		return items[i].Path < items[j].Path
	})
	for _, it := range items {
		fmt.Fprintf(&b, "item=%q path=%q size=%d sha256=%q mtime=%d remote=%q local=%q baseExists=%t baseSize=%d baseMtime=%d baseSha=%q\n",
			it.Action, it.Path, it.Size, strings.ToLower(it.SHA256), it.MTime, it.Remote, it.Local,
			it.BaseExists, it.BaseSize, it.BaseMTime, strings.ToLower(it.BaseSHA256))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// gateTarget 是传入 evaluateAction/enforceGateCLI 的绑定目标文本：同时包含远端根、
// 解析后的实际本地根与计划摘要，确保批准与提示均绑定本次确定性计划。
func (p *syncPlan) gateTarget() string {
	if p == nil {
		return "sync-delete"
	}
	return fmt.Sprintf("sync-delete remote=%s local=%s plan=%s delete=%d download=%d",
		displayPlanArg(p.RemoteRoot), displayPlanArg(p.LocalRoot), p.PlanSHA256, countPlanAction(p.Items, syncActionDelete), countPlanAction(p.Items, syncActionDownload))
}

// displayPlanArg 为门禁/审计的可读显示包裹路径：仅转义控制字符与双引号（防止
// 伪造提示或日志行），保留 Windows 路径中的原始反斜杠便于人工核对。
func displayPlanArg(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// syncDeletePlanDecision 为已构建的计划生成门禁决策（Tier 1 confirm，绑定计划摘要）。
// main.go / REPL 应在拨号后先 planSyncDelete，再对该决策调用既有门禁入口。
func syncDeletePlanDecision(p *syncPlan) gateDecision {
	dec := evaluateAction("sync-delete", p.gateTarget())
	if p != nil {
		dec.Rule = "sync-delete"
		dec.Reason = fmt.Sprintf("sync --delete will remove %d planned extra file(s) under local root %q after verified downloads and unchanged recheck", countPlanAction(p.Items, syncActionDelete), p.LocalRoot)
	}
	return dec
}

// canonicalRelPath 规范化并校验清单相对路径：拒绝绝对路径、盘符/冒号、UNC、空段、
// "."/".."、控制字符；返回 "/" 分隔的规范相对路径。
func canonicalRelPath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty manifest path")
	}
	for _, r := range name {
		if r == 0 || r == '\n' || r == '\r' || r == '\t' || r == 0x7f || r < 0x20 {
			return "", fmt.Errorf("manifest path contains control character: %q", name)
		}
	}
	if strings.Contains(name, ":") {
		return "", fmt.Errorf("manifest path contains drive/colon: %q", name)
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return "", fmt.Errorf("absolute manifest path not allowed: %q", name)
	}
	for strings.HasSuffix(n, "/") {
		n = strings.TrimSuffix(n, "/")
	}
	if n == "" {
		return "", fmt.Errorf("empty manifest path: %q", name)
	}
	parts := strings.Split(n, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("unsafe path segment in manifest path: %q", name)
		}
	}
	return strings.Join(parts, "/"), nil
}

// manifestEntriesFromListing 校验清单：OK、可选完整性证明（--delete 必须为 "complete"）、
// 路径归属、大小写/重复冲突、文件与目录前缀冲突；输出按路径排序的规范条目。
func manifestEntriesFromListing(lr *lsOut, requireComplete bool) ([]manifestEntry, error) {
	if lr == nil {
		return nil, errors.New("missing remote listing")
	}
	if !lr.OK {
		msg := strings.TrimSpace(lr.Error)
		if msg == "" {
			msg = "remote listing not OK"
		}
		return nil, fmt.Errorf("remote listing failed: %s", msg)
	}
	if requireComplete && lr.manifestState != "complete" {
		if lr.manifestState == "" {
			return nil, errors.New("remote node did not attest a complete recursive listing (legacy/unknown node); refusing to plan deletion")
		}
		return nil, fmt.Errorf("remote recursive listing is incomplete (state=%q); refusing to plan deletion", lr.manifestState)
	}
	byPath := map[string]manifestEntry{}
	byLower := map[string]string{}
	for _, e := range lr.Entries {
		p, err := canonicalRelPath(e.Name)
		if err != nil {
			return nil, err
		}
		if !e.Dir && e.Size < 0 {
			return nil, fmt.Errorf("negative size for manifest entry %q", p)
		}
		low := strings.ToLower(p)
		if prev, ok := byLower[low]; ok {
			return nil, fmt.Errorf("manifest path collision (case-insensitive or duplicate): %q vs %q", prev, p)
		}
		byLower[low] = p
		byPath[p] = manifestEntry{Path: p, Dir: e.Dir, Size: e.Size, MTime: e.MTime}
	}
	// 任何路径的任一祖先前缀若被声明为文件（含大小写变体），清单自相矛盾。
	for p := range byPath {
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if a, ok := byPath[anc]; ok && !a.Dir {
				return nil, fmt.Errorf("manifest conflict: %q is a file but %q requires it as a directory", anc, p)
			}
			if al, ok := byLower[strings.ToLower(anc)]; ok {
				if a, ok2 := byPath[al]; ok2 && !a.Dir {
					return nil, fmt.Errorf("manifest conflict: %q is a file but %q requires it as a directory", al, p)
				}
			}
		}
	}
	out := make([]manifestEntry, 0, len(byPath))
	for _, me := range byPath {
		out = append(out, me)
	}
	sortManifestEntries(out)
	return out, nil
}

// remoteManifestDigest 计算完整远端清单（路径/类型/大小/mtime/摘要）的摘要，用于
// 下载后复查远端是否变化。
func remoteManifestDigest(entries []manifestEntry) string {
	es := append([]manifestEntry(nil), entries...)
	sortManifestEntries(es)
	var b strings.Builder
	for _, e := range es {
		fmt.Fprintf(&b, "%q\t%t\t%d\t%d\t%q\n", e.Path, e.Dir, e.Size, e.MTime, strings.ToLower(e.SHA256))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// pathInsideRoot 报告 target 是否为 root 内的严格子路径（不等于 root 本身、不逃逸）。
func pathInsideRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == "" {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func isFilesystemRoot(p string) bool {
	vol := filepath.VolumeName(p)
	if vol != "" {
		return p == vol || p == vol+string(filepath.Separator)
	}
	return p == string(filepath.Separator)
}

func cleanRemoteRoot(root string) string {
	if root == "" {
		return ""
	}
	trimmed := strings.TrimRight(root, "\\/")
	if trimmed == "" {
		return root // "/" 或 "\\"
	}
	if len(trimmed) == 2 && trimmed[1] == ':' {
		return root // "C:\"
	}
	return trimmed
}

// resolveLocalRoot 解析并校验实际的本地根目录：--delete 时必须显式给出（省略或
// 指向当前工作目录都拒绝），必须存在、是真实目录而非符号链接/重解析点，且不得是
// 文件系统根。返回解析符号链接后的绝对路径（显示与计划绑定使用）。
func resolveLocalRoot(localDir string, requireExplicit bool) (string, error) {
	if strings.TrimSpace(localDir) == "" {
		if requireExplicit {
			return "", errors.New("explicit local root required: pass the target directory path; omitted local is never treated as the current directory for --delete")
		}
		abs, err := filepath.Abs(".")
		if err != nil {
			return "", err
		}
		return filepath.Clean(abs), nil
	}
	abs, err := filepath.Abs(localDir)
	if err != nil {
		return "", fmt.Errorf("resolve local root %q: %v", localDir, err)
	}
	abs = filepath.Clean(abs)
	fi, serr := os.Lstat(abs)
	if serr != nil {
		return "", fmt.Errorf("local root %q is not accessible: %v", abs, serr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("local root %q is a symlink/reparse point; refusing", abs)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("local root %q is not a directory", abs)
	}
	real, rerr := filepath.EvalSymlinks(abs)
	if rerr != nil {
		return "", fmt.Errorf("resolve local root %q: %v", abs, rerr)
	}
	real = filepath.Clean(real)
	if requireExplicit {
		if cwdFi, cerr := os.Stat("."); cerr == nil {
			if rfi, rserr := os.Stat(real); rserr == nil && os.SameFile(cwdFi, rfi) {
				return "", fmt.Errorf("local root %q resolves to the current directory; refusing implicit/current-directory delete target; pass a different explicit local root", real)
			}
		}
		if isFilesystemRoot(real) {
			return "", fmt.Errorf("local root %q is a filesystem root; refusing", real)
		}
	}
	return real, nil
}

// computeSyncPlan 根据已校验的远端清单与本地扫描生成确定性计划：
//   - 远端文件：本地大小+摘要一致则记录为 keep 保留项（Skipped 计数仍保留，但条目
//     不丢弃）；否则计划下载（带远端长度+摘要）；每个远端文件都必须出现在计划里；
//   - 本地文件不在远端文件集合中：计划删除（带本地长度+摘要+mtime）；
//   - 空远端清单（零文件）但本地有文件时拒绝（证据不足，绝不批量删除）；
//   - 文件/目录冲突直接拒绝。
func computeSyncPlan(agentID, remoteRoot, localRoot string, remote, local []manifestEntry) (*syncPlan, error) {
	remoteRoot = cleanRemoteRoot(remoteRoot)
	if err := checkMergedCaseFolding(remote, local); err != nil {
		return nil, err
	}
	remoteFiles := map[string]manifestEntry{}
	remoteDirs := map[string]bool{}
	for _, e := range remote {
		if e.Dir {
			remoteDirs[e.Path] = true
			continue
		}
		if strings.TrimSpace(e.SHA256) == "" {
			return nil, fmt.Errorf("remote entry %q has no sha256; refusing to plan", e.Path)
		}
		remoteFiles[e.Path] = e
	}
	localFiles := map[string]manifestEntry{}
	localDirs := map[string]bool{}
	for _, e := range local {
		if e.Dir {
			localDirs[e.Path] = true
			continue
		}
		localFiles[e.Path] = e
	}
	var keeps, downloads, deletes []syncPlanItem
	for path, re := range remoteFiles {
		lp := filepath.Join(localRoot, filepath.FromSlash(path))
		if !pathInsideRoot(localRoot, lp) {
			return nil, fmt.Errorf("remote path %q escapes local root", path)
		}
		if localDirs[path] {
			return nil, fmt.Errorf("local path %q is a directory but the remote manifest has a file there; refusing", path)
		}
		le, localExists := localFiles[path]
		if localExists && le.Size == re.Size && strings.TrimSpace(le.SHA256) != "" && strings.EqualFold(le.SHA256, re.SHA256) {
			keeps = append(keeps, syncPlanItem{
				Action: syncActionKeep, Path: path, Size: re.Size, SHA256: strings.ToLower(re.SHA256),
				MTime: re.MTime, Remote: joinRemote(remoteRoot, path), Local: lp,
			})
			continue
		}
		item := syncPlanItem{
			Action: syncActionDownload, Path: path, Size: re.Size, SHA256: strings.ToLower(re.SHA256),
			MTime: re.MTime, Remote: joinRemote(remoteRoot, path), Local: lp,
		}
		if localExists {
			if strings.TrimSpace(le.SHA256) == "" {
				return nil, fmt.Errorf("local download target %q has no sha256 baseline; refusing to plan", path)
			}
			item.BaseExists = true
			item.BaseSize = le.Size
			item.BaseMTime = le.MTime
			item.BaseSHA256 = strings.ToLower(le.SHA256)
		}
		downloads = append(downloads, item)
	}
	for path, le := range localFiles {
		if _, ok := remoteFiles[path]; ok {
			continue
		}
		if remoteDirs[path] {
			return nil, fmt.Errorf("local file %q conflicts with a remote directory; refusing", path)
		}
		lp := filepath.Join(localRoot, filepath.FromSlash(path))
		if !pathInsideRoot(localRoot, lp) {
			return nil, fmt.Errorf("local path %q escapes local root", path)
		}
		if strings.TrimSpace(le.SHA256) == "" {
			return nil, fmt.Errorf("local delete candidate %q has no sha256; refusing", path)
		}
		deletes = append(deletes, syncPlanItem{
			Action: syncActionDelete, Path: path, Size: le.Size, SHA256: strings.ToLower(le.SHA256),
			MTime: le.MTime, Local: lp,
		})
	}
	if len(remoteFiles) == 0 && len(deletes) > 0 {
		return nil, fmt.Errorf("remote manifest contains no files but local root has %d extra file(s); empty/incomplete evidence never authorizes deletion", len(deletes))
	}
	sort.Slice(keeps, func(i, j int) bool { return keeps[i].Path < keeps[j].Path })
	sort.Slice(downloads, func(i, j int) bool { return downloads[i].Path < downloads[j].Path })
	sort.Slice(deletes, func(i, j int) bool { return deletes[i].Path < deletes[j].Path })
	items := make([]syncPlanItem, 0, len(keeps)+len(downloads)+len(deletes))
	items = append(items, keeps...)
	items = append(items, downloads...)
	items = append(items, deletes...)
	p := &syncPlan{
		Version: syncPlanVersion, Agent: agentID, RemoteRoot: remoteRoot, LocalRoot: localRoot,
		RemoteSnapshot: remoteManifestDigest(remote), Skipped: len(keeps), Items: items,
	}
	p.PlanSHA256 = p.digest()
	return p, nil
}

// checkMergedCaseFolding 对远端清单与本地树的合并结果做大小写折叠检查（含隐式
// 父目录）：同一个折叠路径只要出现不同大小写拼写或文件/目录类型冲突，就拒绝生成
// 计划。这样绝不会出现“下载 README.md 同时删除 readme.md”的自相矛盾计划。
func checkMergedCaseFolding(remote, local []manifestEntry) error {
	type foldedEntry struct {
		path string
		dir  bool
	}
	union := map[string]foldedEntry{}
	add := func(e manifestEntry, source string) error {
		cp, err := canonicalRelPath(e.Path)
		if err != nil {
			return fmt.Errorf("%s manifest path %q: %w", source, e.Path, err)
		}
		if cp != e.Path {
			return fmt.Errorf("%s manifest path %q is not canonical", source, e.Path)
		}
		parts := strings.Split(cp, "/")
		for i := 1; i <= len(parts); i++ {
			isDir := i < len(parts) || e.Dir
			ap := strings.Join(parts[:i], "/")
			key := strings.ToLower(ap)
			if cur, ok := union[key]; ok {
				if cur.path != ap {
					return fmt.Errorf("case-insensitive path conflict between remote and local trees (or within one tree): %q vs %q; refusing to plan sync-delete", cur.path, ap)
				}
				if cur.dir != isDir {
					return fmt.Errorf("path type conflict at %q (file vs directory); refusing to plan sync-delete", ap)
				}
				continue
			}
			union[key] = foldedEntry{path: ap, dir: isDir}
		}
		return nil
	}
	for _, e := range remote {
		if err := add(e, "remote"); err != nil {
			return err
		}
	}
	for _, e := range local {
		if err := add(e, "local"); err != nil {
			return err
		}
	}
	return nil
}

// validateApprovedSyncPlan 在执行前校验已批准计划：根目录绑定、agent 绑定、计划
// 摘要完整（防篡改）、条目不重复且全部位于本地根内并符合路径/动作约定。
func validateApprovedSyncPlan(p *syncPlan, agentID, remoteDir, localDir string) (string, error) {
	if p == nil {
		return "", errors.New("missing approved sync plan")
	}
	if p.Version != syncPlanVersion {
		return "", fmt.Errorf("unsupported sync plan version %d", p.Version)
	}
	if p.RemoteRoot != cleanRemoteRoot(remoteDir) {
		return "", fmt.Errorf("approved plan remote root %q does not match requested remote root %q", p.RemoteRoot, cleanRemoteRoot(remoteDir))
	}
	localRoot, err := resolveLocalRoot(localDir, true)
	if err != nil {
		return "", err
	}
	if p.LocalRoot != localRoot {
		return "", fmt.Errorf("approved plan local root %q does not match resolved local root %q", p.LocalRoot, localRoot)
	}
	if p.Agent != "" && p.Agent != agentID {
		return "", fmt.Errorf("approved plan is bound to agent %q, not %q", p.Agent, agentID)
	}
	if p.PlanSHA256 == "" || p.PlanSHA256 != p.digest() {
		return "", errors.New("approved plan digest mismatch: plan was modified after approval; refusing")
	}
	seen := map[string]bool{}
	pathActions := map[string]string{}
	foldItems := make([]manifestEntry, 0, len(p.Items))
	for _, it := range p.Items {
		cp, cerr := canonicalRelPath(it.Path)
		if cerr != nil || cp != it.Path {
			return "", fmt.Errorf("approved plan item path %q is unsafe", it.Path)
		}
		if prev, ok := pathActions[it.Path]; ok && prev != it.Action {
			return "", fmt.Errorf("approved plan has conflicting actions %q and %q for path %q", prev, it.Action, it.Path)
		}
		pathActions[it.Path] = it.Action
		foldItems = append(foldItems, manifestEntry{Path: it.Path})
		key := it.Action + "|" + it.Path
		if seen[key] {
			return "", fmt.Errorf("approved plan has duplicate item %q", it.Path)
		}
		seen[key] = true
		if strings.TrimSpace(it.SHA256) == "" {
			return "", fmt.Errorf("approved plan item %q lacks sha256", it.Path)
		}
		lp := filepath.Join(p.LocalRoot, filepath.FromSlash(it.Path))
		if !pathInsideRoot(p.LocalRoot, lp) || filepath.Clean(lp) != filepath.Clean(it.Local) {
			return "", fmt.Errorf("approved plan item %q local target %q escapes local root %q", it.Path, it.Local, p.LocalRoot)
		}
		switch it.Action {
		case syncActionKeep:
			if it.Remote == "" || it.Remote != joinRemote(p.RemoteRoot, it.Path) {
				return "", fmt.Errorf("approved plan kept item %q remote target does not match remote root", it.Path)
			}
			if it.Size < 0 {
				return "", fmt.Errorf("approved plan kept item %q has negative size", it.Path)
			}
			if it.BaseExists || it.BaseSize != 0 || it.BaseMTime != 0 || it.BaseSHA256 != "" {
				return "", fmt.Errorf("approved plan kept item %q unexpectedly has a local baseline", it.Path)
			}
		case syncActionDownload:
			if it.Remote == "" || it.Remote != joinRemote(p.RemoteRoot, it.Path) {
				return "", fmt.Errorf("approved plan download item %q remote target does not match remote root", it.Path)
			}
			if it.BaseExists {
				if strings.TrimSpace(it.BaseSHA256) == "" {
					return "", fmt.Errorf("approved plan download item %q lacks local baseline sha256", it.Path)
				}
			} else if it.BaseSize != 0 || it.BaseMTime != 0 || it.BaseSHA256 != "" {
				return "", fmt.Errorf("approved plan download item %q has inconsistent local baseline", it.Path)
			}
		case syncActionDelete:
			if it.Remote != "" {
				return "", fmt.Errorf("approved plan delete item %q unexpectedly has a remote target", it.Path)
			}
			if it.BaseExists || it.BaseSize != 0 || it.BaseMTime != 0 || it.BaseSHA256 != "" {
				return "", fmt.Errorf("approved plan delete item %q unexpectedly has a local baseline", it.Path)
			}
		default:
			return "", fmt.Errorf("approved plan item %q has unsupported action %q", it.Path, it.Action)
		}
	}
	// 计划必须保留所有原本一致的文件（keep 项），Skipped 计数必须与之一致；
	// 缺少任何应存在文件时不得视为完整计划。
	if kept := countPlanAction(p.Items, syncActionKeep); p.Skipped != kept {
		return "", fmt.Errorf("approved plan skipped count %d does not match %d retained (keep) item(s); the expected-present set is incomplete", p.Skipped, kept)
	}
	if countPlanAction(p.Items, syncActionDelete) > 0 &&
		countPlanAction(p.Items, syncActionKeep)+countPlanAction(p.Items, syncActionDownload) == 0 {
		return "", errors.New("approved plan has delete items but no expected-present files; empty remote evidence never authorizes deletion")
	}
	// 再次对计划条目（含隐式父目录）做大小写折叠冲突校验，确保任何路径都不会
	// 同时作为下载与删除目标，或出现仅大小写不同的多重计划项。
	if err := checkMergedCaseFolding(foldItems, nil); err != nil {
		return "", fmt.Errorf("approved plan: %w", err)
	}
	return localRoot, nil
}
