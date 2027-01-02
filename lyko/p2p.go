package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

const (
	punchDuration = 4 * time.Second
)

var (
	activeSTUNAddr string // populated from --stun / LYKO_STUN / config / derived from hub host
	errP2PFallback = errors.New("p2p fallback to wss")
)

func relayServerAddr() string {
	return activeSTUNAddr
}

func p2pNote(err error, localCands []wa.P2PCand) string {
	if err == nil {
		return ""
	}
	for _, c := range localCands {
		if c.Kind == 2 {
			return "punch-timeout (symmetric NAT or UDP blocked)"
		}
	}
	return "no-srflx (local STUN UDP 3478 blocked)"
}

func p2pSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// p2pRes 是一次 UDP 直连/中继传输的结果。
type p2pRes struct {
	SHA256 string
	Size   int64
	Mode   string // direct | udp-relay
	Note   string
}

// p2pCommitState 描述一次 P2P 操作所处阶段，供控制端判断是否可安全回退/重放。
// 这是控制端侧的判定语义：节点通过 err（明确未提交）或 done（已提交）区分。
type p2pCommitState string

const (
	p2pStateNotStarted p2pCommitState = "not-started" // 确定未派发（尚未发出携带操作的 init/file，或本地前置检查失败）
	p2pStateFailed     p2pCommitState = "failed"      // 节点经信令明确拒绝/校验失败：未提交且该次操作已结束
	p2pStateCommitted  p2pCommitState = "committed"   // 节点已确认 done
	p2pStateUnknown    p2pCommitState = "unknown"     // 已发出 init/file 或进入写调用后结果不明，写者可能仍活跃
)

type p2pError struct {
	Op    string
	State p2pCommitState
	Mode  string
	Code  string     // 节点显式错误码（target-changed/resume-mismatch/sha-mismatch/...）
	Kind  putFailure // 失败类别；zero=failureNone 表示由 State/Code 推导
	Err   error
}

func (e *p2pError) Error() string {
	msg := "p2p " + e.Op + " " + string(e.State)
	if e.Code != "" {
		msg += " [" + e.Code + "]"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *p2pError) Unwrap() error { return e.Err }

// MayHaveCommitted 报告该失败是否可能已经提交（unknown/committed）。为 true 时
// 只允许已授权的只读核对；禁止据此重放、回退覆盖，也不能仅凭 stat 报成功
// （判定统一由 transfer.go 的 decidePut 完成）。
func (e *p2pError) MayHaveCommitted() bool {
	return e.State == p2pStateCommitted || e.State == p2pStateUnknown
}

func newP2PError(op string, state p2pCommitState, mode, code string, err error) *p2pError {
	return &p2pError{Op: op, State: state, Mode: mode, Code: code, Err: err}
}

// newP2PErrorKind 创建带显式失败类别的 p2p 错误（本地读取/压缩/协议等
// 非瞬时可回退原因必须由适配器标注，不能仅凭 not-started 就允许回退）。
func newP2PErrorKind(op string, state p2pCommitState, mode, code string, kind putFailure, err error) *p2pError {
	return &p2pError{Op: op, State: state, Mode: mode, Code: code, Kind: kind, Err: err}
}

// p2pNodeError 是节点经信令显式返回的 err（协议约定：err 表示未提交）。
type p2pNodeError struct{ msg string }

func (e *p2pNodeError) Error() string { return e.msg }

// p2pTransferError 把传输层错误归类为“节点明确失败”或“结果未知”。
func p2pTransferError(op, mode string, err error) error {
	if err == nil {
		return nil
	}
	// A stream whose worker has not exited yet is always unknown/unconfirmed,
	// even if an inner node err suggested "not committed": resources are still
	// owned by the background teardown and a retry could race the old worker.
	if pe := streamPending(err); pe != nil {
		return newP2PError(op, p2pStateUnknown, mode, "", pe)
	}
	var pe *p2pError
	if errors.As(err, &pe) {
		if pe.Mode == "" {
			pe.Mode = mode
		}
		return pe
	}
	var ne *p2pNodeError
	if errors.As(err, &ne) {
		return newP2PError(op, p2pStateFailed, mode, ne.msg, ne)
	}
	return newP2PError(op, p2pStateUnknown, mode, "", err)
}

func p2pErrorDetails(err error) (p2pCommitState, string, string) {
	var pe *p2pError
	if errors.As(err, &pe) {
		return pe.State, pe.Mode, pe.Code
	}
	return p2pStateUnknown, "", ""
}

// p2pReuseFailureRetryable 报告通道复用时传输失败后是否允许换新通道重试：
// get 是幂等读取可重试；put 可能已提交，绝不允许自动重放。
func p2pReuseFailureRetryable(op string) bool { return op != "put" }

// p2pPostInitError 为“已经发出携带操作的 init/file 之后”的失败分类：
// put 的远端写者可能已经开始且无法证明已停止，一律按结果未知处理（禁止
// 因 0 数据包、本地 Close、握手超时或建链失败而回退/重放）；get 是幂等读取，
// 保留 not-started 供上层回落 WSS 读取。
func p2pPostInitError(op, mode, code string, err error) *p2pError {
	return p2pPostInitErrorKind(op, mode, code, failureNone, err)
}

// p2pPostInitErrorKind 同上，并携带失败类别（例如取消）。
func p2pPostInitErrorKind(op, mode, code string, kind putFailure, err error) *p2pError {
	if op == "put" {
		return newP2PErrorKind(op, p2pStateUnknown, mode, code, kind, err)
	}
	return newP2PErrorKind(op, p2pStateNotStarted, mode, code, kind, err)
}

// p2pPreTransferError 标记中继建立阶段（尚未开始数据流）的错误。
type p2pPreTransferError struct {
	err  error
	kind putFailure
}

func (e *p2pPreTransferError) Error() string { return e.err.Error() }
func (e *p2pPreTransferError) Unwrap() error { return e.err }

func p2pRelayFailure(op string, err error) error {
	// 节点经信令明确拒绝（未提交且该次操作已结束）优先于建链阶段分类。
	var ne *p2pNodeError
	if errors.As(err, &ne) {
		return p2pTransferError(op, "", err)
	}
	var pre *p2pPreTransferError
	if errors.As(err, &pre) {
		if op == "put" {
			// 中继建链发生在 init（已携带 put 操作）发送之后：本地建链失败无法
			// 证明节点未开始写或旧写者已停止，按结果未知处理，禁止回退/重放。
			return newP2PError(op, p2pStateUnknown, "", "", pre.err)
		}
		return newP2PErrorKind(op, p2pStateNotStarted, "", "", pre.kind, pre.err)
	}
	return p2pTransferError(op, "", err)
}

// p2pOp 是经 UDP 通道执行的一次文件操作。
type p2pOp struct {
	guard  func() error
	op     string // get | put
	path   string // 远端路径
	offset int64
	size   int64 // get：范围长度（0=从 offset 到文件尾）
	sha    string
	gzip   bool
	// policy 是本次操作的数据路径策略（--relay/--urelay），随 op 传入 p2pRun；
	// 不再是进程级全局开关，并行任务互不污染。
	policy pathPolicy
	// budget/ctx 是本次操作共享的绝对预算与取消信号（B5 接入）。零值预算按
	// fail-closed 的 10s 有限预算处理；仅显式不限时的调用方传 unlimited。
	budget waitBudget
	ctx    context.Context
	// attempt 由 get/put 适配器创建，持有本业务尝试的连接资源释放权；nil 时
	// p2pRun 自建一个（直接调用者/测试）。
	attempt *p2pAttempt
	// 测试/实例 seam：非 nil 时用脚本化会话替代 wa.NewP2P 的握手/打洞/中继；
	// callbackP 作为 transfer 回调的 *wa.P2P 参数（不启动真实数据流时可 nil）。
	session   p2pSession
	callbackP *wa.P2P
}

// p2pSession is the narrow transport seam used by p2pRun for handshake, punch
// and UDP relay setup. Production uses realP2PSession; tests inject scripted
// sessions to deterministically cover cancellation/budget expiry during
// handshake/punch/JoinRelay without real UDP (Windows loopback candidates are
// unreliable: IP_UNICAST_IF yields e40).
type p2pSession interface {
	StartHandshake() ([]byte, error)
	HandshakeStep([]byte) ([]byte, error)
	Cands(string) []wa.P2PCand
	Punch([]wa.P2PCand, time.Duration) (*net.UDPAddr, error)
	CancelPunch()
	SetupRelay(string, []byte, byte, string) error
	UpdateRelayTicket(string) error
	JoinRelay(time.Duration) error
	Close()
}

type realP2PSession struct{ p *wa.P2P }

func (s *realP2PSession) StartHandshake() ([]byte, error)        { return s.p.StartHandshake() }
func (s *realP2PSession) HandshakeStep(d []byte) ([]byte, error) { return s.p.HandshakeStep(d) }
func (s *realP2PSession) Cands(relay string) []wa.P2PCand        { return s.p.Cands(relay) }
func (s *realP2PSession) Punch(cands []wa.P2PCand, d time.Duration) (*net.UDPAddr, error) {
	return s.p.Punch(cands, d)
}
func (s *realP2PSession) CancelPunch() { s.p.CancelPunch() }
func (s *realP2PSession) SetupRelay(addr string, room []byte, side byte, ticket string) error {
	return s.p.SetupRelay(addr, room, side, ticket)
}
func (s *realP2PSession) UpdateRelayTicket(ticket string) error { return s.p.UpdateRelayTicket(ticket) }
func (s *realP2PSession) JoinRelay(d time.Duration) error       { return s.p.JoinRelay(d) }
func (s *realP2PSession) Close()                                { s.p.Close() }

// p2pGetRangeHook 是测试注入点；生产实现调用真实 p2pGetRange。
var p2pGetRangeHook = func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	return c.p2pGetRange(agentID, remote, partPath, offset, length, gzip, timeout, prog)
}

// 记录默认函数值：编排器/分段器据此识别被测试替换的旧签名 hook；未被替换时
// 直接使用带实例 FileCommitOps 的生产实现，而不是经 hook 绕回默认参数。
var (
	defaultP2PGetRangeHook       = p2pGetRangeHook
	defaultP2PPolicyGetRangeHook = p2pPolicyGetRangeHook
)

func p2pGetRangeHookIsDefault(fn, def func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error)) bool {
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(def).Pointer()
}

// newGzipReceiveStage creates this attempt's exclusive compressed staging file
// beside the owned receive part. The random name is deliberately not the old
// predictable "<part>.gz": any pre-existing sibling with that suffix is never
// opened, truncated or removed.
func newGzipReceiveStage(fc *wa.FileCommitter, partPath string) (*wa.CommitStage, error) {
	return fc.NewScratch(filepath.Dir(partPath), "."+sanitizeTempBase(filepath.Base(partPath))+".rx-*.gz")
}

func p2pPolicyGetRangeHookIsDefault(fn, def func(c *ctl, agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error)) bool {
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(def).Pointer()
}
func (op p2pOp) msg(agentID, id, cmd, pub string) *wa.Msg {
	// 不用新加的 Gzip tag：p2p 信令需经旧版 hub 解码再编码转发，未知 tag 会被拒收。
	// State 同时承载 gzip 与仅中继提示；两者均为旧版已知字段的透明字符串值。
	// The relay-only marker is meaningful only on init, which creates the
	// session. Reused-link "file" frames keep the legacy "gz"/"" encoding so an
	// older node already holding a relay session still decodes gzip correctly.
	relayOnly := op.policy.URelayOnly && cmd == "init"
	state := wa.P2PInitState(op.gzip, relayOnly)
	return &wa.Msg{
		T: "p2p", Agent: agentID, ID: id, Cmd: cmd, Msg: op.op,
		Path: op.path, Offset: op.offset, Size: op.size, SHA256: op.sha, State: state, D: pub,
	}
}

// p2pGetFile 把远端文件（整文件，或 offset>0 续传）下载到 localPath：先写入
// 同目录唯一隔离临时文件，核对整文件长度与远端摘要（及计划期望）后再原子替换。
// 任何失败都清理临时文件并保留既有本地文件。
func (c *ctl) p2pGetFile(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, exp *fileExpectation) (p2pRes, error) {
	return c.p2pGetFilePolicy(agentID, remote, localPath, offset, gzip, timeout, prog, exp, pathPolicy{})
}

func (c *ctl) p2pGetFilePolicy(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy) (p2pRes, error) {
	return c.p2pGetFilePolicyWithOps(agentID, remote, localPath, offset, gzip, timeout, prog, exp, path, wa.FileSnapshot{}, p2pFileCommitOps())
}

// p2pGetFilePolicyWithBaseline passes the overall get operation's single
// start-of-download baseline into the P2P single-file receive.
func (c *ctl) p2pGetFilePolicyWithBaseline(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot) (p2pRes, error) {
	return c.p2pGetFilePolicyWithOps(agentID, remote, localPath, offset, gzip, timeout, prog, exp, path, baseline, p2pFileCommitOps())
}

// p2pGetFilePolicyWithOps is the single-file P2P receive. It owns one exclusive
// FileCommit stage in the target directory, hands that path to the range
// receiver (which never creates or commits the final file), validates the
// range result, then lets Commit perform ordered sync+close, actual disk
// size+sha256 verification, baseline comparison and rename-over-target.
func (c *ctl) p2pGetFilePolicyWithOps(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot, ops wa.FileCommitOps) (p2pRes, error) {
	return c.p2pGetFilePolicyWithOpsWithin(agentID, remote, localPath, offset, gzip, c.budgetFrom(timeout, true), prog, exp, path, baseline, ops)
}

func (c *ctl) p2pGetFilePolicyWithOpsWithin(agentID, remote, localPath string, offset int64, gzip bool, budget waitBudget, prog *progressPrinter, exp *fileExpectation, path pathPolicy, baseline wa.FileSnapshot, ops wa.FileCommitOps) (p2pRes, error) {
	if err := path.validate(); err != nil {
		return p2pRes{}, err
	}
	if path.RelayOnly {
		return p2pRes{}, newP2PError("get", p2pStateNotStarted, "", "relay-forbids-p2p", errors.New("--relay forbids UDP/STUN P2P paths"))
	}
	if gzip && offset != 0 {
		return p2pRes{}, newP2PErrorKind("get", p2pStateNotStarted, "", "bad-gzip-range", failureProtocol, errors.New("compressed P2P download cannot be combined with a resume offset"))
	}
	fc := wa.NewFileCommitter(ops)
	if !baseline.Known && exp != nil && exp.CheckBase {
		baseline = commitBaselineFromExpectation(exp)
	}
	stage, serr := fc.NewStageWithBaseline(localPath, baseline)
	if serr != nil {
		return p2pRes{}, fmt.Errorf("prepare local temp: %w", serr)
	}
	if offset > 0 {
		base := stage.Baseline()
		if !base.Known || !base.Exists || !base.IsRegular || base.Size < offset {
			_ = stage.Abort()
			return p2pRes{}, errors.New("local partial missing or too small")
		}
		if cerr := copyPrefixToStage(localPath, stage, offset); cerr != nil {
			_ = stage.Abort()
			return p2pRes{}, fmt.Errorf("copy local prefix: %w", cerr)
		}
		if serr := stage.Sync(); serr != nil {
			_ = stage.Abort()
			return p2pRes{}, fmt.Errorf("sync local prefix: %w", serr)
		}
	}
	if cerr := stage.Close(); cerr != nil {
		_ = stage.Abort()
		return p2pRes{}, fmt.Errorf("close temp: %w", cerr)
	}
	res, gerr := p2pGetRangeWithPolicyOpsWithin(c, agentID, remote, stage.Path(), offset, 0, gzip, budget, prog, path, ops)
	if gerr != nil {
		if pe := streamPending(gerr); pe != nil {
			// The stream teardown still owns the just-written temp; remove the
			// outer stage only after the worker exits and closes its handle.
			pe.afterCleanup(func() { _ = stage.Abort() })
		} else {
			_ = stage.Abort()
		}
		return res, gerr
	}
	abortStage := func() { _ = stage.Abort() }
	if res.Size < 0 {
		abortStage()
		return p2pRes{}, errors.New("remote reported negative transfer size")
	}
	if strings.TrimSpace(res.SHA256) == "" {
		abortStage()
		return p2pRes{}, errors.New("p2p get completed without remote sha256; refusing to replace local file")
	}
	wantSize := res.Size
	wantSHA := res.SHA256
	if exp != nil {
		if exp.Size >= 0 {
			if wantSize != exp.Size {
				abortStage()
				return p2pRes{}, fmt.Errorf("p2p get size mismatch: got %d, want %d", wantSize, exp.Size)
			}
			wantSize = exp.Size
		}
		if exp.SHA256 != "" {
			if !strings.EqualFold(exp.SHA256, res.SHA256) {
				abortStage()
				return p2pRes{}, fmt.Errorf("p2p get sha256 mismatch with approved expectation: remote=%s want=%s", res.SHA256, exp.SHA256)
			}
			wantSHA = exp.SHA256
		}
	}
	cres := stage.Commit(wa.CommitExpectation{BeforeReplace: budget.checkDownload, WantSize: wantSize, WantSHA: wantSHA})
	if cres.Outcome != wa.CommitCommitted {
		cerr := commitResultError(cres)
		if cres.Outcome == wa.CommitConflict {
			return p2pRes{}, fmt.Errorf("refusing to replace local file: %w", cerr)
		}
		return p2pRes{}, fmt.Errorf("commit local file: %w", cerr)
	}
	res.Size = cres.Size
	res.SHA256 = cres.SHA256
	return res, nil
}

// p2pGetRange 下载远端文件的 [offset, offset+length)（length=0 表示到文件尾），
// 按绝对偏移写入调用方已独占创建的暂存文件 partPath；不整文件进内存，也不提交
// 最终目标。length==0 时必须校验节点给出的整文件长度与摘要；length>0 的每个
// 分段在合并后由调用方做整文件复核。gzip 接收另建独占压缩暂存，解压写入 partPath。
func (c *ctl) p2pGetRange(agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	return c.p2pGetRangePolicy(agentID, remote, partPath, offset, length, gzip, timeout, prog, pathPolicy{})
}

func (c *ctl) p2pGetRangePolicy(agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
	return c.p2pGetRangePolicyWithOps(agentID, remote, partPath, offset, length, gzip, timeout, prog, path, p2pFileCommitOps())
}

func (c *ctl) p2pGetRangePolicyWithOps(agentID, remote, partPath string, offset, length int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy, ops wa.FileCommitOps) (p2pRes, error) {
	return c.p2pGetRangePolicyWithOpsWithin(agentID, remote, partPath, offset, length, gzip, c.budgetFrom(timeout, true), prog, path, ops)
}

func (c *ctl) p2pGetRangePolicyWithOpsWithin(agentID, remote, partPath string, offset, length int64, gzip bool, budget waitBudget, prog *progressPrinter, path pathPolicy, ops wa.FileCommitOps) (p2pRes, error) {
	if err := path.validate(); err != nil {
		return p2pRes{}, err
	}
	if path.RelayOnly {
		return p2pRes{}, newP2PError("get", p2pStateNotStarted, "", "relay-forbids-p2p", errors.New("--relay forbids UDP/STUN P2P paths"))
	}
	if gzip && (offset != 0 || length != 0) {
		return p2pRes{}, newP2PErrorKind("get", p2pStateNotStarted, "", "bad-gzip-range", failureProtocol, errors.New("gzip receive requires the whole file (offset 0, length 0)"))
	}
	if budget.expired() {
		return p2pRes{}, errTimeout
	}
	ctx := context.Background()
	a := &p2pAttempt{c: c, agentID: agentID}
	op := p2pOp{op: "get", path: remote, offset: offset, size: length, gzip: gzip, policy: path, budget: budget, ctx: ctx, attempt: a}
	fc := wa.NewFileCommitter(ops)
	return c.p2pRun(agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
		recvPath := partPath
		base := offset
		var rf *os.File
		var gzStage *wa.CommitStage
		if gzip {
			// The compressed stream goes into its own exclusive random staging
			// file; a pre-existing "<part>.gz" is never opened or truncated.
			stage, serr := newGzipReceiveStage(fc, partPath)
			if serr != nil {
				return p2pRes{}, p2pTransferError("get", mode, fmt.Errorf("create exclusive gzip staging: %w", serr))
			}
			gzStage = stage
			recvPath = stage.Path()
			rf = stage.File()
			if rf == nil {
				_ = stage.Abort()
				return p2pRes{}, p2pTransferError("get", mode, errors.New("gzip staging handle does not support positional writes"))
			}
			base = 0
		} else {
			// partPath is an existing file exclusively owned by the caller's
			// FileCommit stage; O_CREATE is deliberately absent so this path can
			// never create an unowned receive file.
			f, oerr := fc.Ops.OpenFile(partPath, os.O_RDWR, 0)
			if oerr != nil {
				return p2pRes{}, p2pTransferError("get", mode, fmt.Errorf("open owned receive part: %w", oerr))
			}
			rf = f
		}
		var syncErr, closeErr, cleanupErr error
		cleanup := func(ok bool) {
			if gzStage != nil {
				if ok {
					syncErr = gzStage.Sync()
				}
				closeErr = gzStage.Close()
				if !ok {
					cleanupErr = gzStage.Abort()
				}
			} else {
				if ok {
					syncErr = fc.Ops.Sync(rf)
				}
				closeErr = fc.Ops.Close(rf)
			}
		}
		task := &funcStreamTask{
			run: func() error {
				_, rerr := p.RecvStreamTo(rf, base, func(n int64) {
					if prog != nil {
						prog.update(n)
					}
				})
				return rerr
			},
			abort: func() {
				if p != nil {
					p.Close()
				}
			},
		}
		doneMsg, werr := a.runOwnedStream(ctx, budget, sig, task, cleanup)
		if werr != nil {
			terr := p2pTransferError("get", mode, werr)
			if streamPending(werr) == nil && cleanupErr != nil {
				return p2pRes{}, fmt.Errorf("%w; cleanup gzip staging: %v", terr, cleanupErr)
			}
			return p2pRes{}, terr
		}
		failAfter := func(err error) (p2pRes, error) {
			if gzStage != nil {
				if aerr := gzStage.Abort(); aerr != nil {
					return p2pRes{}, fmt.Errorf("%w; cleanup gzip staging: %v", err, aerr)
				}
			}
			return p2pRes{}, err
		}
		if syncErr != nil {
			return failAfter(p2pTransferError("get", mode, fmt.Errorf("sync local file: %w", syncErr)))
		}
		if closeErr != nil {
			return failAfter(p2pTransferError("get", mode, fmt.Errorf("close local file: %w", closeErr)))
		}
		if doneMsg == nil {
			return failAfter(newP2PError("get", p2pStateUnknown, mode, "", errors.New("missing done")))
		}
		if doneMsg.Size < 0 {
			return failAfter(newP2PError("get", p2pStateUnknown, mode, "", errors.New("negative transfer size")))
		}
		if length > 0 && doneMsg.Size != length {
			return failAfter(newP2PError("get", p2pStateUnknown, mode, "", fmt.Errorf("range size mismatch: got %d, want %d", doneMsg.Size, length)))
		}
		if gzip {
			if _, derr := gunzipStageTo(fc, recvPath, partPath); derr != nil {
				return failAfter(p2pTransferError("get", mode, fmt.Errorf("gunzip: %w", derr)))
			}
			if aerr := gzStage.Abort(); aerr != nil {
				return p2pRes{}, p2pTransferError("get", mode, fmt.Errorf("cleanup gzip receive staging: %w", aerr))
			}
			gzStage = nil // staging consumed; failAfter must not touch it again
		}
		if length == 0 {
			// 到文件尾（含 gzip 解压后）：节点必须给出整文件摘要，缺证据拒绝成功。
			if strings.TrimSpace(doneMsg.SHA256) == "" {
				return failAfter(newP2PError("get", p2pStateUnknown, mode, "", errors.New("missing whole-file sha256")))
			}
			// done.Size is the uncompressed full-file length; for non-gzip resume
			// the local part also holds offset bytes of prefix.
			wantSize := offset + doneMsg.Size
			size, sha, verr := fc.Verify(partPath, wantSize, doneMsg.SHA256)
			if verr != nil {
				return failAfter(newP2PError("get", p2pStateUnknown, mode, "", fmt.Errorf("verify downloaded file: %w", verr)))
			}
			return p2pRes{SHA256: strings.ToLower(sha), Size: size, Mode: mode}, nil
		}
		return p2pRes{SHA256: strings.ToLower(doneMsg.SHA256), Size: doneMsg.Size, Mode: mode}, nil
	})
}

// p2pPutRunHook 是测试注入点；生产实现调用 c.p2pRun。
var p2pPutRunHook = func(c *ctl, agentID string, op p2pOp, transfer func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error)) (p2pRes, error) {
	return c.p2pRun(agentID, op, transfer)
}

// p2pPutFile 上传本地文件到远端（offset>0 续传、gzip 压缩），由节点落 .part、
// 校验整文件长度+摘要并原子替换后才回 done。返回错误带有阶段语义：
//   - 本地读取/压缩/协议前置检查失败：not-started 且带本地/协议 Kind（绝不回退）；
//   - 节点显式 err：failed（明确未提交且写者已停止）；
//   - 已发送携带 put 的 init/file 后无肯定回执或写者状态不明：unknown（禁止回放）。
func (c *ctl) p2pPutFile(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter) (p2pRes, error) {
	return c.p2pPutFilePolicy(agentID, remote, localPath, offset, gzip, timeout, prog, pathPolicy{})
}

func (c *ctl) p2pPutFilePolicy(agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
	return c.p2pPutFilePolicyWithin(context.Background(), c.budgetFrom(timeout, true), agentID, remote, localPath, offset, gzip, timeout, prog, path)
}

// p2pPutFilePolicyWithin is the production P2P put attempt with the caller's
// exact shared budget and cancellation context (B5). It still performs exactly
// one business attempt (init or pooled file op) and returns facts-only errors.
func (c *ctl) p2pPutFilePolicyWithin(ctx context.Context, budget waitBudget, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy) (p2pRes, error) {
	return c.p2pPutBound(ctx, budget, agentID, remote, localPath, offset, gzip, timeout, prog, path, nil, nil)
}

func (c *ctl) p2pPutBound(ctx context.Context, budget waitBudget, agentID, remote, localPath string, offset int64, gzip bool, timeout time.Duration, prog *progressPrinter, path pathPolicy, plan *putPlan, guard func() error) (p2pRes, error) {
	if err := path.validate(); err != nil {
		return p2pRes{}, err
	}
	if path.RelayOnly {
		return p2pRes{}, newP2PError("put", p2pStateNotStarted, "", "relay-forbids-p2p", errors.New("--relay forbids UDP/STUN P2P paths"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if cerr := ctx.Err(); cerr != nil {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "cancelled", failureCancel, fmt.Errorf("p2p put not started: %w", cerr))
	}
	// One absolute budget bounds local prechecks, control writes, handshake and
	// the data/done wait for this attempt. Expired budget = no new request.
	if !budget.valid() || budget.expired() {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "budget-expired", failureNetwork, errors.New("p2p put not started: wait budget is invalid or expired"))
	}
	li, err := os.Stat(localPath)
	if err != nil || li.IsDir() {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "local-read", failureLocal, errors.New("read local: not a regular file"))
	}
	fullSHA, err := sha256File(localPath)
	if err != nil {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "local-read", failureLocal, err)
	}
	if plan != nil && (li.Size() != plan.sourceSize || !strings.EqualFold(fullSHA, plan.sourceSHA)) {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "source-changed", failureLocal, errors.New("source changed since upload was planned"))
	}
	if offset < 0 || offset > li.Size() {
		return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "bad-offset", failureProtocol, fmt.Errorf("resume offset %d out of range for %d-byte file", offset, li.Size()))
	}
	sendPath, sendStart, sendLen := localPath, offset, li.Size()-offset
	if gzip {
		if offset != 0 {
			return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "bad-gzip-resume", failureProtocol, errors.New("compress cannot combine with resume"))
		}
		// 本次操作独占的临时文件（O_EXCL，随机名，绝不使用固定 <源>.tx.gz）。
		// 压缩失败只清理本次创建的文件；源文件与相邻同名文件保持不变。
		tmp, tmpSize, gerr := gzipToExclusiveTemp(localPath)
		if gerr != nil {
			return p2pRes{}, newP2PErrorKind("put", p2pStateNotStarted, "", "local-compress", failureLocal, gerr)
		}
		sendPath, sendStart, sendLen = tmp, 0, tmpSize
	}
	// The compressed temp is owned by this attempt. Until the stream worker
	// takes ownership it is removed on every return path; once the owned stream
	// starts, its cleanup (after worker exit) removes it exactly once.
	cleanupOwned := false
	if gzip {
		tmp := sendPath
		defer func() {
			if !cleanupOwned {
				_ = os.Remove(tmp)
			}
		}()
	}
	a := &p2pAttempt{c: c, agentID: agentID}
	op := p2pOp{op: "put", guard: guard, path: remote, offset: offset, sha: fullSHA, gzip: gzip, policy: path, budget: budget, ctx: ctx, attempt: a}
	return p2pPutRunHook(c, agentID, op, func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error) {
		f, oerr := os.Open(sendPath)
		if oerr != nil {
			// init/file 已经发出：本地打开待发送文件失败不能证明远端写者未开始。
			return p2pRes{}, newP2PErrorKind("put", p2pStateUnknown, mode, "local-read", failureLocal, oerr)
		}
		var closeErr error
		cleanupOwned = true
		cleanup := func(ok bool) {
			closeErr = f.Close()
			if gzip {
				// ownership of the gzip staging temp moves with the stream worker.
				_ = os.Remove(sendPath)
			}
		}
		task := &funcStreamTask{
			run: func() error {
				return p.SendFileRange(f, sendStart, sendLen, func(n int64) {
					if prog != nil {
						prog.update(n)
					}
				})
			},
			abort: func() {
				if p != nil {
					p.Close()
				}
			},
		}
		doneMsg, werr := a.runOwnedStream(ctx, budget, sig, task, cleanup)
		if werr != nil {
			return p2pRes{}, p2pTransferError("put", mode, werr)
		}
		if closeErr != nil {
			return p2pRes{}, newP2PError("put", p2pStateUnknown, mode, "", fmt.Errorf("close local file: %w", closeErr))
		}
		if doneMsg == nil {
			return p2pRes{}, newP2PError("put", p2pStateUnknown, mode, "", errors.New("missing done"))
		}
		if strings.TrimSpace(doneMsg.SHA256) == "" || doneMsg.Size != li.Size() || !strings.EqualFold(doneMsg.SHA256, fullSHA) {
			return p2pRes{}, newP2PError("put", p2pStateUnknown, mode, "", fmt.Errorf("done verification failed: size=%d want=%d sha=%q want=%s", doneMsg.Size, li.Size(), doneMsg.SHA256, fullSHA))
		}
		return p2pRes{SHA256: fullSHA, Size: li.Size(), Mode: mode}, nil
	})
}

// p2pRun 为一次 P2P 业务尝试建立/租用通道并执行一次数据阶段。
// 连接资源（订阅/通道/池租约）由 op.attempt 唯一持有：失败/取消时先停止 worker
// 并等待其退出，再释放/归还；到期仍未收尾则所有权移交后台 teardown，禁止在旧
// worker 退出前归还连接或启动新的业务尝试。
// 复用受 pool.reuseEnabled 门控（默认关闭：file 无回执序号，无法证明跨操作隔离）。
func (c *ctl) p2pRun(agentID string, op p2pOp, transfer func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error)) (p2pRes, error) {
	if err := op.policy.validate(); err != nil {
		return p2pRes{}, err
	}
	if !op.policy.p2pAllowed() {
		return p2pRes{}, newP2PError(op.op, p2pStateNotStarted, "", "relay-forbids-p2p", errors.New("--relay forbids UDP/STUN P2P paths"))
	}
	budget := op.budget
	if !budget.valid() {
		budget = c.deadlineBudget(defaultWriteTimeout)
	}
	ctx := op.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	sendCtrl := func(m *wa.Msg) (writeDelivery, error) {
		if m.Cmd == "init" || m.Cmd == "file" {
			return c.writeGuarded(ctx, budget, m, op.guard)
		}
		return c.sendTracked(ctx, budget, m)
	}
	attempt := op.attempt
	if attempt == nil {
		attempt = &p2pAttempt{c: c, agentID: agentID}
	}
	healthy := false
	// Connection resources are released exactly once after the stream worker has
	// exited (runOwnedStream waits/cleans) or immediately when no stream started.
	// If a stream teardown was handed off, that background owner releases them.
	defer func() {
		if !attempt.handedOffToStream() {
			attempt.releaseOnce(healthy)
		}
	}()
	// M1: fail closed before any new transport work when the operation is already
	// expired/cancelled: no handshake, no data I/O, no WSS fallback for put.
	if ctx.Err() != nil {
		return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "cancelled", failureCancel, fmt.Errorf("p2p operation cancelled before dispatch: %w", ctx.Err()))
	}
	if budget.kind == budgetDeadline && budget.expired() {
		return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "budget-expired", failureNetwork, errors.New("p2p operation budget expired before dispatch"))
	}

	pool := c.getPool()
	// Pool reuse is gated by the per-instance isolation policy. Default false:
	// Cmd:"file" carries no receipt sequence and late done/err cannot be excluded,
	// so production never leases an old link (performance loss left for N1.5).
	if pool.reuseEnabled && !op.policy.RelayOnly {
		gen := c.currentGeneration()
		if since, ok := c.agentSince(agentID); ok {
			if lease := pool.leaseFor(agentID, op.policy, gen, since); lease != nil {
				l := lease.link
				attempt.bindRelease(func(healthy bool) { lease.release(healthy) })
				if d, serr := sendCtrl(op.msg(agentID, l.id, "file", "")); serr != nil {
					if d == writeNotSent {
						kind := failureNetwork
						if putWaitCancelled(ctx, serr) {
							kind = failureCancel
						}
						return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "send-file-not-sent", kind, fmt.Errorf("send file op: %w", serr))
					}
					return p2pRes{}, newP2PError(op.op, p2pStateUnknown, l.mode, "", fmt.Errorf("send file op: %w", serr))
				}
				res, rerr := transfer(l.p, l.ch, l.mode)
				if rerr != nil {
					// Never retry a reused link (no per-op receipt sequence); the
					// attempt owner drops/quarantines it after the worker exits.
					return p2pRes{}, p2pTransferError(op.op, l.mode, rerr)
				}
				healthy = true
				res.Mode = l.mode
				res.Note = "reused-channel"
				return res, nil
			}
		}
	}
	if op.policy.URelayOnly {
		if perr := c.probeURelayNode(ctx, budget, agentID, op.guard); perr != nil {
			// Unknown probe failures stay non-retryable. In particular a guard
			// error (approval/target invalidation) must never look like a
			// transient network fault that allows changing paths.
			code, kind := "urelay-probe", failureProtocol
			switch {
			case errors.Is(perr, errURelayCapability):
				code, kind = "urelay-unsupported", failureProtocol
			case putWaitCancelled(ctx, perr):
				code, kind = "cancelled", failureCancel
			case errors.Is(perr, errTimeout):
				// Nothing operation-bearing was dispatched: a plain probe
				// timeout is a transient network failure and keeps the
				// documented WSS fallback (when budget/approval still allow).
				code, kind = "urelay-probe-timeout", failureNetwork
			case errors.Is(perr, errConnClosed):
				code = "connection-closed"
			default:
				var re *urelayProbeRouteError
				if errors.As(perr, &re) {
					kind = classifyWSSErrText(re.msg)
					if kind != failureNetwork {
						kind = failureProtocol
					}
					code = "urelay-probe-route"
				}
			}
			return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", code, kind, perr)
		}
	}

	var (
		p    *wa.P2P
		sess p2pSession
	)
	if op.session != nil {
		sess = op.session
		p = op.callbackP
	} else {
		// Relay-only never asks STUN for a mapped address or an egress interface.
		// A fresh socket still has to exist to carry UDP relay packets.
		var pp *wa.P2P
		var err error
		if op.policy.URelayOnly {
			pp, err = wa.NewP2PRelayOnly(true)
		} else {
			pp, err = wa.NewP2P(true, relayServerAddr())
		}
		if err != nil {
			return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "socket-init", failureLocal, errors.New("p2p-socket-init-fail"))
		}
		p = pp
		sess = &realP2PSession{p: pp}
	}
	// Preliminary cleanup before a subscription exists: only the transport socket.
	attempt.bindRelease(func(healthy bool) {
		sess.Close()
	})
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	id := c.nextRequestID("pp") + hex.EncodeToString(rnd[:])
	// 先订阅再发 init，避免 agent 秒回 ack/cand 时因未订阅而被路由层丢弃（导致误报 e40）
	m1, herr := sess.StartHandshake()
	if herr != nil {
		return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "handshake", failureProtocol, errors.New("p2p-handshake-init"))
	}
	inbox, subErr := c.openStream(id, agentID, "p2p")
	if subErr != nil {
		return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "subscription", failureLocal, subErr)
	}
	sigCh := inbox.frames
	mode := ""
	attempt.bindRelease(func(healthy bool) {
		if healthy {
			gen := c.currentGeneration()
			link := &fastLink{p: p, agentID: agentID, id: id, ch: sigCh, inbox: inbox, mode: mode, gen: gen, reusable: false}
			if since, ok := c.agentSince(agentID); ok {
				link.agentSince = since
			}
			// Adoption transfers subscription ownership into the pool. With
			// reuse disabled (production default) adopt closes the link at once.
			if !pool.adopt(link) {
				link.close(c)
			}
			return
		}
		inbox.release()
		_, _ = c.writeTracked(c.deadlineBudget(2*time.Second), &wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "stop"})
		if p != nil {
			p.Close()
		} else {
			sess.Close()
		}
	})
	if d, serr := sendCtrl(op.msg(agentID, id, "init", string(m1))); serr != nil {
		if d == writeNotSent {
			kind := failureNetwork
			if putWaitCancelled(ctx, serr) {
				kind = failureCancel
			}
			return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "send-init-not-sent", kind, fmt.Errorf("send p2p init: %w", serr))
		}
		// 本地写调用失败不能证明 init 未写出；put 按结果未知处理，禁止回退/重放。
		return p2pRes{}, p2pPostInitError(op.op, "", "send-init", fmt.Errorf("send p2p init: %w", serr))
	}

	deadline := c.clock().Now().Add(12 * time.Second)
	if budget.kind == budgetDeadline && budget.deadline.Before(deadline) {
		deadline = budget.deadline
	}
	var agentCands []wa.P2PCand
	var localCands []wa.P2PCand
	derived, sentCands := false, false
	relayOnly := op.policy.URelayOnly
	// Relay-only waits for the identity handshake confirmation and nothing else:
	// it neither collects local candidates nor waits for the peer's candidate list.
	for !derived || (!relayOnly && !sentCands) {
		wait := deadline.Sub(c.clock().Now())
		if wait <= 0 {
			kind := failureNetwork
			code := "handshake-timeout"
			if putWaitCancelled(ctx, ctx.Err()) {
				kind, code = failureCancel, "cancelled"
			}
			return p2pRes{}, p2pPostInitErrorKind(op.op, "", code, kind, errP2PFallback)
		}
		timer := c.clock().After(wait)
		timerCh := timer.C()
		select {
		case m := <-sigCh:
			timer.Stop()
			switch m.Cmd {
			case "ack":
				if derived {
					break // 重复 ack：握手已完成，忽略
				}
				m3, e := sess.HandshakeStep([]byte(m.D))
				if e != nil {
					return p2pRes{}, p2pPostInitError(op.op, "", "handshake-ack", errP2PFallback)
				}
				derived = true
				if _, serr := sendCtrl(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "confirm", D: string(m3)}); serr != nil {
					return p2pRes{}, p2pPostInitError(op.op, "", "send-confirm", fmt.Errorf("send p2p confirm: %w", serr))
				}
			case "cand":
				if !relayOnly {
					agentCands = wa.DecodeCands([]byte(m.D))
				}
			case "err":
				// 节点经信令明确拒绝：未提交且该次操作已结束。
				return p2pRes{}, newP2PError(op.op, p2pStateFailed, "", m.Msg, errors.New(m.Msg))
			}
			if m.T == "err" {
				// hub 路由层拒绝不是节点回执。仅当尚未发送 confirm/cand 时，该拒绝
				// 只能对应 init（操作未送达）；否则 init 可能已送达，put 按未知处理。
				if derived || sentCands || m.State == localOverflow {
					return p2pRes{}, p2pPostInitError(op.op, "", "hub-route", errors.New(m.Msg))
				}
				return p2pRes{}, newP2PErrorKind(op.op, p2pStateNotStarted, "", "hub-route", classifyWSSErrText(m.Msg), errors.New(m.Msg))
			}
			if derived && !sentCands && len(agentCands) > 0 {
				localCands = sess.Cands(relayServerAddr())
				if _, serr := sendCtrl(&wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "cand", D: string(wa.EncodeCands(localCands))}); serr != nil {
					return p2pRes{}, p2pPostInitError(op.op, "", "send-cand", fmt.Errorf("send p2p cand: %w", serr))
				}
				sentCands = true
			}
		case <-c.doneCh:
			timer.Stop()
			return p2pRes{}, p2pPostInitError(op.op, "", "connection-closed", errors.New("connection closed"))
		case <-ctx.Done():
			timer.Stop()
			return p2pRes{}, p2pPostInitErrorKind(op.op, "", "cancelled", failureCancel, fmt.Errorf("p2p cancelled: %w", ctx.Err()))
		case <-timerCh:
			kind := failureNetwork
			if putWaitCancelled(ctx, ctx.Err()) {
				kind = failureCancel
			}
			return p2pRes{}, p2pPostInitErrorKind(op.op, "", "handshake-timeout", kind, errP2PFallback)
		}
	}

	finish := func(res p2pRes, note string) (p2pRes, error) {
		res.Note = note
		healthy = true
		mode = res.Mode
		return res, nil
	}
	// M1 gate before every transfer: budget/cancel that expired during handshake,
	// punch or JoinRelay must not start data I/O (and put must not fall back).
	checkBeforeTransfer := func(modeName string) error {
		if ctx.Err() != nil {
			return p2pPostInitErrorKind(op.op, modeName, "cancelled", failureCancel, fmt.Errorf("p2p cancelled before data transfer: %w", ctx.Err()))
		}
		if budget.kind == budgetDeadline && budget.expired() {
			return p2pPostInitErrorKind(op.op, modeName, "budget-expired", failureNetwork, errP2PFallback)
		}
		return nil
	}

	if op.policy.URelayOnly {
		if err := checkBeforeTransfer("udp-relay"); err != nil {
			return p2pRes{}, err
		}
		res, rerr := c.p2pSwitchRelay(sess, p, agentID, id, op, sigCh, transfer)
		if rerr != nil {
			return p2pRes{}, p2pRelayFailure(op.op, rerr)
		}
		return finish(res, "")
	}

	punchRes := make(chan error, 1)
	go func() {
		_, e := sess.Punch(agentCands, punchDuration)
		punchRes <- e
	}()
	budgetCh, stopBudget := budget.after()
	defer stopBudget()
	for {
		select {
		case e := <-punchRes:
			if e != nil {
				if err := checkBeforeTransfer("udp-relay"); err != nil {
					return p2pRes{}, err
				}
				res, rerr := c.p2pSwitchRelay(sess, p, agentID, id, op, sigCh, transfer)
				if rerr != nil {
					return p2pRes{}, p2pRelayFailure(op.op, rerr)
				}
				return finish(res, p2pNote(e, localCands))
			}
			if err := checkBeforeTransfer("direct"); err != nil {
				sess.CancelPunch()
				return p2pRes{}, err
			}
			res, rerr := transfer(p, sigCh, "direct")
			if rerr != nil {
				return p2pRes{}, p2pTransferError(op.op, "direct", rerr)
			}
			return finish(res, "")
		case <-budgetCh:
			sess.CancelPunch()
			return p2pRes{}, p2pPostInitErrorKind(op.op, "", "budget-expired", failureNetwork, errP2PFallback)
		case m := <-sigCh:
			if m.Cmd == "punch_fail" {
				sess.CancelPunch()
				<-punchRes
				if err := checkBeforeTransfer("udp-relay"); err != nil {
					return p2pRes{}, err
				}
				res, rerr := c.p2pSwitchRelay(sess, p, agentID, id, op, sigCh, transfer)
				if rerr != nil {
					return p2pRes{}, p2pRelayFailure(op.op, rerr)
				}
				return finish(res, "agent-punch-fail")
			}
			if m.Cmd == "err" {
				sess.CancelPunch()
				// 节点明确拒绝：未提交且该次操作已结束。
				return p2pRes{}, newP2PError(op.op, p2pStateFailed, "", m.Msg, errors.New(m.Msg))
			}
			if m.T == "err" {
				sess.CancelPunch()
				// hub 路由错误：init 可能已送达，put 的写者状态无法证明，按未知处理。
				return p2pRes{}, p2pPostInitError(op.op, "", "hub-route", errors.New(m.Msg))
			}
		case <-c.doneCh:
			sess.CancelPunch()
			return p2pRes{}, p2pPostInitError(op.op, "", "connection-closed", errors.New("connection closed"))
		case <-ctx.Done():
			sess.CancelPunch()
			return p2pRes{}, p2pPostInitErrorKind(op.op, "", "cancelled", failureCancel, fmt.Errorf("p2p cancelled: %w", ctx.Err()))
		}
	}
}

// waitRelayTicket 向 hub 申请当前房间的短期 UDP 中继票据，并等待 hub 经 p2p 信令回复。
func (c *ctl) waitRelayTicket(ctx context.Context, budget waitBudget, agentID, id, room, relayAddr string, sig <-chan wa.Msg) (string, error) {
	if _, err := c.sendTracked(ctx, budget, &wa.Msg{T: "p2p", Agent: agentID, ID: id, Cmd: "relay", D: room, E: relayAddr}); err != nil {
		return "", err
	}
	wait := 5 * time.Second
	if budget.kind == budgetDeadline {
		if rem := budget.remaining(); rem < wait {
			wait = rem
		}
	}
	if wait <= 0 {
		return "", errTimeout
	}
	timer := c.clock().After(wait)
	defer timer.Stop()
	timerCh := timer.C()
	for {
		select {
		case m, ok := <-sig:
			if !ok {
				return "", errors.New("connection closed")
			}
			if m.T == "err" {
				// hub 路由层错误：不是节点对本次操作的明确回执。
				return "", errors.New(m.Msg)
			}
			if m.T == "p2p" && m.Cmd == "err" {
				// 节点经信令明确拒绝本次操作（未提交且已停止）。
				return "", &p2pNodeError{msg: m.Msg}
			}
			if m.T == "p2p" && m.Cmd == "relay_ticket" {
				if len(m.D) != wa.RelayTicketSize {
					return "", errors.New("relay-ticket-invalid")
				}
				return m.D, nil
			}
		case <-ctx.Done():
			return "", ctx.Err()
		case <-c.doneCh:
			return "", errors.New("connection closed")
		case <-timerCh:
			return "", errors.New("relay-ticket-timeout")
		}
	}
}

func (c *ctl) p2pSwitchRelay(sess p2pSession, p *wa.P2P, agentID, id string, op p2pOp, sig <-chan wa.Msg, transfer func(p *wa.P2P, sig <-chan wa.Msg, mode string) (p2pRes, error)) (p2pRes, error) {
	room := make([]byte, 16)
	_, _ = rand.Read(room)
	relayAddr := relayServerAddr()
	sess.CancelPunch()

	ctx := op.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	budget := op.budget
	if !budget.valid() {
		budget = c.deadlineBudget(defaultWriteTimeout)
	}
	setup := false
	var lastErr error = errors.New("relay-join-timeout")
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return p2pRes{}, newP2PErrorKind(op.op, p2pStateUnknown, "udp-relay", "cancelled", failureCancel, ctx.Err())
		}
		if budget.kind == budgetDeadline && budget.expired() {
			return p2pRes{}, newP2PErrorKind(op.op, p2pStateUnknown, "udp-relay", "budget-expired", failureNetwork, errTimeout)
		}
		ticket, err := c.waitRelayTicket(ctx, budget, agentID, id, string(room), relayAddr, sig)
		if err != nil {
			return p2pRes{}, &p2pPreTransferError{err: err}
		}
		if !setup {
			if err := sess.SetupRelay(relayAddr, room, 1, ticket); err != nil {
				return p2pRes{}, &p2pPreTransferError{err: fmt.Errorf("relay-setup: %v", err)}
			}
			setup = true
		} else if err := sess.UpdateRelayTicket(ticket); err != nil {
			return p2pRes{}, &p2pPreTransferError{err: fmt.Errorf("relay-ticket: %v", err)}
		}
		wait := 5 * time.Second
		if budget.kind == budgetDeadline {
			wait = min(wait, budget.remaining())
			if wait <= 0 {
				return p2pRes{}, p2pPostInitErrorKind(op.op, "udp-relay", "budget-expired", failureNetwork, errTimeout)
			}
		}
		if err := sess.JoinRelay(wait); err == nil {
			// M1: JoinRelay may outlive the operation budget/ctx; re-check before
			// any data I/O. init already carried the op, so put must stay unknown.
			if cerr := ctx.Err(); cerr != nil {
				return p2pRes{}, newP2PErrorKind(op.op, p2pStateUnknown, "udp-relay", "cancelled", failureCancel, fmt.Errorf("p2p cancelled after JoinRelay: %w", cerr))
			}
			if budget.kind == budgetDeadline && budget.expired() {
				return p2pRes{}, newP2PErrorKind(op.op, p2pStateUnknown, "udp-relay", "budget-expired", failureNetwork, errTimeout)
			}
			return transfer(p, sig, "udp-relay")
		} else if !wa.IsP2PTimeout(err) {
			return p2pRes{}, &p2pPreTransferError{err: err, kind: failureProtocol}
		}
		lastErr = errors.New("relay-join-timeout")
	}
	return p2pRes{}, &p2pPreTransferError{err: lastErr, kind: failureNetwork}
}

// waitStreamDone 并发执行数据流并等待 agent 的 done/err 信令（两者先后到达都处理，不丢 done）。
// 兼容包装：不限时、无取消；新调用方应使用 waitStreamDoneWithin 绑定操作预算/取消。
func (c *ctl) waitStreamDone(p *wa.P2P, sig <-chan wa.Msg, streamFn func() error) (*wa.Msg, error) {
	return c.waitStreamDoneWithin(context.Background(), newUnlimitedBudget(), p, sig, streamFn)
}
