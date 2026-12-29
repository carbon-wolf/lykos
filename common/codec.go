package common

import (
	"encoding/binary"
	"errors"
)

// 紧凑二进制编码：字段用 1 字节序号（tag）+ 值表示，零值字段省略。
// 字符串/字节：tag + uvarint 长度 + 内容；整数：tag + zigzag varint；bool：仅 tag。
// 没有字段名、没有 JSON 标签，类型名字符串也不进二进制。

var errCodec = errors.New("codec: bad frame")

type wbuf struct{ b []byte }

func (w *wbuf) uvar(v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	w.b = append(w.b, tmp[:n]...)
}

func (w *wbuf) str(tag byte, s string) {
	if s == "" {
		return
	}
	w.b = append(w.b, tag)
	w.uvar(uint64(len(s)))
	w.b = append(w.b, s...)
}

func (w *wbuf) num(tag byte, v int64) {
	if v == 0 {
		return
	}
	w.b = append(w.b, tag)
	w.uvar(uint64(v<<1) ^ uint64(v>>63))
}

func (w *wbuf) flag(tag byte, v bool) {
	if !v {
		return
	}
	w.b = append(w.b, tag)
}

func (w *wbuf) blob(tag byte, p []byte) {
	if len(p) == 0 {
		return
	}
	w.b = append(w.b, tag)
	w.uvar(uint64(len(p)))
	w.b = append(w.b, p...)
}

// elem 追加一个"长度前缀 + 内容"的子结构。
func (w *wbuf) elem(p []byte) {
	w.uvar(uint64(len(p)))
	w.b = append(w.b, p...)
}

type rbuf struct {
	b []byte
	i int
}

func (r *rbuf) byte() (byte, error) {
	if r.i >= len(r.b) {
		return 0, errCodec
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

func (r *rbuf) uvar() (uint64, error) {
	v, n := binary.Uvarint(r.b[r.i:])
	if n <= 0 {
		return 0, errCodec
	}
	r.i += n
	return v, nil
}

func (r *rbuf) bytes() ([]byte, error) {
	n, err := r.uvar()
	if err != nil {
		return nil, err
	}
	if n > uint64(len(r.b)-r.i) {
		return nil, errCodec
	}
	s := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return s, nil
}

func (r *rbuf) str() (string, error) {
	b, err := r.bytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *rbuf) num() (int64, error) {
	u, err := r.uvar()
	if err != nil {
		return 0, err
	}
	return int64(u>>1) ^ -int64(u&1), nil
}

// Msg 字段序号
const (
	mT byte = iota + 1
	mAgent
	mID
	mCmd
	mPath
	mD
	mE
	mMsg
	mHost
	mUser
	mArch
	mVer
	mState
	mJob
	mJobs
	mEntries
	mSize
	mOffset
	mRate
	mCode
	mModTime
	mTotOut
	mTotErr
	mOK
	mDir
	mResume
	mRecursive
	mHash
	mSHA256
	mIntegrity
	mAdminGroup
	mElevType
	mList
	mGzip
)

// AgentInfo 字段序号
const (
	aID byte = iota + 1
	aHost
	aUser
	aArch
	aVer
	aElevated
	aIntegrity
	aAdminGroup
	aElevationType
	aSince
)

// JobInfo 字段序号
const (
	jJob byte = iota + 1
	jCmd
	jState
	jExit
	jStarted
	jElapsed
	jOutBytes
	jErrBytes
)

// Entry 字段序号
const (
	eName byte = iota + 1
	eDir
	eSize
	eMTime
)

func encodeAgentInfo(w *wbuf, a *AgentInfo) {
	w.str(aID, a.ID)
	w.str(aHost, a.Host)
	w.str(aUser, a.User)
	w.str(aArch, a.Arch)
	w.str(aVer, a.Ver)
	w.flag(aElevated, a.Elevated)
	w.str(aIntegrity, a.Integrity)
	w.flag(aAdminGroup, a.AdminGroup)
	w.str(aElevationType, a.ElevationType)
	w.num(aSince, a.Since)
}

func decodeAgentInfo(b []byte) (AgentInfo, error) {
	var out AgentInfo
	r := &rbuf{b: b}
	for r.i < len(b) {
		tag, err := r.byte()
		if err != nil {
			return out, err
		}
		switch tag {
		case aID:
			out.ID, err = r.str()
		case aHost:
			out.Host, err = r.str()
		case aUser:
			out.User, err = r.str()
		case aArch:
			out.Arch, err = r.str()
		case aVer:
			out.Ver, err = r.str()
		case aElevated:
			out.Elevated = true
		case aIntegrity:
			out.Integrity, err = r.str()
		case aAdminGroup:
			out.AdminGroup = true
		case aElevationType:
			out.ElevationType, err = r.str()
		case aSince:
			out.Since, err = r.num()
		default:
			return out, errCodec
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func encodeJobInfo(w *wbuf, j *JobInfo) {
	w.str(jJob, j.Job)
	w.str(jCmd, j.Cmd)
	w.str(jState, j.State)
	w.num(jExit, int64(j.Exit))
	w.num(jStarted, j.Started)
	w.num(jElapsed, j.ElapsedMs)
	w.num(jOutBytes, j.OutBytes)
	w.num(jErrBytes, j.ErrBytes)
}

func decodeJobInfo(b []byte) (JobInfo, error) {
	var out JobInfo
	r := &rbuf{b: b}
	for r.i < len(b) {
		tag, err := r.byte()
		if err != nil {
			return out, err
		}
		switch tag {
		case jJob:
			out.Job, err = r.str()
		case jCmd:
			out.Cmd, err = r.str()
		case jState:
			out.State, err = r.str()
		case jExit:
			var v int64
			v, err = r.num()
			out.Exit = int(v)
		case jStarted:
			out.Started, err = r.num()
		case jElapsed:
			out.ElapsedMs, err = r.num()
		case jOutBytes:
			out.OutBytes, err = r.num()
		case jErrBytes:
			out.ErrBytes, err = r.num()
		default:
			return out, errCodec
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func encodeEntry(w *wbuf, e *Entry) {
	w.str(eName, e.Name)
	w.flag(eDir, e.Dir)
	w.num(eSize, e.Size)
	w.num(eMTime, e.MTime)
}

func decodeEntry(b []byte) (Entry, error) {
	var out Entry
	r := &rbuf{b: b}
	for r.i < len(b) {
		tag, err := r.byte()
		if err != nil {
			return out, err
		}
		switch tag {
		case eName:
			out.Name, err = r.str()
		case eDir:
			out.Dir = true
		case eSize:
			out.Size, err = r.num()
		case eMTime:
			out.MTime, err = r.num()
		default:
			return out, errCodec
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// EncodeMsg 把 Msg 编成二进制帧。
func EncodeMsg(m *Msg) []byte {
	w := &wbuf{b: make([]byte, 0, 256)}
	w.str(mT, m.T)
	w.str(mAgent, m.Agent)
	w.str(mID, m.ID)
	w.str(mCmd, m.Cmd)
	w.str(mPath, m.Path)
	w.str(mD, m.D)
	w.str(mE, m.E)
	w.str(mMsg, m.Msg)
	w.str(mHost, m.Host)
	w.str(mUser, m.User)
	w.str(mArch, m.Arch)
	w.str(mVer, m.Ver)
	w.str(mState, m.State)
	w.str(mJob, m.Job)
	if len(m.Jobs) > 0 {
		var body wbuf
		for i := range m.Jobs {
			var e wbuf
			encodeJobInfo(&e, &m.Jobs[i])
			body.elem(e.b)
		}
		w.blob(mJobs, body.b)
	}
	if len(m.Entries) > 0 {
		var body wbuf
		for i := range m.Entries {
			var e wbuf
			encodeEntry(&e, &m.Entries[i])
			body.elem(e.b)
		}
		w.blob(mEntries, body.b)
	}
	w.num(mSize, m.Size)
	w.num(mOffset, m.Offset)
	w.num(mRate, int64(m.Rate))
	w.num(mCode, int64(m.Code))
	w.num(mModTime, m.ModTime)
	w.num(mTotOut, m.TotOut)
	w.num(mTotErr, m.TotErr)
	w.flag(mOK, m.OK)
	w.flag(mDir, m.Dir)
	w.flag(mResume, m.Resume)
	w.flag(mRecursive, m.Recursive)
	w.flag(mHash, m.Hash)
	w.str(mSHA256, m.SHA256)
	w.str(mIntegrity, m.Integrity)
	w.flag(mAdminGroup, m.AdminGroup)
	w.str(mElevType, m.ElevType)
	w.flag(mGzip, m.Gzip)
	if len(m.List) > 0 {
		var body wbuf
		for i := range m.List {
			var e wbuf
			encodeAgentInfo(&e, &m.List[i])
			body.elem(e.b)
		}
		w.blob(mList, body.b)
	}
	return w.b
}

// DecodeMsg 解析 EncodeMsg 生成的帧。
func DecodeMsg(b []byte) (*Msg, error) {
	out := &Msg{}
	r := &rbuf{b: b}
	for r.i < len(b) {
		tag, err := r.byte()
		if err != nil {
			return nil, err
		}
		switch tag {
		case mT:
			out.T, err = r.str()
		case mAgent:
			out.Agent, err = r.str()
		case mID:
			out.ID, err = r.str()
		case mCmd:
			out.Cmd, err = r.str()
		case mPath:
			out.Path, err = r.str()
		case mD:
			out.D, err = r.str()
		case mE:
			out.E, err = r.str()
		case mMsg:
			out.Msg, err = r.str()
		case mHost:
			out.Host, err = r.str()
		case mUser:
			out.User, err = r.str()
		case mArch:
			out.Arch, err = r.str()
		case mVer:
			out.Ver, err = r.str()
		case mState:
			out.State, err = r.str()
		case mJob:
			out.Job, err = r.str()
		case mJobs:
			var raw []byte
			raw, err = r.bytes()
			if err != nil {
				return nil, err
			}
			rr := &rbuf{b: raw}
			for rr.i < len(raw) {
				var eb []byte
				eb, err = rr.bytes()
				if err != nil {
					return nil, err
				}
				var ji JobInfo
				ji, err = decodeJobInfo(eb)
				if err != nil {
					return nil, err
				}
				out.Jobs = append(out.Jobs, ji)
			}
		case mEntries:
			var raw []byte
			raw, err = r.bytes()
			if err != nil {
				return nil, err
			}
			rr := &rbuf{b: raw}
			for rr.i < len(raw) {
				var eb []byte
				eb, err = rr.bytes()
				if err != nil {
					return nil, err
				}
				var en Entry
				en, err = decodeEntry(eb)
				if err != nil {
					return nil, err
				}
				out.Entries = append(out.Entries, en)
			}
		case mSize:
			out.Size, err = r.num()
		case mOffset:
			out.Offset, err = r.num()
		case mRate:
			var v int64
			v, err = r.num()
			out.Rate = int(v)
		case mCode:
			var v int64
			v, err = r.num()
			out.Code = int(v)
		case mModTime:
			out.ModTime, err = r.num()
		case mTotOut:
			out.TotOut, err = r.num()
		case mTotErr:
			out.TotErr, err = r.num()
		case mOK:
			out.OK = true
		case mDir:
			out.Dir = true
		case mResume:
			out.Resume = true
		case mRecursive:
			out.Recursive = true
		case mHash:
			out.Hash = true
		case mSHA256:
			out.SHA256, err = r.str()
		case mIntegrity:
			out.Integrity, err = r.str()
		case mAdminGroup:
			out.AdminGroup = true
		case mElevType:
			out.ElevType, err = r.str()
		case mGzip:
			out.Gzip = true
		case mList:
			var raw []byte
			raw, err = r.bytes()
			if err != nil {
				return nil, err
			}
			rr := &rbuf{b: raw}
			for rr.i < len(raw) {
				var eb []byte
				eb, err = rr.bytes()
				if err != nil {
					return nil, err
				}
				var ai AgentInfo
				ai, err = decodeAgentInfo(eb)
				if err != nil {
					return nil, err
				}
				out.List = append(out.List, ai)
			}
		default:
			return nil, errCodec
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
