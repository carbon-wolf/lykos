//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/jpeg"
	"sync"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- vnc 屏幕流 ----------
// 复用 Msg 既有字段，不加新字段（旧 ctld 透明转发）：
//   ctrl→agent: vnc Cmd"start" ID=会话ID Path=参数JSON {"fps":5,"q":60,"scale":0.75}  → 回 vnc Cmd"open"
//               vnc Cmd"stop"  ID=会话ID
//   agent→ctrl: vnc Cmd"meta"  ID Offset=宽 Size=高（首帧/分辨率变化时）
//               vframe         ID Offset=帧序号 D=b64(二进制瓦片包)
//               瓦片包布局：[u16 x][u16 y][u16 w][u16 h][u16 len][jpeg bytes] × N
//   ctrl→agent: vin            D=JSON {"t":"mm|x|dn|up|w|kd|ku", ...}
// 瓦片差分：32x32 块，只发变化块；无变化块则整帧静默（每 60 拍发一次全帧刷新）。
// 背压：vframe 走 loQ，send 阻塞即自然降速；10 分钟无输入自动停会话（防 agctl 异常退出留孤儿会话）。

const (
	vncTile    = 32
	vncMaxPkt  = 40 * 1024
	vncIdleTTL = 10 * time.Minute
)

type vncSession struct {
	id       string
	stop     chan struct{}
	stopOnce sync.Once
	lastIn   chan struct{} // vin 心跳
	refresh  chan struct{} // 查看器接入时请求强制整帧
}

var (
	vncMu  sync.Mutex
	vncCur *vncSession
)

// sendVFrameLo 帧数据走 loQ；队列满 2s 直接丢帧（vnc 容忍丢帧，堵死 loQ 会阻塞文件传输）。
// sent=false 表示该帧被丢弃；live=false 表示连接已断或会话已停。
func (a *agent) sendVFrameLo(s *vncSession, seq int64, payload []byte) (sent bool, live bool) {
	a.mu.Lock()
	lo, wd := a.loQ, a.wDone
	a.mu.Unlock()
	if lo == nil || wd == nil {
		return false, false
	}
	b := wa.EncodeMsg(&wa.Msg{T: "vframe", ID: s.id, Offset: seq, D: base64.StdEncoding.EncodeToString(payload)})
	select {
	case lo <- b:
		return true, true
	case <-time.After(2 * time.Second):
		return false, true
	case <-wd:
		return false, false
	case <-s.stop:
		return false, false
	}
}

func vncStopCurrent() {
	vncMu.Lock()
	s := vncCur
	vncCur = nil
	vncMu.Unlock()
	if s != nil {
		s.stopOnce.Do(func() { close(s.stop) })
	}
}

// vncStopIfCurrent 在同一临界区内比较会话 ID 并摘除当前会话，避免比较与停止之间被新会话替换。
func vncStopIfCurrent(id string) bool {
	vncMu.Lock()
	s := vncCur
	if s == nil || id == "" || s.id != id {
		vncMu.Unlock()
		return false
	}
	vncCur = nil
	vncMu.Unlock()
	s.stopOnce.Do(func() { close(s.stop) })
	return true
}

func (a *agent) handleVnc(m *wa.Msg) {
	go a.doVnc(m)
}

func (a *agent) doVnc(m *wa.Msg) {
	switch m.Cmd {
	case "start":
		vncStopCurrent() // 单会话：新会话顶掉旧会话
		var params struct {
			Fps   int     `json:"fps"`
			Q     int     `json:"q"`
			Scale float64 `json:"scale"`
		}
		params.Fps, params.Q, params.Scale = 5, 60, 1.0
		if m.Path != "" {
			_ = json.Unmarshal([]byte(m.Path), &params)
		}
		if params.Fps < 1 || params.Fps > 30 {
			params.Fps = 5
		}
		if params.Q < 10 || params.Q > 95 {
			params.Q = 60
		}
		if params.Scale <= 0 || params.Scale > 1 {
			params.Scale = 1.0
		}
		s := &vncSession{id: m.ID, stop: make(chan struct{}), lastIn: make(chan struct{}, 1), refresh: make(chan struct{}, 1)}
		vncMu.Lock()
		vncCur = s
		vncMu.Unlock()
		a.send(&wa.Msg{T: "vnc", ID: m.ID, Cmd: "open", OK: true})
		go a.vncLoop(s, params.Fps, params.Q, params.Scale)
	case "stop":
		// 原子比较并摘除：旧会话的 stop 不影响后来 start 的新会话
		vncStopIfCurrent(m.ID)
	case "refresh":
		// 新查看器接入：请求下一拍强制发整帧（否则后接入者拿不到首帧内容）
		vncMu.Lock()
		s := vncCur
		vncMu.Unlock()
		if s != nil && s.id == m.ID {
			select {
			case s.refresh <- struct{}{}:
			default:
			}
		}
	}
}

func (a *agent) vncLoop(s *vncSession, fps, quality int, scale float64) {
	interval := time.Duration(float64(time.Second) / float64(fps))
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var prev *image.NRGBA
	frameSeq := int64(0)
	sinceFull := 0
	lastInput := time.Now()
	forceFull := false
	drops := 0 // 连续丢帧计数：超过 100 说明对面已无人消费，自动结束会话
	OK := func(sent, live bool) bool {
		if !live {
			return false
		}
		if sent {
			drops = 0
		} else {
			drops++
			if drops > 100 {
				vncStopCurrent()
				return false
			}
		}
		return true
	}
	for {
		select {
		case <-s.stop:
			return
		case <-s.lastIn:
			lastInput = time.Now()
		case <-s.refresh:
			forceFull = true
		case <-tick.C:
		}
		if time.Since(lastInput) > vncIdleTTL {
			vncStopCurrent()
			return
		}
		img, err := captureScreenNRGBA()
		if err != nil || img == nil || img.Bounds().Empty() {
			continue
		}
		if scale < 1.0 {
			img = downscaleNRGBA(img, scale)
		}
		W, H := img.Bounds().Dx(), img.Bounds().Dy()
		if prev == nil || prev.Bounds().Dx() != W || prev.Bounds().Dy() != H {
			a.send(&wa.Msg{T: "vnc", ID: s.id, Cmd: "meta", Offset: int64(W), Size: int64(H)})
			prev = image.NewNRGBA(img.Bounds())
		}
		// 瓦片差分收集变化块
		type tileRect struct{ x, y, w, h int }
		var changed []tileRect
		p := img.Pix
		q := prev.Pix
		stride := img.Stride
		for ty := 0; ty < H; ty += vncTile {
			for tx := 0; tx < W; tx += vncTile {
				tw, th := vncTile, vncTile
				if tx+tw > W {
					tw = W - tx
				}
				if ty+th > H {
					th = H - ty
				}
				diff := false
				for y := ty; y < ty+th && !diff; y++ {
					row := p[y*stride:]
					prow := q[y*stride:]
					for x := tx; x < tx+tw; x++ {
						i := x * 4
						if row[i] != prow[i] || row[i+1] != prow[i+1] || row[i+2] != prow[i+2] {
							diff = true
							break
						}
					}
				}
				if diff {
					changed = append(changed, tileRect{tx, ty, tw, th})
				}
			}
		}
		full := forceFull || len(changed)*100 >= ((W+vncTile-1)/vncTile)*((H+vncTile-1)/vncTile)*50 // >50% 变化或查看器请求刷新走整帧
		if full || (len(changed) == 0 && sinceFull >= 60) {
			forceFull = false
			// 整帧：单次 JPEG 编码（比分 2040 次瓦片编码快一个量级），按 40KB 分块发送。
			// 块头：x=FFFF 标记整帧；y=FFFF 首块（w/h=总长低/高 16 位），y=FFFE 续块
			var jb bytes.Buffer
			if err := jpeg.Encode(&jb, img, &jpeg.Options{Quality: quality}); err == nil && jb.Len() > 0 {
				data := jb.Bytes()
				total := len(data)
				const chunk = 40 * 1024
				allSent := true
				for off := 0; off < total; off += chunk {
					end := off + chunk
					if end > total {
						end = total
					}
					var pkt bytes.Buffer
					var hdr [12]byte
					binary.LittleEndian.PutUint16(hdr[0:], 0xFFFF)
					if off == 0 {
						binary.LittleEndian.PutUint16(hdr[2:], 0xFFFF)
						binary.LittleEndian.PutUint16(hdr[4:], uint16(total&0xFFFF))
						binary.LittleEndian.PutUint16(hdr[6:], uint16(total>>16))
					} else {
						binary.LittleEndian.PutUint16(hdr[2:], 0xFFFE)
					}
					binary.LittleEndian.PutUint16(hdr[8:], uint16(end-off))
					pkt.Write(hdr[:])
					pkt.Write(data[off:end])
					frameSeq++
					sent, live := a.sendVFrameLo(s, frameSeq, pkt.Bytes())
					if !OK(sent, live) {
						allSent = false
						break
					}
					if !sent {
						allSent = false // 丢块：整帧作废，保留 prev 下次重发
					}
				}
				if allSent {
					copy(q, p) // prev 整帧刷新
					sinceFull = 0
				}
				continue
			}
			// 编码失败退回逐瓦片
			changed = changed[:0]
			for ty := 0; ty < H; ty += vncTile {
				for tx := 0; tx < W; tx += vncTile {
					tw, th := vncTile, vncTile
					if tx+tw > W {
						tw = W - tx
					}
					if ty+th > H {
						th = H - ty
					}
					changed = append(changed, tileRect{tx, ty, tw, th})
				}
			}
			sinceFull = 0
		} else {
			sinceFull++
		}
		if len(changed) == 0 {
			continue
		}
		// 编码并打包瓦片（≤40KB/条）
		var pkt bytes.Buffer
		flush := func() bool {
			if pkt.Len() == 0 {
				return true
			}
			frameSeq++
			sent, live := a.sendVFrameLo(s, frameSeq, pkt.Bytes())
			if !OK(sent, live) {
				return false
			}
			pkt.Reset()
			return true
		}
		for _, t := range changed {
			sub := img.SubImage(image.Rect(t.x, t.y, t.x+t.w, t.y+t.h)).(*image.NRGBA)
			var jb bytes.Buffer
			if err := jpeg.Encode(&jb, sub, &jpeg.Options{Quality: quality}); err != nil {
				continue
			}
			if jb.Len() > vncMaxPkt-16 {
				continue
			}
			if pkt.Len()+jb.Len()+12 > vncMaxPkt {
				if !flush() {
					break
				}
			}
			var hdr [12]byte
			binary.LittleEndian.PutUint16(hdr[0:], uint16(t.x))
			binary.LittleEndian.PutUint16(hdr[2:], uint16(t.y))
			binary.LittleEndian.PutUint16(hdr[4:], uint16(t.w))
			binary.LittleEndian.PutUint16(hdr[6:], uint16(t.h))
			binary.LittleEndian.PutUint16(hdr[8:], uint16(jb.Len()))
			pkt.Write(hdr[:])
			pkt.Write(jb.Bytes())
		}
		if !flush() {
			continue // 会话已停
		}
		// 更新 prev（只拷贝变化的瓦片，省 CPU）
		for _, t := range changed {
			for y := t.y; y < t.y+t.h; y++ {
				copy(q[y*stride+t.x*4:(y)*stride+(t.x+t.w)*4], p[y*stride+t.x*4:(y)*stride+(t.x+t.w)*4])
			}
		}
	}
}

// ---------- 输入注入 ----------

func (a *agent) handleVin(m *wa.Msg) {
	go a.doVin(m)
}

func (a *agent) doVin(m *wa.Msg) {
	vncMu.Lock()
	s := vncCur
	vncMu.Unlock()
	// 只接受当前会话 ID 的输入事件，防止旧版/其它会话向当前桌面注入
	if s == nil || m.ID == "" || m.ID != s.id {
		return
	}
	select {
	case s.lastIn <- struct{}{}:
	default:
	}
	var ev struct {
		T   string `json:"t"`
		X   int    `json:"x"`
		Y   int    `json:"y"`
		B   int    `json:"b"`
		Key uint16 `json:"key"`
		W   int32  `json:"w"`
	}
	if err := json.Unmarshal([]byte(m.D), &ev); err != nil {
		return
	}
	switch ev.T {
	case "mm":
		sendMouseMove(ev.X, ev.Y)
	case "dn":
		sendMouseButton(ev.B, true, ev.X, ev.Y)
	case "up":
		sendMouseButton(ev.B, false, ev.X, ev.Y)
	case "w":
		sendMouseWheel(ev.W, ev.X, ev.Y)
	case "kd":
		sendKey(ev.Key, false)
	case "ku":
		sendKey(ev.Key, true)
	}
}
