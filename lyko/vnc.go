package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	wa "github.com/carbon-wolf/lykos/common"
)

// ---------- vnc 查看器（控制端） ----------
// agctl 在 127.0.0.1:<port> 起本地 HTTP+WS 服务，浏览器打开内嵌页面：
//   agent vframe → 桥接为 WS 二进制帧 [8B seq][瓦片包] → canvas 合成
//   浏览器输入事件(JSON) → vin → agent SendInput
// 会话生命周期：最后一个浏览器 WS 断开 → 自动发 vnc stop；也受 --timeout 上限约束。

type vncOpts struct {
	FPS      int
	Q        int
	Scale    float64
	ViewOnly bool
	Port     int
	Timeout  time.Duration
}

type vncViewer struct {
	c            *ctl
	aid          string
	sessID       string
	opts         vncOpts
	stop         chan struct{}
	stopOnce     sync.Once
	shutdownOnce sync.Once
	logf         func(string, ...interface{})
	srv          *http.Server
	clients      sync.Map // map[*wsClient]bool
	nclients     int32
	bytesIn      int64
	framesIn     int64
	lastActive   int64
	metaMu       sync.Mutex
	metaMsg      []byte
}

type wsClient struct {
	conn     *websocket.Conn
	out      chan []byte
	stop     chan struct{}
	stopOnce sync.Once
	queued   atomic.Int64
}

var curVncViewer atomic.Pointer[vncViewer] // REPL 当前 vnc 会话（vnc stop 用）

func (c *ctl) vncOpen(aid string, opts vncOpts, logf func(string, ...interface{})) error {
	v := &vncViewer{
		c: c, aid: aid, opts: opts,
		stop:   make(chan struct{}),
		sessID: c.nextRequestID("vnc"),
	}
	v.logf = logf
	curVncViewer.Store(v)
	defer curVncViewer.CompareAndSwap(v, nil)
	inbox, err := c.openStream(v.sessID, aid, "vnc", "vframe")
	if err != nil {
		return err
	}
	defer inbox.release()
	ch := inbox.frames
	params, _ := json.Marshal(map[string]interface{}{
		"fps": opts.FPS, "q": opts.Q, "scale": opts.Scale,
	})
	// Long-lived VNC control frames use c.send's explicit finite 10s write budget.
	// A failed start/stop/refresh/vin is never ignored: the viewer is not opened or
	// the affected viewer connection is closed with a notice (no silent drop and
	// no claim that the frame was sent). The local browser WebSocket is independent
	// of the shared WSS write lock.
	if err := c.send(&wa.Msg{T: "vnc", Agent: aid, ID: v.sessID, Cmd: "start", Path: string(params)}); err != nil {
		return fmt.Errorf("发送 vnc start 失败: %v; 未打开查看器", err)
	}
	defer func() {
		if err := c.send(&wa.Msg{T: "vnc", Agent: aid, ID: v.sessID, Cmd: "stop"}); err != nil {
			logf("[vnc] 发送 vnc stop 失败: %v; agent 侧会话可能保留到超时/断线清理", err)
		}
	}()
	// 等 open
	opening := time.NewTimer(15 * time.Second)
	defer opening.Stop()
	for {
		select {
		case m := <-ch:
			if m.T == "err" {
				return fmt.Errorf("vnc open: %s", RedactForOutput(m.Msg))
			}
			if m.T == "vnc" && m.Cmd == "open" {
				if !m.OK {
					return fmt.Errorf("agent 拒绝 vnc 会话: %s", m.Msg)
				}
				goto opened
			}
		case <-c.doneCh:
			return fmt.Errorf("控制连接已断开")
		case <-v.stop:
			return nil
		case <-opening.C:
			return fmt.Errorf("vnc start 超时（agent 无响应）")
		}
	}
opened:
	select {
	case <-v.stop:
		return nil
	default:
	}
	// 本地监听端口
	addr := fmt.Sprintf("127.0.0.1:%d", opts.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("本地端口监听失败: %v", err)
	}
	v.srv = &http.Server{Handler: v.mux(logf)}
	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	go func() {
		_ = v.srv.Serve(ln)
	}()
	logf("[vnc] 会话 %s 已建立，查看器: %s（浏览器将自动打开）", shortID(v.sessID), url)
	if opts.ViewOnly {
		logf("[vnc] 只读模式（--view）")
	}
	openBrowser(url)
	// 主循环：agent 帧 → 广播给浏览器客户端；会话结束条件
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	expires := time.NewTimer(timeout)
	defer expires.Stop()
	for {
		select {
		case m := <-ch:
			switch m.T {
			case "err":
				v.shutdown()
				return fmt.Errorf("vnc stream: %s", RedactForOutput(m.Msg))
			case "vframe":
				atomic.AddInt64(&v.framesIn, 1)
				atomic.AddInt64(&v.bytesIn, int64(base64Len(m.D)))
				v.broadcast(frameMessage(m))
			case "vnc":
				if m.Cmd == "meta" {
					meta, _ := json.Marshal(map[string]interface{}{
						"type": "meta", "w": m.Offset, "h": m.Size, "scale": v.opts.Scale,
					})
					msg := append([]byte{0}, meta...)
					v.setLastMeta(msg)
					v.broadcast(msg)
				}
			}
		case <-tick.C:
			// 状态统计给客户端；无客户端超过 10s 结束会话
			if atomic.LoadInt32(&v.nclients) > 0 {
				atomic.StoreInt64(&v.lastActive, time.Now().Unix())
			}
			fr := atomic.SwapInt64(&v.framesIn, 0)
			kb := atomic.SwapInt64(&v.bytesIn, 0) / 1024
			st, _ := json.Marshal(map[string]interface{}{
				"type": "stats", "fps": fr, "kbps": kb,
				"clients": atomic.LoadInt32(&v.nclients),
			})
			v.broadcast(append([]byte{0}, st...))
			if atomic.LoadInt32(&v.nclients) == 0 && time.Now().Unix()-atomic.LoadInt64(&v.lastActive) > 10 {
				logf("[vnc] 查看器已断开，会话结束")
				v.shutdown()
				return nil
			}
		case <-c.doneCh:
			logf("[vnc] 控制连接断开，会话结束")
			v.shutdown()
			return nil
		case <-expires.C:
			logf("[vnc] 会话超时（%s），自动结束", timeout)
			v.shutdown()
			return nil
		case <-v.stop:
			v.shutdown()
			return nil
		}
	}
}

func (v *vncViewer) shutdown() {
	v.stopOnce.Do(func() { close(v.stop) })
	v.shutdownOnce.Do(func() {
		// Server.Close does not own upgraded WebSockets. Close the listener
		// and every hijacked connection, even after a REPL stop signal.
		_ = v.srv.Close()
		v.clients.Range(func(k, _ any) bool {
			k.(*wsClient).close()
			return true
		})
	})
}

func (cl *wsClient) close() {
	cl.stopOnce.Do(func() {
		close(cl.stop)
		if cl.conn != nil {
			_ = cl.conn.Close()
		}
	})
}

// Tile deltas depend on earlier frames. A gap would leave stale pixels on
// screen, so disconnect only the lagging viewer instead of dropping deltas.
func (v *vncViewer) enqueue(cl *wsClient, msg []byte) bool {
	size := int64(len(msg))
	if cl.queued.Add(size) <= defaultSubMaxBytes {
		select {
		case cl.out <- msg:
			return true
		default:
		}
	}
	cl.queued.Add(-size)
	v.clients.Delete(cl)
	cl.close()
	if v.logf != nil {
		v.logf("[vnc] 查看器帧队列超限，已断开该查看器")
	}
	return false
}

func (v *vncViewer) setLastMeta(msg []byte) {
	v.metaMu.Lock()
	v.metaMsg = append([]byte(nil), msg...)
	v.metaMu.Unlock()
}

func (v *vncViewer) lastMeta() []byte {
	v.metaMu.Lock()
	defer v.metaMu.Unlock()
	if v.metaMsg == nil {
		return nil
	}
	return append([]byte(nil), v.metaMsg...)
}

func (v *vncViewer) mux(logf func(string, ...interface{})) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(vncHTML))
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		cl := &wsClient{conn: ws, out: make(chan []byte, 512), stop: make(chan struct{})}
		atomic.AddInt32(&v.nclients, 1)
		defer atomic.AddInt32(&v.nclients, -1)
		v.clients.Store(cl, true)
		defer v.clients.Delete(cl)
		defer cl.close()
		// Cover an upgrade racing shutdown after its client scan.
		select {
		case <-v.stop:
			return
		default:
		}
		if v.opts.ViewOnly {
			ro, _ := json.Marshal(map[string]interface{}{"type": "ro"})
			if !v.enqueue(cl, append([]byte{0}, ro...)) {
				return
			}
		}
		if meta := v.lastMeta(); meta != nil && !v.enqueue(cl, meta) {
			return
		}
		// 请求 agent 强制发一帧整帧：浏览器接入晚于会话启动时否则拿不到首帧内容
		if err := v.c.send(&wa.Msg{T: "vnc", Agent: v.aid, ID: v.sessID, Cmd: "refresh"}); err != nil {
			logf("[vnc] 刷新请求发送失败: %v; 丢弃该查看器连接", err)
			v.clients.Delete(cl)
			_ = ws.Close()
			return
		}
		// 写泵
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case msg := <-cl.out:
					cl.queued.Add(-int64(len(msg)))
					_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
					if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
						logf("[vnc] 查看器写失败: %v; 关闭该查看器连接", err)
						v.clients.Delete(cl)
						_ = ws.Close()
						return
					}
				case <-cl.stop:
					return
				}
			}
		}()
		// 读泵：浏览器输入事件 → vin
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				break
			}
			if mt != websocket.TextMessage || v.opts.ViewOnly {
				continue
			}
			if err := v.c.send(&wa.Msg{T: "vin", Agent: v.aid, ID: v.sessID, D: string(data)}); err != nil {
				logf("[vnc] 输入发送失败: %v; 丢弃该查看器连接", err)
				break
			}
		}
		v.clients.Delete(cl)
		cl.close()
		<-done
		logf("[vnc] 查看器连接断开")
	})
	return mux
}

func (v *vncViewer) broadcast(msg []byte) {
	if msg == nil {
		return
	}
	v.clients.Range(func(k, _ interface{}) bool {
		v.enqueue(k.(*wsClient), msg)
		return true
	})
}

// frameMessage: [1B 类型 0x01][8B seq LE][瓦片包]
func frameMessage(m wa.Msg) []byte {
	raw, err := base64.StdEncoding.DecodeString(m.D)
	if err != nil {
		return nil
	}
	out := make([]byte, 9+len(raw))
	out[0] = 1
	binary.LittleEndian.PutUint64(out[1:9], uint64(m.Offset))
	copy(out[9:], raw)
	return out
}

func base64Len(s string) int { return len(s) * 3 / 4 }

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

const vncHTML = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>agctl vnc viewer</title>
<style>
  html,body{margin:0;height:100%;background:#111;color:#eee;font:13px/1.4 Consolas,monospace;overflow:hidden}
  #bar{display:flex;gap:16px;align-items:center;padding:6px 12px;background:#1b1b1b;border-bottom:1px solid #333}
  #bar b{color:#7fd77f}
  #wrap{position:relative;height:calc(100% - 34px);overflow:auto;text-align:center}
  canvas{max-width:100%;cursor:crosshair;background:#000;image-rendering:auto}
  #hint{color:#888}
</style>
</head>
<body>
<div id="bar">
  <span>agctl vnc</span><b id="fps">--</b><span id="kbps">-- KB/s</span>
  <span id="st"></span><span id="hint">点击画面获得键盘焦点；关闭本页即断开会话</span>
  <span id="ro" style="color:#e6b84c;display:none">只读模式</span>
</div>
<div id="wrap"><canvas id="cv" width="0" height="0"></canvas></div>
<script>
const cv = document.getElementById('cv'), ctx = cv.getContext('2d');
const fpsEl=document.getElementById('fps'), kbEl=document.getElementById('kbps'), stEl=document.getElementById('st');
const proto = location.protocol==='https:'?'wss':'ws';
let ws = new WebSocket(proto+'://'+location.host+'/ws');
ws.binaryType='arraybuffer';
let scale = 1; // agent 缩放比例（meta 恢复后用于坐标换算）
let RO = false;
let ffBuf = null, ffExpected = 0, ffGot = 0;

ws.onmessage = (ev)=>{
  if (typeof ev.data === 'string') { return; }
  const buf = new DataView(ev.data);
  const kind = buf.getUint8(0);
  if (kind === 0) { // JSON 文本帧（stats/meta 以二进制包 0 前缀发送）
    const dec = new TextDecoder().decode(new Uint8Array(ev.data,1));
    handleJSON(JSON.parse(dec));
    return;
  }
  if (kind === 1) drawTiles(new Uint8Array(ev.data,9));
};
function handleJSON(j){
  if (j.type==='meta'){
    cv.width=j.w; cv.height=j.h;
    if (j.scale) scale = j.scale;
    document.getElementById('st').textContent = cv.width+'x'+cv.height+' ('+Math.round(scale*100)+'%)';
  } else if (j.type==='stats'){
    fpsEl.textContent = 'FPS '+j.fps;
    kbEl.textContent = j.kbps+' KB/s';
    stEl.textContent = (cv.width||0)+'x'+(cv.height||0)+(j.clients?' ['+j.clients+']':'');
    if (j.clients===0) document.getElementById('hint').textContent='会话已结束（查看器断开）';
  } else if (j.type==='ro'){ RO = true; document.getElementById('ro').style.display=''; }
}
function drawTiles(u8){
  let p = 0;
  while (p + 12 <= u8.length){
    const x=u8[p]|u8[p+1]<<8, y=u8[p+2]|u8[p+3]<<8, w=u8[p+4]|u8[p+5]<<8, h=u8[p+6]|u8[p+7]<<8, len=u8[p+8]|u8[p+9]<<8;
    p += 12;
    if (p+len > u8.length) break;
    if (x === 0xFFFF){ // 整帧分块（y=FFFF 首块携带总长）
      if (y === 0xFFFF){ ffExpected = (h<<16)|w; ffBuf = new Uint8Array(ffExpected); ffGot = 0; }
      if (ffBuf && ffGot + len <= ffExpected){
        ffBuf.set(u8.slice(p,p+len), ffGot); ffGot += len;
        if (ffGot >= ffExpected){
          const blob = new Blob([ffBuf],{type:'image/jpeg'});
          createImageBitmap(blob).then(b=>{ctx.drawImage(b,0,0);b.close();}).catch(()=>{});
          ffBuf = null;
        }
      }
      p += len;
      continue;
    }
    const blob = new Blob([u8.slice(p,p+len)],{type:'image/jpeg'});
    p += len;
    createImageBitmap(blob).then(bmp=>{
      ctx.drawImage(bmp, x, y);
      bmp.close();
    }).catch(()=>{});
  }
}
function send(o){ if (ws.readyState===1 && !RO) ws.send(JSON.stringify(o)); }
function coords(e){
  const r = cv.getBoundingClientRect();
  const sx = Math.round((e.clientX-r.left) * (cv.width/r.width) / scale);
  const sy = Math.round((e.clientY-r.top)  * (cv.height/r.height) / scale);
  return {x:Math.max(0,sx), y:Math.max(0,sy)};
}
cv.addEventListener('mousemove', e=>{ const c=coords(e); send({t:'mm',x:c.x,y:c.y}); });
cv.addEventListener('mousedown', e=>{ e.preventDefault(); const c=coords(e); send({t:'dn',b:e.button,x:c.x,y:c.y}); });
cv.addEventListener('mouseup',   e=>{ e.preventDefault(); const c=coords(e); send({t:'up',b:e.button,x:c.x,y:c.y}); });
cv.addEventListener('contextmenu', e=>e.preventDefault());
cv.addEventListener('wheel', e=>{ e.preventDefault(); const c=coords(e); send({t:'w',w:-e.deltaY,x:c.x,y:c.y}); }, {passive:false});
window.addEventListener('keydown', e=>{
  if (!RO && e.target===document.body){ e.preventDefault(); send({t:'kd',key:e.keyCode}); }
});
window.addEventListener('keyup', e=>{
  if (!RO && e.target===document.body){ e.preventDefault(); send({t:'ku',key:e.keyCode}); }
});
ws.onclose = ()=>{ document.getElementById('hint').textContent='连接已断开，可关闭本页'; };
window.wsRef = ws;
</script>
</body>
</html>`
