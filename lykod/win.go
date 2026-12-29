//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unicode/utf16"
	"unsafe"

	wa "github.com/carbon-wolf/lykos/common"
)

var (
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetDriveTypeW        = kernel32.NewProc("GetDriveTypeW")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")
	procGlobalAlloc          = kernel32.NewProc("GlobalAlloc")
	procGlobalLock           = kernel32.NewProc("GlobalLock")
	procGlobalUnlock         = kernel32.NewProc("GlobalUnlock")
	procGlobalFree           = kernel32.NewProc("GlobalFree")
	procRtlMoveMemory        = kernel32.NewProc("RtlMoveMemory")
	procLstrlenW             = kernel32.NewProc("lstrlenW")

	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procOpenClipboard      = user32.NewProc("OpenClipboard")
	procCloseClipboard     = user32.NewProc("CloseClipboard")
	procEmptyClipboard     = user32.NewProc("EmptyClipboard")
	procGetClipboardData   = user32.NewProc("GetClipboardData")
	procSetClipboardData   = user32.NewProc("SetClipboardData")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procGetDIBits              = gdi32.NewProc("GetDIBits")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")

	procSendInput = user32.NewProc("SendInput")
	procKeybdEvent = user32.NewProc("keybd_event")
)

const winCurVer = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func roundGB(b uint64) float64 {
	return math.Round(float64(b)/(1<<30)*10) / 10
}

// collectSysInfo collects host OS, hardware, network, and privilege details.
func collectSysInfo() map[string]any {
	m := map[string]any{}
	host, _ := os.Hostname()
	m["host"] = host
	m["user"] = os.Getenv("USERNAME")
	if d := os.Getenv("USERDOMAIN"); d != host && d != "" {
		m["domain"] = d
	}
	m["arch"] = os.Getenv("PROCESSOR_ARCHITECTURE")
	m["os"] = regString(winCurVer, "ProductName")
	build := regString(winCurVer, "DisplayVersion")
	if b := regString(winCurVer, "CurrentBuild"); b != "" {
		if u, ok := regDWORD(winCurVer, "UBR"); ok {
			build = b + "." + strconv.FormatUint(uint64(u), 10)
		} else {
			build = b
		}
	}
	if build != "" {
		m["build"] = build
	}
	if cpu := regString(`HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString"); cpu != "" {
		m["cpuModel"] = cpu
	}
	m["cpus"] = runtime.NumCPU()

	ms := memoryStatusEx{dwLength: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 {
		m["memTotalMB"] = ms.ullTotalPhys / (1 << 20)
		m["memFreeMB"] = ms.ullAvailPhys / (1 << 20)
	}

	var disks []map[string]any
	for c := 'A'; c <= 'Z'; c++ {
		root := string(c) + ":\\"
		rp, _ := syscall.UTF16PtrFromString(root)
		if t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(rp))); t != 3 { // DRIVE_FIXED
			continue
		}
		var avail, total, free uint64
		r, _, _ := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(rp)),
			uintptr(unsafe.Pointer(&avail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
		if r != 0 {
			disks = append(disks, map[string]any{"drive": string(c) + ":", "totalGB": roundGB(total), "freeGB": roundGB(avail)})
		}
	}
	if len(disks) > 0 {
		m["disks"] = disks
	}

	var ips []string
	if ifs, err := net.Interfaces(); err == nil {
		for _, in := range ifs {
			if in.Flags&net.FlagLoopback != 0 || in.Flags&net.FlagUp == 0 {
				continue
			}
			if addrs, aerr := in.Addrs(); aerr == nil {
				for _, ad := range addrs {
					ip, _, perr := net.ParseCIDR(ad.String())
					if perr != nil {
						continue
					}
					if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() {
						ips = append(ips, ip4.String())
					}
				}
			}
		}
	}
	if len(ips) > 0 {
		m["ips"] = ips
	}

	const inet = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	if en, ok := regHKCUDWORD(inet, "ProxyEnable"); ok && en != 0 {
		m["proxy"] = regHKCUString(inet, "ProxyServer")
	}

	st := tokenState()
	m["elevated"] = st.Elevated
	m["integrity"] = st.Integrity
	m["elevationType"] = st.ElevType
	m["adminGroup"] = st.AdminGroup
	if ticks, _, _ := procGetTickCount64.Call(); ticks > 0 {
		m["uptimeMin"] = int64(ticks) / 60000
	}
	return m
}

func (a *agent) doSysInfo(id string) {
	go func() {
		b, err := json.Marshal(collectSysInfo())
		if err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			return
		}
		a.send(&wa.Msg{T: "sysinfo", ID: id, D: string(b), OK: true})
	}()
}

// ---------- 屏幕截图 ----------

type bmiHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type bitmapInfo struct {
	bmiHeader bmiHeader
	bmiColors [3]uint32
}

func captureScreen() ([]byte, error) {
	img, err := captureScreenNRGBA()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// captureScreenNRGBA 抓主屏为 NRGBA（vnc 差分用；PNG 编码交给调用方）。
func captureScreenNRGBA() (*image.NRGBA, error) {
	procSetProcessDPIAware.Call()
	w, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	h, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
	W, H := int(w), int(h)
	if W <= 0 || H <= 0 {
		return nil, errors.New("e29")
	}
	hdcScreen, _, _ := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil, errors.New("e20")
	}
	defer procReleaseDC.Call(0, hdcScreen)
	hdcMem, _, _ := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil, errors.New("e21")
	}
	defer procDeleteDC.Call(hdcMem)
	hbm, _, _ := procCreateCompatibleBitmap.Call(hdcScreen, uintptr(W), uintptr(H))
	if hbm == 0 {
		return nil, errors.New("e22")
	}
	defer procDeleteObject.Call(hbm)
	old, _, _ := procSelectObject.Call(hdcMem, hbm)
	if r, _, _ := procBitBlt.Call(hdcMem, 0, 0, uintptr(W), uintptr(H), hdcScreen, 0, 0,
		0x00CC0020|0x40000000 /* SRCCOPY|CAPTUREBLT */); r == 0 {
		procSelectObject.Call(hdcMem, old)
		return nil, errors.New("e23")
	}
	buf := make([]byte, W*H*4)
	bi := bitmapInfo{}
	bi.bmiHeader.biSize = uint32(unsafe.Sizeof(bmiHeader{}))
	bi.bmiHeader.biWidth = int32(W)
	bi.bmiHeader.biHeight = -int32(H) // top-down
	bi.bmiHeader.biPlanes = 1
	bi.bmiHeader.biBitCount = 32
	bi.bmiHeader.biCompression = 0 // BI_RGB
	if r, _, _ := procGetDIBits.Call(hdcMem, hbm, 0, uintptr(H), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bi)), 0); r == 0 {
		procSelectObject.Call(hdcMem, old)
		return nil, errors.New("e24")
	}
	procSelectObject.Call(hdcMem, old)

	img := image.NewNRGBA(image.Rect(0, 0, W, H))
	for y := 0; y < H; y++ {
		row := buf[y*W*4:]
		o := img.PixOffset(0, y)
		dst := img.Pix[o : o+W*4]
		for x := 0; x < W; x++ {
			i := x * 4
			dst[x*4] = row[i+2] // BGRA → RGBA
			dst[x*4+1] = row[i+1]
			dst[x*4+2] = row[i]
			dst[x*4+3] = 255
		}
	}
	return img, nil
}

// downscaleNRGBA 最近邻缩放（vnc 缩放模式用；速度优先）。
func downscaleNRGBA(src *image.NRGBA, scale float64) *image.NRGBA {
	W := int(float64(src.Bounds().Dx()) * scale)
	H := int(float64(src.Bounds().Dy()) * scale)
	if W < 1 {
		W = 1
	}
	if H < 1 {
		H = 1
	}
	dst := image.NewNRGBA(image.Rect(0, 0, W, H))
	for y := 0; y < H; y++ {
		sy := int(float64(y) / scale)
		if sy >= src.Bounds().Dy() {
			sy = src.Bounds().Dy() - 1
		}
		srow := src.Pix[sy*src.Stride:]
		drow := dst.Pix[y*dst.Stride:]
		for x := 0; x < W; x++ {
			sx := int(float64(x) / scale)
			if sx >= src.Bounds().Dx() {
				sx = src.Bounds().Dx() - 1
			}
			s := sx * 4
			d := x * 4
			drow[d] = srow[s]
			drow[d+1] = srow[s+1]
			drow[d+2] = srow[s+2]
			drow[d+3] = 255
		}
	}
	return dst
}

// ---------- 输入注入（SendInput） ----------

type mouseInput struct {
	dx, dy    int32
	mouseData uint32
	dwFlags   uint32
	dwTime    uint32
	extra     uintptr
}

type keybdInput struct {
	wVk    uint16
	wScan  uint16
	dwFlags uint32
	dwTime  uint32
	_pad    uint32
	extra   uintptr
}

type inputUnion struct {
	mi mouseInput
	ki keybdInput
	_  [8]byte // 补齐到最大成员
}

type inputStruct struct {
	itype uint32
	_pad  uint32
	u     inputUnion
}

const (
	mouseMove    = 0x0001
	mouseLeftDn  = 0x0002
	mouseLeftUp  = 0x0004
	mouseRightDn = 0x0008
	mouseRightUp = 0x0010
	mouseMidDn   = 0x0020
	mouseMidUp   = 0x0040
	mouseWheel   = 0x0800
	mouseAbs     = 0x8000
	keyUpFlag    = 0x0002
	inputMouse   = 0
	inputKeyboard = 1
)

func pushInput(in *inputStruct) bool {
	r, _, _ := procSendInput.Call(1, uintptr(unsafe.Pointer(in)), unsafe.Sizeof(*in))
	return r == 1
}

func moveCursorTo(x, y int) {
	w, _, _ := procGetSystemMetrics.Call(0)
	h, _, _ := procGetSystemMetrics.Call(1)
	W, H := int(w), int(h)
	if W <= 0 || H <= 0 {
		return
	}
	nx := x * 65535 / (W - 1)
	ny := y * 65535 / (H - 1)
	in := inputStruct{itype: inputMouse}
	in.u.mi.dx = int32(nx)
	in.u.mi.dy = int32(ny)
	in.u.mi.dwFlags = mouseMove | mouseAbs
	pushInput(&in)
}

func sendMouseMove(x, y int) { moveCursorTo(x, y) }

// button: 0=left 1=middle 2=right（与浏览器 MouseEvent.button 一致）
func sendMouseButton(button int, down bool, x, y int) {
	moveCursorTo(x, y)
	in := inputStruct{itype: inputMouse}
	switch button {
	case 0:
		if down {
			in.u.mi.dwFlags = mouseLeftDn
		} else {
			in.u.mi.dwFlags = mouseLeftUp
		}
	case 1:
		if down {
			in.u.mi.dwFlags = mouseMidDn
		} else {
			in.u.mi.dwFlags = mouseMidUp
		}
	default:
		if down {
			in.u.mi.dwFlags = mouseRightDn
		} else {
			in.u.mi.dwFlags = mouseRightUp
		}
	}
	pushInput(&in)
}

func sendMouseWheel(delta int32, x, y int) {
	moveCursorTo(x, y)
	in := inputStruct{itype: inputMouse}
	in.u.mi.mouseData = uint32(delta)
	in.u.mi.dwFlags = mouseWheel
	pushInput(&in)
}

// vk: Windows VK 码（浏览器 event.keyCode 即 VK 码）
func sendKey(vk uint16, up bool) {
	in := inputStruct{itype: inputKeyboard}
	in.u.ki.wVk = vk
	if up {
		in.u.ki.dwFlags = keyUpFlag
	}
	pushInput(&in)
}

func (a *agent) doScreenshot(id string) {
	go func() {
		png, err := captureScreen()
		if err != nil {
			a.send(&wa.Msg{T: "err", ID: id, Msg: err.Error()})
			return
		}
		a.send(&wa.Msg{T: "fbegin", ID: id, Size: int64(len(png)), Path: "screenshot.png", OK: true})
		for i := 0; i < len(png); i += 48 * 1024 {
			j := i + 48*1024
			if j > len(png) {
				j = len(png)
			}
			a.send(&wa.Msg{T: "fchunk", ID: id, D: base64.StdEncoding.EncodeToString(png[i:j])})
		}
		a.send(&wa.Msg{T: "fend", ID: id, OK: true, Size: int64(len(png))})
	}()
}

// ---------- 剪贴板 ----------

func utf16At(p uintptr) string {
	n, _, _ := procLstrlenW.Call(p)
	if n == 0 {
		return ""
	}
	if n > 1<<20 {
		n = 1 << 20
	}
	u := make([]uint16, n)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&u[0])), p, n*2)
	return string(utf16.Decode(u))
}

func clipGet() (string, error) {
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return "", errors.New("open clipboard failed")
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(13) // CF_UNICODETEXT
	if h == 0 {
		return "", nil
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", errors.New("global lock failed")
	}
	defer procGlobalUnlock.Call(h)
	return utf16At(p), nil
}

func clipSet(text string) error {
	u := utf16.Encode([]rune(text))
	u = append(u, 0)
	h, _, _ := procGlobalAlloc.Call(0x0002 /* GMEM_MOVEABLE */, uintptr(len(u)*2))
	if h == 0 {
		return errors.New("global alloc failed")
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return errors.New("global lock failed")
	}
	procRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
	procGlobalUnlock.Call(h)
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		procGlobalFree.Call(h)
		return errors.New("open clipboard failed")
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	if r, _, _ := procSetClipboardData.Call(13, h); r == 0 {
		procGlobalFree.Call(h)
		return errors.New("set clipboard data failed")
	}
	return nil
}

func (a *agent) doClip(m *wa.Msg) {
	go func() {
		switch m.D {
		case "get":
			s, err := clipGet()
			if err != nil {
				a.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
				return
			}
			a.send(&wa.Msg{T: "clip", ID: m.ID, D: s, OK: true})
		case "set":
			if err := clipSet(m.Cmd); err != nil {
				a.send(&wa.Msg{T: "err", ID: m.ID, Msg: err.Error()})
				return
			}
			a.send(&wa.Msg{T: "clip", ID: m.ID, OK: true})
		default:
			a.send(&wa.Msg{T: "err", ID: m.ID, Msg: "e30"})
		}
	}()
}
