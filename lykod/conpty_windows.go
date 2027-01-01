package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	wa "github.com/carbon-wolf/lykos/common"
	"golang.org/x/sys/windows"
)

func (a *agent) terminalVersion() string {
	if a.readOnly || a.noShell {
		return agentVer
	}
	dll := windows.NewLazySystemDLL("kernel32.dll")
	for _, name := range []string{"CreatePseudoConsole", "ResizePseudoConsole", "ClosePseudoConsole"} {
		if dll.NewProc(name).Find() != nil {
			return agentVer
		}
	}
	return wa.WindowsPTYVersion
}

func consoleSize(raw string) (windows.Coord, error) {
	w, h, ok := strings.Cut(raw, ",")
	x, ex := strconv.ParseUint(w, 10, 15)
	y, ey := strconv.ParseUint(h, 10, 15)
	if !ok || ex != nil || ey != nil || x == 0 || y == 0 || x > 1000 || y > 1000 {
		return windows.Coord{}, errors.New("invalid console dimensions")
	}
	return windows.Coord{X: int16(x), Y: int16(y)}, nil
}

// A private job keeps child lifetime tied to the console, including when the
// node's WSS connection disappears. No handles are inherited by the client.
type winConsole struct {
	jobOnce       sync.Once
	mu            sync.Mutex
	pc, job, proc windows.Handle
	in, out       *os.File
	input         chan string
	done          chan struct{}
	stopping      chan struct{}
	once          sync.Once
}

func openConsole(size windows.Coord) (*winConsole, error) {
	input, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer input.Close()
	out, output, err := os.Pipe()
	if err != nil {
		w.Close()
		return nil, err
	}
	defer output.Close()
	p := &winConsole{in: w, out: out, input: make(chan string, 32), done: make(chan struct{}), stopping: make(chan struct{})}
	defer func() {
		if p.proc == 0 {
			w.Close()
			out.Close()
			if p.job != 0 {
				windows.CloseHandle(p.job)
			}
			if p.pc != 0 {
				windows.ClosePseudoConsole(p.pc)
			}
		}
	}()
	if err = windows.CreatePseudoConsole(size, windows.Handle(input.Fd()), windows.Handle(output.Fd()), 0, &p.pc); err != nil {
		return nil, err
	}
	p.job, err = windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(p.job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	// The console attribute takes HPCON itself, whereas JOB_LIST takes an array.
	pc := *(*unsafe.Pointer)(unsafe.Pointer(&p.pc))
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, unsafe.Sizeof(p.pc)); err != nil {
		return nil, err
	}
	const jobList = 0x0002000d // PROC_THREAD_ATTRIBUTE_JOB_LIST
	if err = attrs.Update(jobList, unsafe.Pointer(&p.job), unsafe.Sizeof(p.job)); err != nil {
		return nil, err
	}
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	// Avoid inheriting redirected service/test standard handles.
	si.Flags = windows.STARTF_USESTDHANDLES
	si.ProcThreadAttributeList = attrs.List()
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	app, err := windows.UTF16PtrFromString(filepath.Join(dir, "cmd.exe"))
	if err != nil {
		return nil, err
	}
	args, err := windows.UTF16PtrFromString("cmd.exe /D /Q")
	if err != nil {
		return nil, err
	}
	var pi windows.ProcessInformation
	if err = windows.CreateProcess(app, args, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT, nil, nil, &si.StartupInfo, &pi); err != nil {
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	p.proc = pi.Process
	return p, nil
}

func (p *winConsole) closeJob() { p.jobOnce.Do(func() { windows.CloseHandle(p.job) }) }

func (p *winConsole) stop() {
	p.once.Do(func() {
		close(p.stopping)
		p.closeJob()
	})
}

func (a *agent) stopConsole(id string) bool {
	a.mu.Lock()
	p := a.consoles[id]
	a.mu.Unlock()
	if p == nil {
		return false
	}
	p.stop()
	return true
}

func (a *agent) consoleInput(m *wa.Msg) bool {
	a.mu.Lock()
	p := a.consoles[m.ID]
	a.mu.Unlock()
	if p == nil {
		return m.State != ""
	}
	var err error
	switch m.State {
	case "resize":
		var size windows.Coord
		if size, err = consoleSize(m.D); err == nil {
			p.mu.Lock()
			if p.pc != 0 {
				err = windows.ResizePseudoConsole(p.pc, size)
			}
			p.mu.Unlock()
		}
	case "":
		if len(m.D) > 4096 {
			err = errors.New("oversized console input")
			break
		}
		select {
		case p.input <- m.D:
		case <-p.stopping:
		default:
			err = errors.New("terminal input overloaded")
		}
	default:
		err = errors.New("invalid console input")
	}
	if err != nil {
		p.stop()
		a.sendErr(m.ID, err.Error())
	}
	return true
}

func (a *agent) startConsole(id, raw string) {
	size, err := consoleSize(raw)
	if err != nil || id == "" || a.terminalVersion() != wa.WindowsPTYVersion {
		a.sendErr(id, "invalid or unavailable PTY")
		return
	}
	a.mu.Lock()
	busy := a.consoles[id] != nil || a.shells[id] != nil
	queue, disconnected := a.hiQ, a.wDone
	a.mu.Unlock()
	if busy {
		a.sendErr(id, "duplicate terminal id")
		return
	}
	p, err := openConsole(size)
	if err != nil {
		a.sendErr(id, fmt.Sprintf("create console: %v", err))
		return
	}
	a.mu.Lock()
	if a.consoles == nil {
		a.consoles = make(map[string]*winConsole)
	}
	a.consoles[id] = p
	a.mu.Unlock()
	// Capture the original transport so output can never migrate to a new one.
	go func() {
		p.run(id, queue, disconnected)
		a.mu.Lock()
		if a.consoles[id] == p {
			delete(a.consoles, id)
		}
		a.mu.Unlock()
		close(p.done)
	}()
}

func (p *winConsole) run(id string, queue chan<- []byte, disconnected <-chan struct{}) {
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		for {
			select {
			case <-p.stopping:
				return
			case data := <-p.input:
				if _, err := io.WriteString(p.in, data); err != nil {
					p.stop()
					return
				}
			}
		}
	}()
	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		defer p.out.Close()
		buf := make([]byte, 8192)
		pending := 0
		for {
			n, err := p.out.Read(buf[pending:])
			end := pending + n
			cut := end
			if err == nil {
				for i := end - 1; i >= 0 && end-i < utf8.UTFMax; i-- {
					if utf8.RuneStart(buf[i]) {
						if !utf8.FullRune(buf[i:end]) {
							cut = i
						}
						break
					}
				}
			}
			if cut > 0 {
				frame := wa.EncodeMsg(&wa.Msg{T: "sout", ID: id, D: string(buf[:cut])})
				select {
				case queue <- frame:
				case <-disconnected:
					return
				case <-p.stopping:
					return
				}
			}
			pending = copy(buf, buf[cut:end])
			if err != nil {
				return
			}
		}
	}()
	windows.WaitForSingleObject(p.proc, windows.INFINITE)
	windows.CloseHandle(p.proc)
	p.closeJob()
	p.mu.Lock()
	pc := p.pc
	p.pc = 0
	p.mu.Unlock()
	// ClosePseudoConsole can block on older Windows. The output reader must
	// remain active during close, and its final bytes precede shell_exit.
	windows.ClosePseudoConsole(pc)
	<-outputDone
	p.stop()
	p.in.Close()
	<-inputDone
	select {
	case queue <- wa.EncodeMsg(&wa.Msg{T: "shell_exit", ID: id}):
	case <-disconnected:
	}
}
