package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Bind the child at creation. Assigning after Start leaves a window in
// which descendants can escape cleanup. Never fall back to an unbound run.
type managedProcess struct {
	mu          sync.Mutex
	group, root windows.Handle
	out, stderr *os.File
	cancelled   bool
}

func launchManaged(command string) (*managedProcess, error) {
	group, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	p := &managedProcess{group: group}
	defer func() {
		if p.root == 0 {
			windows.CloseHandle(group)
			if p.out != nil {
				p.out.Close()
			}
			if p.stderr != nil {
				p.stderr.Close()
			}
		}
	}()
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(group, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	defer stdin.Close()
	var stdout, stderr *os.File
	p.out, stdout, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	defer stdout.Close()
	p.stderr, stderr, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	handles := [3]windows.Handle{}
	self := windows.CurrentProcess()
	for i, f := range []*os.File{stdin, stdout, stderr} {
		err = windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &handles[i], 0, true, windows.DUPLICATE_SAME_ACCESS)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(handles[i])
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	const jobList = 0x0002000d
	if err = attrs.Update(jobList, unsafe.Pointer(&group), unsafe.Sizeof(group)); err != nil {
		return nil, err
	}
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); err != nil {
		return nil, err
	}
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = handles[0], handles[1], handles[2]
	si.ProcThreadAttributeList = attrs.List()
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	app, err := windows.UTF16PtrFromString(filepath.Join(dir, "cmd.exe"))
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{"cmd.exe", "/d", "/s", "/c", command}))
	if err != nil {
		return nil, err
	}
	var pi windows.ProcessInformation
	err = windows.CreateProcess(app, line, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_NO_WINDOW, nil, nil, &si.StartupInfo, &pi)
	runtime.KeepAlive(handles)
	runtime.KeepAlive(group)
	if err != nil {
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	p.root = pi.Process
	return p, nil
}

func (p *managedProcess) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.group == 0 || p.cancelled {
		return
	}
	p.cancelled = true
	if windows.TerminateJobObject(p.group, 1) != nil {
		// Last-handle close still requests termination but cannot prove it.
		windows.CloseHandle(p.group)
		p.group = 0
	}
}

func (p *managedProcess) wait() (int, bool, bool) {
	status, err := windows.WaitForSingleObject(p.root, windows.INFINITE)
	var code uint32
	exited := err == nil && status == windows.WAIT_OBJECT_0 && windows.GetExitCodeProcess(p.root, &code) == nil
	windows.CloseHandle(p.root)
	p.mu.Lock()
	group, stopped := p.group, p.cancelled
	p.group = 0
	p.mu.Unlock()
	if group == 0 {
		return 1, stopped, false
	}
	defer windows.CloseHandle(group)
	// The root may exit before its children. Enforce the same boundary on
	// normal completion, then verify the kernel's active process count.
	_ = windows.TerminateJobObject(group, 1)
	type accounting struct {
		Times                             [4]int64
		Faults, Total, Active, Terminated uint32
	}
	var info accounting
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		if windows.QueryInformationJobObject(group, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) != nil {
			break
		}
		if info.Active == 0 {
			return int(code), stopped, exited
		}
	}
	return 1, stopped, false
}
