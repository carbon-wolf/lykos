package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestN2aPrivateWindowsFiles(t *testing.T) {
	l := n2Setup(t)
	file := filepath.Join(t.TempDir(), "delivery")
	if err := exportCredential(file, l.ctrl); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{l.reg.keyPath, l.reg.path, file} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		flags, _, err := sd.Control()
		if err != nil || flags&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s inherits parent access", filepath.Base(path))
		}
	}
}
