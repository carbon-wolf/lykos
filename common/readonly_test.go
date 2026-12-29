package common

import "testing"

func TestReadOnlyAllowedFailClosed(t *testing.T) {
	if ReadOnlyAllowed(nil) {
		t.Fatal("nil message must be denied")
	}
	allowed := []*Msg{
		{T: "list"},
		{T: "keys"},
		{T: "ctrl"},
		{T: "ping"},
		{T: "hello_ack"},
		{T: "get", Path: "a"},
		{T: "ls", Path: "."},
		{T: "stat", Path: "a"},
		{T: "tar", Path: "dir"},
		{T: "jobs"},
		{T: "job_poll"},
		{T: "job_data"},
		{T: "sysinfo"},
		{T: "clip", D: "get"},
		{T: "p2p", Cmd: "diag"},
		{T: "p2p", Cmd: "stop"},
		{T: "p2p", Cmd: "confirm"},
		{T: "p2p", Cmd: "cand"},
		{T: "p2p", Cmd: "relay"},
		{T: "p2p", Cmd: "init", Msg: "get"},
		{T: "p2p", Cmd: "file", Msg: "get"},
	}
	for _, m := range allowed {
		if !ReadOnlyAllowed(m) {
			t.Errorf("expected read-only allowed: %+v", m)
		}
	}
	denied := []*Msg{
		{T: "exec"},
		{T: "exec_async"},
		{T: "shell_start"},
		{T: "sin"},
		{T: "shell_stop"},
		{T: "kill"},
		{T: "job_kill"},
		{T: "put"},
		{T: "tarput"},
		{T: "fchunk"},
		{T: "fend"},
		{T: "chtimes"},
		{T: "pf", Cmd: "dial"},
		{T: "pf", Cmd: "rlisten"},
		{T: "pf", Cmd: "rstop"},
		{T: "pf", Cmd: "ack"},
		{T: "pfdata"},
		{T: "pfend", Cmd: "rst"},
		{T: "vnc", Cmd: "start"},
		{T: "vnc", Cmd: "stop"},
		{T: "vnc", Cmd: "refresh"},
		{T: "vin"},
		{T: "screenshot"},
		{T: "clip", D: "set", Cmd: "text"},
		{T: "clip", Cmd: "get"}, // 操作类型在 D；未知 D 必须拒绝
		{T: "clip"},
		{T: "p2p", Cmd: "init", Msg: "put"},
		{T: "p2p", Cmd: "file", Msg: "put"},
		{T: "p2p", Cmd: "init"},
		{T: "p2p", Cmd: "file"},
		{T: "p2p", Cmd: "unknown"},
		{T: "update_stage"},
		{T: "update_apply"},
		{T: "elevate"},
		{T: "bye"},
		{T: "addkey"},
		{T: "revoke"},
		{T: ""},
		{T: "unknown-future-type"},
	}
	for _, m := range denied {
		if ReadOnlyAllowed(m) {
			t.Errorf("expected read-only denied: %+v", m)
		}
	}
}
