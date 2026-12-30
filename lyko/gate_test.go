package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEvaluateExec_Tier0ReadOnly(t *testing.T) {
	cases := []string{
		"whoami",
		"hostname",
		"dir C:\\Users",
		"ipconfig /all",
		"netstat -ano",
		"netstat -ano | findstr 443",
		"sc query Spooler",
		"route print",
		"arp -a",
		"Get-Process",
		"Get-Service | Where-Object Status -eq Running",
		"ls -la /var/log",
		"ps aux | grep nginx | wc -l",
		"df -h",
		"free -m",
		"ip addr show",
		"systemctl status sshd",
		"docker ps",
		"find /var/log -name '*.log'",
		`C:\Windows\System32\tasklist.exe /v`,
	}
	for _, cmd := range cases {
		dec := evaluateExec(cmd)
		if dec.Tier != tierAllow {
			t.Errorf("expected Tier 0 allow for %q, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestEvaluateExec_Tier1ConfirmFailClosed(t *testing.T) {
	cases := []struct {
		cmd  string
		want string // expected rule substring (optional)
	}{
		// Shell chaining / redirection / substitution must NEVER auto-allow
		{`dir C:\ && del foo.txt`, "shell-metachar"},
		{`cat /etc/hosts > /tmp/x`, "shell-metachar"},
		{`echo hi >> /etc/hosts`, "shell-metachar"},
		{`ls; rm foo.txt`, "shell-metachar"},
		{`ls || echo fail`, "shell-metachar"},
		{"echo $(whoami)", "shell-metachar"},
		{"echo `whoami`", "shell-metachar"},
		{`echo "hi $(id)"`, "shell-metachar"},
		{`dir C:\ ^& del x`, "shell-metachar"},
		{`echo 'a;b'`, "shell-metachar"},
		{`echo 'x^y'`, "shell-metachar"},
		{"ls\nrm foo", "multiline-script"},
		// Unclosed quotes fail closed
		{`ls "unclosed`, "parse-ambiguous"},
		// Mutating flags on otherwise read-only tools
		{`find /tmp -name "*.log" -delete`, "non-readonly"},
		{`find /tmp -exec rm {} ;`, "shell-metachar"},
		{`find /tmp -exec rm {} +`, "non-readonly"},
		{`ipconfig /flushdns`, "non-readonly"},
		{`sort -o /etc/passwd /tmp/a`, "non-readonly"},
		{`git branch -D main`, "non-readonly"},
		{`git status`, "non-readonly"},
		{`systemctl restart nginx`, "non-readonly"},
		{`sc stop Spooler`, "non-readonly"},
		// Shell wrappers / interpreters / network mutators
		{`powershell -EncodedCommand ZQBjAGgAbwA=`, "non-readonly"},
		{`cmd /c whoami`, "non-readonly"},
		{`bash -c "ls"`, "non-readonly"},
		{`python3 -c "print(1)"`, "non-readonly"},
		{`curl https://example.com`, "non-readonly"},
		{`ls | sh`, "non-readonly"},
		// Sensitive credential paths downgrade even read-only commands
		{`cat ~/.ssh/id_rsa`, "sensitive-path"},
		{`cat /etc/shadow`, "sensitive-path"},
		{`type C:\app\.env`, "sensitive-path"},
		{`Get-Content C:\keys\server.pem`, "sensitive-path"},
	}
	for _, tc := range cases {
		dec := evaluateExec(tc.cmd)
		if dec.Tier != tierConfirm {
			t.Errorf("expected Tier 1 confirm for %q, got tier=%s rule=%s reason=%s", tc.cmd, dec.Tier, dec.Rule, dec.Reason)
			continue
		}
		if tc.want != "" && dec.Rule != tc.want {
			t.Errorf("cmd %q: expected rule %q, got %q (reason=%s)", tc.cmd, tc.want, dec.Rule, dec.Reason)
		}
	}
}

func TestEvaluateExec_Tier2HardDeny(t *testing.T) {
	cases := []string{
		"rm -rf /",
		"rm -rf /*",
		"rm -fr /",
		"ls && rm -rf /",
		"del /f /s /q C:\\*",
		"DEL /S /Q /F C:\\temp\\*",
		"rd /s /q C:\\Windows",
		"format C:",
		"diskpart /s wipe.txt",
		"mkfs.ext4 /dev/sda1",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"vssadmin delete shadows /all /quiet",
		"bcdedit /deletevalue safeboot",
		"wevtutil cl Security",
		"reg delete HKLM\\SYSTEM /f",
		"chmod -R 777 /",
		"shutdown /s /t 0",
		"reboot",
		"Stop-Computer -Force",
		":(){ :|:& };:",
	}
	for _, cmd := range cases {
		dec := evaluateExec(cmd)
		if dec.Tier != tierDeny {
			t.Errorf("expected Tier 2 deny for %q, got tier=%s rule=%s reason=%s", cmd, dec.Tier, dec.Rule, dec.Reason)
		}
	}
}

func TestEvaluateAction(t *testing.T) {
	for _, act := range []string{"sync-delete", "update", "stop", "elevate", "revoke"} {
		dec := evaluateAction(act, "node1")
		if dec.Tier != tierConfirm {
			t.Errorf("action %q: expected confirm, got %s", act, dec.Tier)
		}
	}
	if dec := evaluateAction("ls", "."); dec.Tier != tierAllow {
		t.Errorf("action ls: expected allow, got %s", dec.Tier)
	}
}

func TestMarshalWithSchema(t *testing.T) {
	b, err := marshalWithSchema(errOut{OK: false, ErrorCode: "denied", Error: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid JSON %s: %v", string(b), err)
	}
	if m["schema"] != jsonSchemaVersion {
		t.Fatalf("expected schema=%s, got %v (raw=%s)", jsonSchemaVersion, m["schema"], string(b))
	}
	if m["ok"] != false || m["errorCode"] != "denied" {
		t.Fatalf("unexpected fields: %v", m)
	}
	// Idempotent if schema already present
	if strings.Count(string(b), `"schema"`) != 1 {
		t.Fatalf("duplicate schema key: %s", string(b))
	}
}
