package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

// `lyko generate`: registers a dedicated per-node agent key on lykohub and
// writes a clean runtime config file (`lykod-<label>.json`) that can be paired
// with any official lykod binary (`lykod -config lykod-<label>.json`).

type genOut struct {
	OK        bool   `json:"ok"`
	File      string `json:"file,omitempty"`
	Label     string `json:"label,omitempty"`
	ID        string `json:"id,omitempty"`
	KeyPrefix string `json:"keyPrefix,omitempty"`
	ElapsedMs int64  `json:"elapsedMs,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
	Error     string `json:"error,omitempty"`
}

type lykodConfigOut struct {
	URLs     []string `json:"urls"`
	IPs      []string `json:"ips,omitempty"`
	User     string   `json:"user,omitempty"`
	Pass     string   `json:"pass,omitempty"`
	Token    string   `json:"token"`
	ID       string   `json:"id,omitempty"`
	STUN     string   `json:"stun,omitempty"`
	ReadOnly bool     `json:"readOnly,omitempty"`
	CACert   string   `json:"caCert,omitempty"`
}

func genFail(jsonOut bool, code int, msg string, o genOut) int {
	o.OK = false
	o.ErrorCode = exitCodeToErrCode(code)
	o.Error = msg
	if jsonOut {
		emit(o)
	} else {
		fmt.Fprintln(os.Stderr, "generate failed:", msg)
	}
	return code
}

func runGenerate(o *options, jsonOut bool) int {
	start := time.Now()
	res := genOut{}
	fail := func(code int, msg string) int { return genFail(jsonOut, code, msg, res) }

	if !jsonOut && !o.configSet && os.Getenv("LYKO_NO_PROMPT") == "" && os.Getenv("AGCTL_NO_PROMPT") == "" {
		cancelled, perr := genInteractive(o)
		if perr != nil {
			return fail(exitFailed, perr.Error())
		}
		if cancelled {
			fmt.Println("cancelled")
			return exitOK
		}
	}

	if len(o.urls) == 0 {
		return fail(exitUsage, "no hub URL configured (use --url, LYKO_URL, or ~/.lykos/config.json)")
	}

	tok := ""
	if o.tokSet && o.tok != "" {
		tok = o.tok
	} else {
		kb := make([]byte, 32)
		if _, err := rand.Read(kb); err != nil {
			return fail(exitFailed, "generate key: "+err.Error())
		}
		tok = hex.EncodeToString(kb)
	}

	preLabel := strings.TrimSpace(o.label)
	if preLabel == "" {
		preLabel = o.agent
	}
	if preLabel == "" {
		preLabel = fmt.Sprintf("node-%d", time.Now().Unix())
	}
	res.Label = preLabel
	if len(tok) > 8 {
		res.KeyPrefix = tok[:8]
	} else {
		res.KeyPrefix = tok
	}
	res.ID = o.agent

	c := mustDial(o, jsonOut)
	kid := c.nextID("gk")
	c.send(&wa.Msg{T: "addkey", ID: kid, D: tok, Msg: preLabel})
	km, werr := c.waitMsg("", kid, []string{"addkey", "err"}, 15*time.Second)
	if werr != nil {
		return fail(errCode(werr), "register key on hub: "+werr.Error())
	}
	if km.T == "err" {
		return fail(exitFailed, "register key on hub: "+km.Msg)
	}
	res.Label = km.Msg

	outPath := o.out
	if outPath == "" {
		outPath = "lykod-" + res.Label + ".json"
	}
	outAbs, err := filepath.Abs(outPath)
	if err != nil {
		return fail(exitFailed, err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0o755); err != nil {
		return fail(exitFailed, err.Error())
	}

	caCertOut := o.caCert
	if strings.TrimSpace(caCertOut) != "" {
		abs, aerr := filepath.Abs(caCertOut)
		if aerr != nil {
			return fail(exitFailed, "resolve ca-cert path: "+aerr.Error())
		}
		caCertOut = abs
	}
	cfg := lykodConfigOut{
		URLs:   o.urls,
		IPs:    o.ips,
		User:   o.user,
		Pass:   o.pass,
		Token:  tok,
		ID:     o.agent,
		STUN:   o.stun,
		CACert: caCertOut,
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fail(exitFailed, err.Error())
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(outAbs, raw, 0o600); err != nil {
		return fail(exitFailed, "write config: "+err.Error())
	}

	res.OK = true
	res.File = outAbs
	res.ElapsedMs = time.Since(start).Milliseconds()

	activeAudit.Log(clientAuditEntry{
		Source: "cli", Action: "generate", Target: res.Label,
		GateTier: tierAllow, GateRule: "key-generate", Decision: "auto_allow",
		OK: true, ExitCode: exitOK, ElapsedMs: res.ElapsedMs,
	})

	if jsonOut {
		emit(res)
	} else {
		fmt.Printf("[ok] %s\n  label=%s (key %s...)  id=%s  %dms\n",
			res.File, res.Label, res.KeyPrefix, res.ID, res.ElapsedMs)
		fmt.Printf("  Run on target host: lykod -config %s\n", filepath.Base(res.File))
	}
	return exitOK
}
