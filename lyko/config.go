package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type clientFileConfig struct {
	URLs           []string `json:"urls,omitempty"`
	IPs            []string `json:"ips,omitempty"`
	User           string   `json:"user,omitempty"`
	Pass           string   `json:"pass,omitempty"`
	Tok            string   `json:"token,omitempty"`
	Agent          string   `json:"agent,omitempty"`
	STUN           string   `json:"stun,omitempty"`
	AuditLog       string   `json:"auditLog,omitempty"`
	ShellRecordDir string   `json:"shellRecordDir,omitempty"`
	CACert         string   `json:"caCert,omitempty"`
	Insecure       bool     `json:"insecure,omitempty"`
}

func defaultLykoConfigPath() string {
	if p := os.Getenv("LYKO_CONFIG"); p != "" {
		return p
	}
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return "lyko.json"
	}
	return filepath.Join(h, ".lykos", "config.json")
}

func loadClientConfig(explicitPath string) (*clientFileConfig, error) {
	path := explicitPath
	if path == "" {
		path = defaultLykoConfigPath()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if explicitPath != "" {
			return nil, err
		}
		return nil, nil
	}
	var cfg clientFileConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// applyConfigAndEnv populates options from defaults -> config file -> env vars
// without overwriting values already passed via CLI flags.
func applyConfigAndEnv(o *options) error {
	def := privateDefaults()
	fc, err := loadClientConfig(o.configPath)
	if err != nil {
		return err
	}

	pickSlice := func(cur, flagDef []string, envKey string, fileVal, privVal []string) []string {
		if len(cur) > 0 {
			return cur
		}
		if v := os.Getenv(envKey); v != "" {
			return splitCSV(v)
		}
		if len(fileVal) > 0 {
			return append([]string(nil), fileVal...)
		}
		if len(privVal) > 0 {
			return append([]string(nil), privVal...)
		}
		return flagDef
	}
	pickStr := func(cur string, envKeys []string, fileVal, privVal string) string {
		if cur != "" {
			return cur
		}
		for _, k := range envKeys {
			if v := os.Getenv(k); v != "" {
				return v
			}
		}
		if fileVal != "" {
			return fileVal
		}
		return privVal
	}

	var fcURLs, fcIPs []string
	var fcUser, fcPass, fcTok, fcAgent, fcSTUN, fcAudit, fcShellRecord, fcCA string
	var fcInsecure bool
	if fc != nil {
		fcURLs, fcIPs = fc.URLs, fc.IPs
		fcUser, fcPass, fcTok = fc.User, fc.Pass, fc.Tok
		fcAgent, fcSTUN, fcAudit = fc.Agent, fc.STUN, fc.AuditLog
		fcShellRecord = fc.ShellRecordDir
		fcCA, fcInsecure = fc.CACert, fc.Insecure
	}

	o.urls = pickSlice(o.urls, nil, "LYKO_URL", fcURLs, def.URLs)
	o.ips = pickSlice(o.ips, nil, "LYKO_IP", fcIPs, def.IPs)
	o.user = pickStr(o.user, []string{"LYKO_USER"}, fcUser, def.User)
	o.pass = pickStr(o.pass, []string{"LYKO_PASS"}, fcPass, def.Pass)
	if !o.tokSet {
		o.tok = pickStr(o.tok, []string{"LYKO_TOKEN", "LYKO_TOK"}, fcTok, def.Tok)
	}
	o.agent = pickStr(o.agent, []string{"LYKO_AGENT", "AGCTL_AGENT"}, fcAgent, "")
	o.stun = pickStr(o.stun, []string{"LYKO_STUN"}, fcSTUN, def.STUN)
	o.auditLog = pickStr(o.auditLog, []string{"LYKO_AUDIT_LOG"}, fcAudit, defaultAuditLogPath())
	o.shellRecordDir = pickStr(o.shellRecordDir, []string{"LYKO_SHELL_RECORD_DIR"}, fcShellRecord, defaultShellRecordDir())
	o.caCert = pickStr(o.caCert, []string{"LYKO_CA_CERT"}, fcCA, "")
	if !o.insecureSet {
		if v, ok := os.LookupEnv("LYKO_INSECURE"); ok && strings.TrimSpace(v) != "" {
			if b, perr := strconv.ParseBool(strings.TrimSpace(v)); perr == nil {
				o.insecure = b
			}
		} else if fcInsecure {
			o.insecure = true
		}
	}
	if o.insecure && o.caCert != "" {
		return fmt.Errorf("conflicting TLS options: ca-cert (%s) cannot be combined with insecure", o.caCert)
	}
	if o.insecure {
		fmt.Fprintln(os.Stderr, "WARNING: hub certificate verification disabled (--insecure / LYKO_INSECURE)")
	}

	activeSTUNAddr = resolveSTUNAddr(o.stun, o.ips, o.urls)
	return nil
}

// resolveSTUNAddr resolves STUN/UDP relay host:port from explicit value or hub IP/URL.
func resolveSTUNAddr(explicit string, ips, urls []string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		if _, _, err := net.SplitHostPort(s); err == nil {
			return s
		}
		return net.JoinHostPort(s, "3478")
	}
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			return net.JoinHostPort(ip, "3478")
		}
	}
	for _, u := range urls {
		h := strings.TrimSpace(u)
		if i := strings.Index(h, "://"); i >= 0 {
			h = h[i+3:]
		}
		if i := strings.IndexByte(h, '/'); i >= 0 {
			h = h[:i]
		}
		if host, _, err := net.SplitHostPort(h); err == nil && host != "" {
			return net.JoinHostPort(host, "3478")
		}
		if h != "" {
			return net.JoinHostPort(h, "3478")
		}
	}
	return ""
}
