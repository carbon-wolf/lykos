//go:build windows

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

// appCfg holds runtime connection parameters for lykod.
// Precedence: CLI flags > environment variables (LYKOD_*) > config JSON file > embedded defaults (if any).
type appCfg struct {
	URL        []string `json:"urls,omitempty"`
	IP         []string `json:"ips,omitempty"`
	User       string   `json:"user,omitempty"`
	Pass       string   `json:"pass,omitempty"`
	Tok        string   `json:"token,omitempty"`
	ID         string   `json:"id,omitempty"`
	STUN       string   `json:"stun,omitempty"`
	ReadOnly   bool     `json:"readOnly,omitempty"`
	AllowShell *bool    `json:"allowShell,omitempty"`
	CACert     string   `json:"caCert,omitempty"`
	Insecure   bool     `json:"insecure,omitempty"`
}

func defaultLykodConfigPaths() []string {
	var paths []string
	if p := os.Getenv("LYKOD_CONFIG"); p != "" {
		paths = append(paths, p)
	}
	paths = append(paths, "lykod.json")
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, filepath.Join(filepath.Dir(exe), "lykod.json"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		paths = append(paths, filepath.Join(pd, "lykos", "lykod.json"))
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		paths = append(paths, filepath.Join(h, ".lykos", "lykod.json"))
	}
	return paths
}

func loadCfgFile(explicitPath string) (*appCfg, error) {
	paths := defaultLykodConfigPaths()
	if explicitPath != "" {
		paths = []string{explicitPath}
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			if explicitPath != "" {
				return nil, err
			}
			continue
		}
		var c appCfg
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		return &c, nil
	}
	return nil, nil
}

func loadCfg(explicitPath string) (*appCfg, error) {
	merged := &appCfg{}
	if emb, err := loadEmbeddedCfg(); err == nil && emb != nil {
		*merged = *emb
	}
	if fc, err := loadCfgFile(explicitPath); err != nil {
		return nil, err
	} else if fc != nil {
		if len(fc.URL) > 0 {
			merged.URL = fc.URL
		}
		if len(fc.IP) > 0 {
			merged.IP = fc.IP
		}
		if fc.User != "" {
			merged.User = fc.User
		}
		if fc.Pass != "" {
			merged.Pass = fc.Pass
		}
		if fc.Tok != "" {
			merged.Tok = fc.Tok
		}
		if fc.ID != "" {
			merged.ID = fc.ID
		}
		if fc.STUN != "" {
			merged.STUN = fc.STUN
		}
		if fc.ReadOnly {
			merged.ReadOnly = true
		}
		if fc.AllowShell != nil {
			merged.AllowShell = fc.AllowShell
		}
		if fc.CACert != "" {
			merged.CACert = fc.CACert
		}
		if fc.Insecure {
			merged.Insecure = true
		}
	}
	// Environment variable overrides
	if v := os.Getenv("LYKOD_URL"); v != "" {
		merged.URL = csv(v)
	}
	if v := os.Getenv("LYKOD_IP"); v != "" {
		merged.IP = csv(v)
	}
	if v := os.Getenv("LYKOD_USER"); v != "" {
		merged.User = v
	}
	if v := os.Getenv("LYKOD_PASS"); v != "" {
		merged.Pass = v
	}
	if v := os.Getenv("LYKOD_TOKEN"); v != "" {
		merged.Tok = v
	} else if v := os.Getenv("LYKOD_TOK"); v != "" {
		merged.Tok = v
	}
	if v := os.Getenv("LYKOD_ID"); v != "" {
		merged.ID = v
	}
	if v := os.Getenv("LYKOD_STUN"); v != "" {
		merged.STUN = v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("LYKOD_READ_ONLY"))); v == "1" || v == "true" || v == "yes" {
		merged.ReadOnly = true
	}
	if v := strings.TrimSpace(os.Getenv("LYKOD_ALLOW_SHELL")); v != "" {
		b, perr := strconv.ParseBool(v)
		if perr != nil {
			return nil, fmt.Errorf("invalid LYKOD_ALLOW_SHELL %q: must be boolean (true/false)", v)
		}
		merged.AllowShell = &b
	}
	if v := os.Getenv("LYKOD_CA_CERT"); v != "" {
		merged.CACert = v
	}
	if v, ok := os.LookupEnv("LYKOD_INSECURE"); ok && strings.TrimSpace(v) != "" {
		if b, perr := strconv.ParseBool(strings.TrimSpace(v)); perr == nil {
			merged.Insecure = b
		}
	}
	return merged, nil
}

// resolveAllowShell applies the precedence default(true) < config/env < CLI -no-shell.
// -no-shell 只能收紧，不能反向开启被配置禁用的 shell。
func resolveAllowShell(cfg *appCfg, noShellFlag bool) bool {
	allow := true
	if cfg != nil && cfg.AllowShell != nil {
		allow = *cfg.AllowShell
	}
	if noShellFlag {
		return false
	}
	return allow
}

// deriveSTUNAddr returns explicit stun if set, otherwise derives <first-ip-or-url-host>:3478.
func deriveSTUNAddr(explicit string, ips, urls []string) string {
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
