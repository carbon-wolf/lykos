//go:build windows

package main

import (
	"os"
	"time"
)

// Public build lifecycle hooks.
// Transparent, standard service/CLI behavior only:
//   - No embedded anti-analysis markers
//   - No silent privilege escalation (only elevates when explicitly passed -elevate)
//   - No binary self-deletion on exit/ttl

func onAgentInit() {}

func loadEmbeddedCfg() (*appCfg, error) {
	return nil, nil
}

func maybeAutoElevate(explicit bool) {
	if !explicit {
		return
	}
	st := tokenState()
	if !st.Elevated && st.AdminGroup {
		params := buildParams(os.Args[1:])
		if runasSelf(params) {
			time.Sleep(150 * time.Millisecond)
			os.Exit(0)
		}
	}
}

func onAgentShutdown() {
	// Clean exit without deleting binary.
}
