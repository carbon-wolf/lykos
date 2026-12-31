package main

import "fmt"

// dryRunSupported reports which commands may accept --dry-run.
// Only exec (and its alias run) perform a gate-only preflight. gate-check is
// already a local, side-effect-free preflight and accepts --dry-run as an
// explicit no-op marker so the flag is never silently ignored.
func dryRunSupported(cmd string) bool {
	switch cmd {
	case "exec", "run", "gate-check":
		return true
	default:
		return false
	}
}

// validateDryRun rejects --dry-run on every command that would otherwise dial
// the hub or perform a local mutation. It must run before config loading,
// audit logger setup, dialing or any file/credential side effect.
func validateDryRun(cmd string, o *options) error {
	if o == nil || !o.dryRun || dryRunSupported(cmd) {
		return nil
	}
	target := cmd
	if o.help {
		target = "help"
	} else if cmd == "" {
		target = "interactive REPL"
	}
	return fmt.Errorf("--dry-run is only supported by exec/run (gate-check is already a local preflight); command %q does not support it and was not executed", target)
}
