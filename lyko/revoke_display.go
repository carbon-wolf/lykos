package main

import (
	"strings"

	wa "github.com/carbon-wolf/lykos/common"
)

// revoke_display.go keeps only command/history-specific glue for revocation
// display copies. The operation-typed redaction rules themselves live in
// common/redact.go (shared with lykohub/policy.go) so control and hub can no
// longer drift into two implementations. These helpers are display/audit-only:
// the exact original target is always what runRevoke/serverRequest sends.

// redactLongHexForDisplay returns a generic display-only copy (shared
// credential redaction followed by shortening >=32-char hex runs).
func redactLongHexForDisplay(s string) string {
	return wa.RedactLongHexForDisplay(s)
}

// revokeDisplayTarget returns the display-only copy for a revoke target.
func revokeDisplayTarget(target string) string {
	return wa.RevokeDisplayTarget(target)
}

// revokeDisplayText builds a display/error copy for a revoke operation.
func revokeDisplayText(msg, target string) string {
	return wa.RevokeDisplayText(msg, target)
}

// revokeHistoryLineSensitive reports whether a history candidate line must be
// skipped. Case-insensitive revoke spellings and assignment forms
// (revoke="<hex>", revoke=<hex>) are covered, as is any command line carrying a
// complete-key-sized hex run: history is a command-line store, so dropping
// these lines never affects SHA fields or other business output. The hex/run
// primitives come from common/redact.go; only the command-shape check lives in
// this control-side file.
func revokeHistoryLineSensitive(line string) bool {
	trimmed := strings.TrimSpace(line)
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	// Conservative: any input containing a >=32-char contiguous hex run is not
	// admitted, regardless of command spelling/case or how the key is embedded.
	if wa.HasLongHexRun(trimmed, wa.RevokeLongHexRunMin) {
		return true
	}
	first := fields[0]
	canon, ok := canonicalIntentCommand(strings.ToLower(first))
	if !ok || canon != "revoke" {
		// Assignment form without whitespace: revoke=<hex> / revoke="<hex>"
		// (short prefixes below the long-run threshold are also dropped).
		if k := strings.IndexByte(first, '='); k > 0 {
			if strings.ToLower(strings.TrimSpace(first[:k])) == "revoke" {
				val := strings.Trim(strings.TrimSpace(first[k+1:]), `"'`)
				if len(val) >= 8 && wa.AllHexDigits(val) {
					return true
				}
			}
		}
		return false
	}
	for _, f := range fields[1:] {
		f = strings.Trim(f, `"'`)
		if len(f) >= 8 && wa.AllHexDigits(f) {
			return true
		}
	}
	return false
}
