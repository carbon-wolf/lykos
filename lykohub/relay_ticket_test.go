package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestAuditRelayTicketFailureEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	h := &hub{audit: newHubAuditLogger(path)}
	p := &peer{keyLabel: "ctrl-label", clientIP: "192.0.2.7"}
	m := &wa.Msg{T: "p2p", Agent: "node1", ID: "p2p-r", Cmd: "relay"}

	h.auditRelayTicketFailure("ctrl-ro", p, m, "relay ticket to ctrl failed: queue full")

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var e hubAuditEntry
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatalf("decode audit log: %v (raw=%s)", err, b)
	}
	if e.Event != "relay_ticket_failed" || e.Role != "ctrl-ro" || e.Actor != "ctrl-label" ||
		e.ClientIP != "192.0.2.7" || e.Agent != "node1" || e.Action != "p2p" || e.ReqID != "p2p-r" || e.Reason == "" {
		t.Fatalf("unexpected relay ticket audit entry: %+v", e)
	}
}
