package main

import (
	"strings"
	"testing"
)

func TestN1ValidateSyncDeleteCLI(t *testing.T) {
	cases := []struct {
		name string
		opts *options
		rest []string
		ok   bool
		want string
	}{
		{name: "no delete", opts: &options{}, rest: []string{"C:\\remote", "C:\\local"}, ok: true},
		{name: "delete alone", opts: &options{deleteExtra: true}, rest: []string{"C:\\remote", "C:\\local"}, want: "-r --sync"},
		{name: "delete without recursive", opts: &options{deleteExtra: true, syncMode: true}, rest: []string{"C:\\remote", "C:\\local"}, want: "-r --sync"},
		{name: "delete without sync", opts: &options{deleteExtra: true, recursive: true}, rest: []string{"C:\\remote", "C:\\local"}, want: "-r --sync"},
		{name: "delete with tar", opts: &options{deleteExtra: true, recursive: true, syncMode: true, tarMode: true}, rest: []string{"C:\\remote", "C:\\local"}, want: "not --tar"},
		{name: "delete without local", opts: &options{deleteExtra: true, recursive: true, syncMode: true}, rest: []string{"C:\\remote"}, want: "explicit local directory"},
		{name: "delete with blank local", opts: &options{deleteExtra: true, recursive: true, syncMode: true}, rest: []string{"C:\\remote", "  "}, want: "explicit local directory"},
		{name: "valid delete", opts: &options{deleteExtra: true, recursive: true, syncMode: true}, rest: []string{"C:\\remote", "C:\\local"}, ok: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSyncDeleteCLI(tc.opts, tc.rest)
			if tc.ok {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestN1SyncDeletePlanGateBindsRootsAndDigest(t *testing.T) {
	plan := &syncPlan{
		Version: syncPlanVersion, Agent: "node-1",
		RemoteRoot: "C:\\remote\\tree", LocalRoot: "C:\\tmp\\local-root",
		RemoteSnapshot: "snap", Items: []syncPlanItem{
			{Action: syncActionDelete, Path: "extra.txt", Size: 3, SHA256: "abc", MTime: 1, Local: "C:\\tmp\\local-root\\extra.txt"},
		},
	}
	plan.PlanSHA256 = plan.digest()
	dec := syncDeletePlanDecision(plan)
	if dec.Tier != tierConfirm || dec.Rule != "sync-delete" {
		t.Fatalf("unexpected gate decision: %+v", dec)
	}
	for _, want := range []string{"C:\\remote\\tree", "C:\\tmp\\local-root", plan.PlanSHA256, "delete=1", "download=0"} {
		if !strings.Contains(dec.Cmd, want) {
			t.Fatalf("gate target %q does not bind %q", dec.Cmd, want)
		}
	}
	if !strings.Contains(dec.Reason, "1 planned extra file") {
		t.Fatalf("gate reason does not describe plan: %q", dec.Reason)
	}
	// The display-copy helper must not alter the decision used for approval.
	orig := dec
	_ = RedactGateForOutput(dec)
	if dec.Cmd != orig.Cmd || dec.Reason != orig.Reason {
		t.Fatalf("display redaction mutated the gate decision")
	}
}
