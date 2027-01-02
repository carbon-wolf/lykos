package common

import "testing"

func TestP2PInitStateCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name          string
		state         string
		wantGz, wantR bool
	}{
		{"empty", "", false, false},
		{"legacy gzip", "gz", true, false},
		{"relay only", P2PRelayOnlyInit, false, true},
		{"gzip and relay", "gz+" + P2PRelayOnlyInit, true, true},
		{"legacy arbitrary state", "other", false, false},
		{"future additive", P2PRelayOnlyInit + "+future", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gz, relay := ParseP2PInitState(tc.state)
			if gz != tc.wantGz || relay != tc.wantR {
				t.Fatalf("ParseP2PInitState(%q) = %v,%v; want %v,%v", tc.state, gz, relay, tc.wantGz, tc.wantR)
			}
		})
	}
	for _, tc := range []struct {
		gzip, relay bool
		state       string
	}{
		{false, false, ""},
		{true, false, "gz"},
		{false, true, P2PRelayOnlyInit},
		{true, true, "gz+" + P2PRelayOnlyInit},
	} {
		t.Run("encode "+tc.state, func(t *testing.T) {
			if got := P2PInitState(tc.gzip, tc.relay); got != tc.state {
				t.Fatalf("P2PInitState(%v,%v) = %q, want %q", tc.gzip, tc.relay, got, tc.state)
			}
		})
	}
	if !P2PRelayOnlyCapable(P2PRelayOnlyCapability) {
		t.Fatal("relay-only capability marker was not recognized")
	}
	for _, state := range []string{"", "gz", "other", P2PRelayOnlyProbe} {
		if P2PRelayOnlyCapable(state) {
			t.Fatalf("state %q falsely claims relay-only capability", state)
		}
	}
}
