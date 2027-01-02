package common

import "strings"

// P2P path-policy markers carried in existing Msg.State values. Older hubs and
// nodes already understand State as an opaque string and forward it unchanged,
// so no new wire field or message type is introduced.
const (
	// P2PRelayOnlyProbe is sent in ping.State to ask whether the target node
	// can set up a UDP-relay-only P2P session without collecting candidates
	// or probing direct paths.
	P2PRelayOnlyProbe = "p2p-urelay-probe"
	// P2PRelayOnlyCapability is returned in pong.State by a capable node.
	P2PRelayOnlyCapability = "p2p-urelay"
	// P2PRelayOnlyInit marks p2p init as relay-only.
	P2PRelayOnlyInit = "p2p-urelay"
)

// P2PInitState builds the legacy-compatible State value for p2p init/file.
// Gzip keeps its original "gz" meaning; relay-only is additive so an old node
// can never mistake a relay-only request for an ordinary direct-capable one.
func P2PInitState(gzip, relayOnly bool) string {
	parts := make([]string, 0, 2)
	if gzip {
		parts = append(parts, "gz")
	}
	if relayOnly {
		parts = append(parts, P2PRelayOnlyInit)
	}
	return strings.Join(parts, "+")
}

// ParseP2PInitState decodes P2PInitState. Unknown components are ignored so
// future additive flags remain compatible with older peers.
func ParseP2PInitState(state string) (gzip, relayOnly bool) {
	for _, part := range strings.Split(state, "+") {
		switch part {
		case "gz":
			gzip = true
		case P2PRelayOnlyInit:
			relayOnly = true
		}
	}
	return gzip, relayOnly
}

// P2PRelayOnlyCapable reports whether a pong.State advertises the relay-only
// P2P setup capability.
func P2PRelayOnlyCapable(state string) bool {
	return state == P2PRelayOnlyCapability
}
