package common

// ReadOnlyAllowed reports whether a controller or node message belongs to the
// fail-closed allowlist permitted to read-only credentials (ctrl-ro) and
// read-only nodes (lykod -read-only). Every unlisted message type/command is
// treated as mutating and denied.
//
// Allowed operations are strictly read-only:
//   - hub metadata: list, keys, ctrl
//   - node reads: get, ls, stat, tar (download), jobs, job_poll, job_data, sysinfo
//   - clipboard reads only (clip with D="get"; the D field selects get/set)
//   - p2p diagnostics, session teardown, and file downloads (init/file with Msg="get";
//     confirm/cand/relay only advance an already-established get session)
//   - liveness/handshake: ping, hello_ack
//
// Port forwarding (pf/pfdata/pfend), VNC (vnc/vin), screen capture, shell, exec,
// uploads, clipboard writes, update/elevate/bye and any unknown message are denied.
func ReadOnlyAllowed(m *Msg) bool {
	if m == nil {
		return false
	}
	switch m.T {
	case "list", "keys", "ctrl", "ping", "hello_ack",
		"get", "ls", "stat", "tar",
		"jobs", "job_poll", "job_data", "sysinfo":
		return true
	case GetCancel:
		// A hub cleanup is scoped to a read already in progress. Explicit
		// controller messages of this type are rejected by the hub.
		return m.Agent == "" && m.ID != ""
	case "clip":
		return m.D == "get"
	case "p2p":
		switch m.Cmd {
		case "diag", "stop", "confirm", "cand", "relay":
			return true
		case "init", "file":
			return m.Msg == "get"
		}
		return false
	default:
		return false
	}
}
