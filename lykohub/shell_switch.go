package main

// isShellMessageType reports whether a controller message targets the interactive
// raw shell session (used by the -disable-shell global kill switch).
func isShellMessageType(t string) bool {
	return t == "shell_start" || t == "sin" || t == "shell_stop"
}
