package common

// WindowsPTYVersion is an exact compatibility marker carried in the existing
// hello version field. It never grants permission to open a terminal.
const WindowsPTYVersion = "3.0+conpty"
