package main

import "testing"

// TestFieldR1JoinRemoteSeparator covers a real Linux-node failure: a Windows
// controller joined POSIX remote roots with '\', so `put -r ... remote/up1`
// committed files literally named `remote/up1\a.bin` instead of `remote/up1/a.bin`.
func TestFieldR1JoinRemoteSeparator(t *testing.T) {
	cases := []struct {
		name, root, rel, want string
	}{
		{name: "preserve root spaces", root: "/tmp/a ", rel: "leaf", want: "/tmp/a /leaf"},
		{
			name: "POSIX absolute root with nested relative path",
			root: "/tmp/lykos-r1-iso/remote/up1",
			rel:  "sub/a.bin",
			want: "/tmp/lykos-r1-iso/remote/up1/sub/a.bin",
		},
		{
			name: "POSIX relative root with Windows-style relative input",
			root: "remote/up1",
			rel:  `sub\a.bin`,
			want: "remote/up1/sub/a.bin",
		},
		{
			name: "POSIX filesystem root keeps its leading slash",
			root: "/",
			rel:  "tmp/a.bin",
			want: "/tmp/a.bin",
		},
		{
			name: "POSIX root normalizes Windows-style relative separators",
			root: "/tmp/remote",
			rel:  `odd\name.txt`,
			want: "/tmp/remote/odd/name.txt",
		},
		{
			name: "Windows drive root keeps backslashes",
			root: `C:\remote\tree`,
			rel:  "sub/a.txt",
			want: `C:\remote\tree\sub\a.txt`,
		},
		{
			name: "Windows drive root with forward slashes is normalized",
			root: "C:/remote/tree/",
			rel:  "sub/a.txt",
			want: `C:\remote\tree\sub\a.txt`,
		},
		{
			name: "UNC root keeps backslashes",
			root: `\\server\share\tree`,
			rel:  "sub/a.txt",
			want: `\\server\share\tree\sub\a.txt`,
		},
		{
			name: "relative Windows-style root keeps backslashes",
			root: `remote\tree`,
			rel:  "sub/a.txt",
			want: `remote\tree\sub\a.txt`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := joinRemote(tc.root, tc.rel); got != tc.want {
				t.Fatalf("joinRemote(%q, %q) = %q, want %q", tc.root, tc.rel, got, tc.want)
			}
		})
	}
}
