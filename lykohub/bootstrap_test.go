package main

import "testing"

func TestAddrIsLoopback(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{":8082", false},
		{"", false},
		{"8082", false},
		{"0.0.0.0:8082", false},
		{"[::]:8082", false},
		{"192.168.1.10:8082", false},
		{"127.0.0.1:8082", true},
		{"127.0.0.2:8082", true},
		{"localhost:8082", true},
		{"[::1]:8082", true},
	}
	for _, c := range cases {
		if got := addrIsLoopback(c.addr); got != c.want {
			t.Errorf("addrIsLoopback(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}
