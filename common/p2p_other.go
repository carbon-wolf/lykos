//go:build !windows

package common

import "net"

func newP2PUDPConn(stunServer string) (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}
