//go:build !windows

package common

import "net"

func newP2PUDPConn(stunServer string) (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

// newRelayOnlyP2PUDPConn follows the system route. Unlike Windows direct-path
// socket selection it is not pinned to a physical interface.
func newRelayOnlyP2PUDPConn() (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}
