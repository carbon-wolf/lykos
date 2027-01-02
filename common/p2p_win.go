//go:build windows

package common

import (
	"context"
	"net"
	"sort"
	"strings"
	"syscall"
	"time"
)

// newP2PUDPConn 逐个物理网卡实测 STUN：哪块网卡能拿到公网映射就用哪块（同时绕过 Clash Meta TUN），
// 避免猜错网卡绑到企业 VPN 或虚拟交换机上。
func newP2PUDPConn(stunServer string) (*net.UDPConn, error) {
	indices := physicalIfIndices()
	if stunServer != "" {
		for _, idx := range indices {
			c, err := listenWithIf(idx)
			if err != nil {
				continue
			}
			if _, err := StunAddr(c, stunServer, 600*time.Millisecond); err == nil {
				return c, nil
			}
			_ = c.Close()
		}
	}
	for _, idx := range indices {
		if c, err := listenWithIf(idx); err == nil {
			return c, nil
		}
	}
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

// newRelayOnlyP2PUDPConn is used when the controller/node has explicitly
// selected UDP relay. The relay endpoint and its egress are already determined
// by configuration/system routing; binding the first physical interface here
// would break relay-only sessions through loopback or a VPN route.
func newRelayOnlyP2PUDPConn() (*net.UDPConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

func listenWithIf(idx int) (*net.UDPConn, error) {
	lc := &net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			if idx == 0 {
				return nil
			}
			var serr error
			c.Control(func(fd uintptr) {
				// Windows IP_UNICAST_IF 要求网络字节序
				n := (idx&0xff)<<24 | (idx&0xff00)<<8 | (idx&0xff0000)>>8 | (idx&0xff000000)>>24
				serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, int(n))
			})
			return serr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func physicalIfIndices() []int {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []int
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(in.Name)
		if strings.Contains(name, "meta") || strings.Contains(name, "tun") || strings.Contains(name, "tap") ||
			strings.Contains(name, "tailscale") || strings.Contains(name, "vmware") || strings.Contains(name, "vmnet") ||
			strings.Contains(name, "vethernet") {
			continue
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !virtualIP(ip4) {
				out = append(out, in.Index)
				break
			}
		}
	}
	// 把名字像有线以太网的排前面
	sort.Slice(out, func(i, j int) bool {
		return ifScore(ifs, out[i]) < ifScore(ifs, out[j])
	})
	return out
}

func ifScore(ifs []net.Interface, idx int) int {
	name := ""
	for _, in := range ifs {
		if in.Index == idx {
			name = in.Name
		}
	}
	if strings.Contains(name, "以太网") || strings.Contains(strings.ToLower(name), "ethernet") {
		return 0
	}
	return 1
}
