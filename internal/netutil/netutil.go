package netutil

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// LocalIPv4Addrs returns up non-loopback IPv4 addresses.
func LocalIPv4Addrs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, append(net.IP(nil), ip4...))
		}
	}
	return ips
}

// ParseCIDRList parses comma-separated CIDRs or single IPs.
func ParseCIDRList(s string) ([]*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	var nets []*net.IPNet
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			p += "/32"
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", p, err)
		}
		if n.IP.To4() == nil {
			return nil, fmt.Errorf("only IPv4 supported: %s", p)
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// TCPOpen checks if a TCP port is open.
func TCPOpen(ip string, port int, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 50 * time.Millisecond
	}
	d := net.Dialer{Timeout: timeout, KeepAlive: -1}
	conn, err := d.Dial("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
