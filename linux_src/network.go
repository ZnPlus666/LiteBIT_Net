package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// No default-route fallback: a failed physical bind must not leak into a TUN.
type Network struct {
	Name, Address, Mask, Gateway, Hardware string
	Index, Metric                          int
	Wireless                               bool
}

func (n Network) key(server string) string {
	ip := net.ParseIP(n.Address).To4()
	maskIP := net.ParseIP(n.Mask).To4()
	if ip == nil || maskIP == nil {
		return ""
	}
	subnet := ip.Mask(net.IPMask(maskIP))
	sum := sha256.Sum256([]byte(strings.Join([]string{server, n.Name, n.Hardware, subnet.String(), n.Mask, n.Gateway}, "|")))
	return hex.EncodeToString(sum[:])
}

func virtualName(name string) bool {
	s := strings.ToLower(name)
	if s == "lo" {
		return true
	}
	for _, prefix := range []string{"tun", "tap", "utun", "tailscale", "wg", "docker", "veth", "virbr", "br-", "zt", "dummy", "sit", "ip6tnl", "ip_vti", "gre", "gretap", "erspan", "ifb", "ppp", "clash", "meta", "eternal"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func sortNetworks(all []Network, server string) {
	u, _ := url.Parse(server)
	peer := net.ParseIP(u.Hostname()).To4()
	onLink := func(n Network) bool {
		ip, mask := net.ParseIP(n.Address).To4(), net.ParseIP(n.Mask).To4()
		return ip != nil && mask != nil && (&net.IPNet{IP: ip.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)}).Contains(peer)
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if onLink(a) != onLink(b) {
			return onLink(a)
		}
		if (a.Gateway != "") != (b.Gateway != "") {
			return a.Gateway != ""
		}
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		if a.Wireless != b.Wireless {
			return !a.Wireless
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Address < b.Address
	})
}

// /proc/net/route encodes IPv4 fields in little-endian hexadecimal.
func routeIPv4(s string) string {
	v, e := strconv.ParseUint(s, 16, 32)
	if e != nil {
		return ""
	}
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)).String()
}
