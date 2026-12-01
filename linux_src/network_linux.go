//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func physicalNetworks() ([]Network, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, PortalError{"route_unavailable"}
	}
	routes, _ := os.ReadFile("/proc/net/route")
	all := []Network{}
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagPointToPoint != 0 || virtualName(i.Name) {
			continue
		}
		base := filepath.Join("/sys/class/net", i.Name)
		// Real hardware, including a VM's virtio/PCI NIC, has a device link.
		if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
			continue
		}
		typ, _ := os.ReadFile(filepath.Join(base, "type"))
		if strings.TrimSpace(string(typ)) != "1" {
			continue
		}
		_, werr := os.Stat(filepath.Join(base, "wireless"))
		gateway := ""
		metric := int(^uint(0) >> 1)
		for _, line := range strings.Split(string(routes), "\n") {
			f := strings.Fields(line)
			if len(f) < 8 || f[0] != i.Name || f[1] != "00000000" {
				continue
			}
			flags, e := strconv.ParseUint(f[3], 16, 32)
			m, me := strconv.Atoi(f[6])
			if e == nil && me == nil && flags&1 != 0 && m < metric {
				metric = m
				gateway = routeIPv4(f[2])
			}
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, sub, e := net.ParseCIDR(a.String())
			if e != nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
				continue
			}
			all = append(all, Network{Name: i.Name, Index: i.Index, Address: ip.String(), Mask: net.IP(sub.Mask).String(), Gateway: gateway, Hardware: i.HardwareAddr.String(), Metric: metric, Wireless: werr == nil})
		}
	}
	if len(all) == 0 {
		return nil, PortalError{"physical_network_unavailable"}
	}
	return all, nil
}

func networkDialer(n *Network, budget time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: budget}
	if n == nil {
		return d
	} // Used only for localhost development tests.
	d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(n.Address)}
	d.Control = func(network, address string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, n.Name)
		}); err != nil {
			return PortalError{"interface_bind_failed"}
		}
		if errors.Is(bindErr, syscall.EPERM) || errors.Is(bindErr, syscall.EACCES) {
			return PortalError{"interface_bind_denied"}
		}
		if bindErr != nil {
			return PortalError{"interface_bind_failed"}
		}
		return nil
	}
	return d
}
