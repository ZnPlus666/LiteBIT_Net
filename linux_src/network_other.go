//go:build !linux

package main

import (
	"net"
	"time"
)

func physicalNetworks() ([]Network, error) { return nil, PortalError{"linux_required"} }
func networkDialer(n *Network, budget time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: budget}
	if n != nil {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(n.Address)}
	}
	return d
}
