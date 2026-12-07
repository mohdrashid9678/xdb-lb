// Package netif resolves the network interface to attach to.
package netif

import (
	"errors"
	"fmt"
	"net"
)

// Auto selects the interface that carries the default route.
const Auto = "auto"

// Resolve returns the name of an existing interface. An empty name or Auto
// resolves to the interface that carries the default route.
func Resolve(name string) (string, error) {
	if name == "" || name == Auto {
		iface, err := defaultRoute()
		if err != nil {
			return "", fmt.Errorf("auto-detect interface: %w", err)
		}
		return iface, nil
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return "", fmt.Errorf("interface %q: %w", name, err)
	}
	return name, nil
}

// defaultRoute dials UDP to learn the local address the kernel would route
// from; no packet is sent.
func defaultRoute() (string, error) {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "", err
	}
	defer conn.Close()

	local := conn.LocalAddr().(*net.UDPAddr).IP
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.Equal(local) {
				return iface.Name, nil
			}
		}
	}
	return "", errors.New("no interface owns the default route address")
}
