// Package neigh resolves the link-layer addresses of on-link IPv4 hosts.
package neigh

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
)

const (
	pollInterval = 50 * time.Millisecond
	// discardPort only has to be routable; nothing needs to listen on it.
	discardPort = 9
)

// resolved are the neighbour states that carry a usable address.
const resolved = netlink.NUD_REACHABLE | netlink.NUD_STALE | netlink.NUD_DELAY |
	netlink.NUD_PROBE | netlink.NUD_PERMANENT

// Table reads the kernel neighbour table of one interface.
type Table func(ifindex int) (map[netip.Addr]net.HardwareAddr, error)

// Resolver finds MAC addresses by triggering ARP and reading the result back.
type Resolver struct {
	Table Table
	Probe func(addr netip.Addr) error
}

// NewResolver returns a Resolver backed by the kernel.
func NewResolver() Resolver {
	return Resolver{Table: kernelTable, Probe: probe}
}

// Resolve returns the MAC address of every address, in order. It fails if any
// address has no neighbour entry on the interface when ctx expires, which is
// the case for hosts that are down or only reachable through a router.
func (r Resolver) Resolve(ctx context.Context, ifaceName string, addrs []netip.Addr) ([]net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface: %w", err)
	}

	for _, addr := range addrs {
		if err := r.Probe(addr); err != nil {
			return nil, fmt.Errorf("probe %s: %w", addr, err)
		}
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		table, err := r.Table(iface.Index)
		if err != nil {
			return nil, fmt.Errorf("read neighbour table: %w", err)
		}
		macs, missing := lookupAll(table, addrs)
		if len(missing) == 0 {
			return macs, nil
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no MAC address on %s for %v: backends must be up and on the same Layer 2 segment", ifaceName, missing)
		case <-ticker.C:
		}
	}
}

func lookupAll(table map[netip.Addr]net.HardwareAddr, addrs []netip.Addr) (macs []net.HardwareAddr, missing []netip.Addr) {
	macs = make([]net.HardwareAddr, len(addrs))
	for i, addr := range addrs {
		mac, ok := table[addr]
		if !ok {
			missing = append(missing, addr)
			continue
		}
		macs[i] = mac
	}
	return macs, missing
}

// probe sends one UDP datagram so the kernel starts ARP resolution.
func probe(addr netip.Addr) error {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, discardPort)))
	if err != nil {
		return err
	}
	defer conn.Close()

	// A refused or unanswered datagram is fine; only the ARP exchange matters.
	_, _ = conn.Write([]byte{0})
	return nil
}

func kernelTable(ifindex int) (map[netip.Addr]net.HardwareAddr, error) {
	neighbours, err := netlink.NeighList(ifindex, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}

	table := make(map[netip.Addr]net.HardwareAddr, len(neighbours))
	for _, n := range neighbours {
		addr, ok := netip.AddrFromSlice(n.IP.To4())
		if !ok || n.State&resolved == 0 || len(n.HardwareAddr) == 0 {
			continue
		}
		table[addr] = n.HardwareAddr
	}
	return table, nil
}
