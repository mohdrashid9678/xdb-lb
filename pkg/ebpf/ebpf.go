// Package ebpf loads the XDP data plane and programs its maps.
package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf ../../bpf/xdp.c -- -Wall -Werror -I/usr/include/bpf -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/mohdrashid9678/xdb-lb/pkg/maglev"
)

// Service is a virtual address and the backends that serve it.
type Service struct {
	VIP      netip.AddrPort
	Backends []Backend
}

// Backend is a server on the same Layer 2 segment as the balancer.
type Backend struct {
	Addr netip.Addr
	MAC  net.HardwareAddr
	// Weight is the backend's share of new flows relative to the others.
	Weight int
}

// Options are fixed for the lifetime of the loaded program.
type Options struct {
	// Debug traces every packet to the kernel trace pipe.
	Debug bool
}

type Engine struct {
	objs     bpfObjects
	link     link.Link
	backends int
}

func NewEngine(svc Service, opts Options) (*Engine, error) {
	if err := svc.validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	spec, err := loadSpec(svc.VIP, opts)
	if err != nil {
		return nil, err
	}
	if max := backendCapacity(spec); len(svc.Backends) > max {
		return nil, fmt.Errorf("%d backends configured, at most %d supported", len(svc.Backends), max)
	}

	e := &Engine{backends: len(svc.Backends)}
	if err := spec.LoadAndAssign(&e.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load bpf objects: %+v", ve)
		}
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}

	if err := e.program(svc.Backends); err != nil {
		e.objs.Close()
		return nil, err
	}
	return e, nil
}

func (s Service) validate() error {
	if !s.VIP.Addr().Is4() || s.VIP.Port() == 0 {
		return fmt.Errorf("invalid virtual address %q: want IPv4 and a non-zero port", s.VIP)
	}
	if len(s.Backends) == 0 {
		return errors.New("no backends")
	}
	for _, b := range s.Backends {
		if !b.Addr.Is4() {
			return fmt.Errorf("backend %s: not IPv4", b.Addr)
		}
		if len(b.MAC) != len(bpfBackend{}.Mac) {
			return fmt.Errorf("backend %s: invalid MAC address %q", b.Addr, b.MAC)
		}
		if b.Weight < 1 {
			return fmt.Errorf("backend %s: weight %d, want at least 1", b.Addr, b.Weight)
		}
	}
	return nil
}

func loadSpec(vip netip.AddrPort, opts Options) (*ebpf.CollectionSpec, error) {
	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("load bpf spec: %w", err)
	}

	var debug uint8
	if opts.Debug {
		debug = 1
	}
	constants := map[string]any{
		"vip":           networkOrder32(vip.Addr()),
		"vip_port":      networkOrder16(vip.Port()),
		"debug_enabled": debug,
	}
	for name, value := range constants {
		if err := spec.Variables[name].Set(value); err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
	}
	return spec, nil
}

// networkOrder32 returns the value whose in-memory bytes are the address in
// network byte order, whatever the host endianness.
func networkOrder32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.NativeEndian.Uint32(b[:])
}

func networkOrder16(port uint16) uint16 {
	return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, port))
}

// Attach links the program to the interface in the given mode.
func (e *Engine) Attach(ifaceName string, mode AttachMode) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("lookup interface: %w", err)
	}

	flags, ok := attachFlags[mode]
	if !ok {
		return fmt.Errorf("unknown XDP mode %q", mode)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   e.objs.XdpLoadBalancer,
		Interface: iface.Index,
		Flags:     flags,
	})
	if err != nil {
		return fmt.Errorf("attach XDP (%s mode): %w", mode, err)
	}

	e.link = l
	return nil
}

// Close detaches the program and releases its maps.
func (e *Engine) Close() error {
	var linkErr error
	if e.link != nil {
		linkErr = e.link.Close()
	}
	return errors.Join(linkErr, e.objs.Close())
}

// PacketCounts returns the packets forwarded per backend, in config order.
func (e *Engine) PacketCounts() ([]uint64, error) {
	counts := make([]uint64, e.backends)
	for i := range counts {
		if err := e.objs.BackendStats.Lookup(uint32(i), &counts[i]); err != nil {
			return nil, fmt.Errorf("read counter %d: %w", i, err)
		}
	}
	return counts, nil
}

func backendCapacity(spec *ebpf.CollectionSpec) int {
	return int(spec.Variables["backends"].Size()) / binary.Size(bpfBackend{})
}

// program writes the backends and the Maglev table that spreads flows over
// them. A backend's id is its position in the list.
func (e *Engine) program(backends []Backend) error {
	entries := make([]bpfBackend, int(e.objs.Backends.Size())/binary.Size(bpfBackend{}))
	shares := make([]maglev.Backend, len(backends))
	for i, b := range backends {
		entries[i].Ip = networkOrder32(b.Addr)
		copy(entries[i].Mac[:], b.MAC)

		addr := b.Addr.As4()
		shares[i] = maglev.Backend{Key: uint64(binary.BigEndian.Uint32(addr[:])), Weight: b.Weight}
	}
	if err := e.objs.Backends.Set(entries); err != nil {
		return fmt.Errorf("write backends: %w", err)
	}

	table, err := maglev.Table(int(e.objs.Ring.Size()), shares)
	if err != nil {
		return fmt.Errorf("build lookup table: %w", err)
	}
	ring := make([]uint8, len(table))
	for slot, id := range table {
		ring[slot] = uint8(id)
	}
	if err := e.objs.Ring.Set(ring); err != nil {
		return fmt.Errorf("write lookup table: %w", err)
	}
	return nil
}
