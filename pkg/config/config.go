// Package config loads and validates the load balancer configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
)

type Config struct {
	Interface string
	// VIP is the virtual address and TCP port clients connect to.
	VIP      netip.AddrPort
	Backends []netip.Addr
}

type file struct {
	Interface string   `json:"interface"`
	VIP       string   `json:"vip"`
	Port      uint16   `json:"port"`
	Backends  []string `json:"backends"`
}

// Load reads and validates the configuration at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a JSON configuration. It reports every problem,
// not just the first.
func Parse(raw []byte) (*Config, error) {
	var f file
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	vip, vipErr := parseVIP(f.VIP, f.Port)
	backends, backendErrs := parseBackends(f.Backends, vip.Addr())
	if err := errors.Join(vipErr, backendErrs); err != nil {
		return nil, fmt.Errorf("invalid configuration:\n%w", err)
	}
	return &Config{Interface: f.Interface, VIP: vip, Backends: backends}, nil
}

func parseVIP(vip string, port uint16) (netip.AddrPort, error) {
	if vip == "" {
		return netip.AddrPort{}, errors.New("  vip: required")
	}
	addr, err := parseIPv4(vip)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("  vip: %w", err)
	}
	if port == 0 {
		return netip.AddrPort{}, errors.New("  port: required, 1 to 65535")
	}
	return netip.AddrPortFrom(addr, port), nil
}

func parseBackends(in []string, vip netip.Addr) ([]netip.Addr, error) {
	if len(in) == 0 {
		return nil, errors.New("  backends: at least one backend is required")
	}

	var errs []error
	addrs := make([]netip.Addr, 0, len(in))
	seen := make(map[netip.Addr]int, len(in))
	for i, s := range in {
		addr, err := parseIPv4(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("  backends[%d]: %w", i, err))
			continue
		}
		if addr == vip {
			errs = append(errs, fmt.Errorf("  backends[%d]: %q is the vip", i, s))
			continue
		}
		if first, dup := seen[addr]; dup {
			errs = append(errs, fmt.Errorf("  backends[%d]: %q duplicates backends[%d]", i, s, first))
			continue
		}
		seen[addr] = i
		addrs = append(addrs, addr)
	}
	return addrs, errors.Join(errs...)
}

func parseIPv4(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", s)
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not IPv4", s)
	}
	return addr, nil
}
