package neigh

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	hostA = netip.MustParseAddr("10.0.0.11")
	hostB = netip.MustParseAddr("10.0.0.12")
	macA  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	macB  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b}
)

func noProbe(netip.Addr) error { return nil }

func TestResolve(t *testing.T) {
	t.Run("waits until every address is resolved", func(t *testing.T) {
		var polls int
		r := Resolver{
			Probe: noProbe,
			Table: func(int) (map[netip.Addr]net.HardwareAddr, error) {
				polls++
				table := map[netip.Addr]net.HardwareAddr{hostB: macB}
				if polls >= 3 {
					table[hostA] = macA
				}
				return table, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		macs, err := r.Resolve(ctx, "lo", []netip.Addr{hostA, hostB})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if macs[0].String() != macA.String() || macs[1].String() != macB.String() {
			t.Fatalf("got %v, want [%v %v]", macs, macA, macB)
		}
	})

	t.Run("names unresolved addresses on timeout", func(t *testing.T) {
		r := Resolver{
			Probe: noProbe,
			Table: func(int) (map[netip.Addr]net.HardwareAddr, error) {
				return map[netip.Addr]net.HardwareAddr{hostA: macA}, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()

		_, err := r.Resolve(ctx, "lo", []netip.Addr{hostA, hostB})
		if err == nil {
			t.Fatal("expected an error")
		}
		if !strings.Contains(err.Error(), hostB.String()) || strings.Contains(err.Error(), hostA.String()) {
			t.Fatalf("error should name only %s: %v", hostB, err)
		}
	})

	t.Run("unknown interface", func(t *testing.T) {
		if _, err := NewResolver().Resolve(context.Background(), "nope0", nil); err == nil {
			t.Fatal("expected an error")
		}
	})
}
