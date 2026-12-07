package ebpf

import (
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

func testBackends(n int) []netip.Addr {
	backends := make([]netip.Addr, n)
	for i := range backends {
		backends[i] = netip.AddrFrom4([4]byte{192, 168, 1, byte(100 + i)})
	}
	return backends
}

func newTestEngine(tb testing.TB, backends int, opts Options) *Engine {
	tb.Helper()
	if os.Geteuid() != 0 {
		tb.Skip("loading eBPF programs requires root")
	}
	e, err := NewEngine(testBackends(backends), opts)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { e.Close() })
	return e
}

func (e *Engine) send(tb testing.TB, f frame) uint32 {
	tb.Helper()
	verdict, _, err := e.objs.XdpLoadBalancer.Test(f.bytes())
	if err != nil {
		tb.Fatal(err)
	}
	return verdict
}

func (e *Engine) counts(tb testing.TB) []uint64 {
	tb.Helper()
	counts, err := e.PacketCounts()
	if err != nil {
		tb.Fatal(err)
	}
	return counts
}

func sum(counts []uint64) uint64 {
	var total uint64
	for _, c := range counts {
		total += c
	}
	return total
}

func TestVerdicts(t *testing.T) {
	tests := []struct {
		name        string
		frame       frame
		wantVerdict uint32
		wantCounted bool
	}{
		{"tcp", frame{}, xdpPass, true},
		{"tcp with ip options", frame{ipOptions: 8}, xdpPass, true},
		{"udp is passed through", frame{proto: protoUDP}, xdpPass, false},
		{"arp is passed through", frame{etherType: etherTypeARP}, xdpPass, false},
		{"ipv6 is passed through", frame{etherType: etherTypeIPv6}, xdpPass, false},
		{"truncated ip header", frame{truncate: ethHdrLen + ipHdrLen - 1}, xdpDrop, false},
		{"truncated tcp header", frame{truncate: ethHdrLen + ipHdrLen + tcpHdrLen - 1}, xdpDrop, false},
		{"ip header length below minimum", frame{ihl: 4}, xdpDrop, false},
		{"ip header length beyond packet", frame{ihl: 15}, xdpDrop, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEngine(t, 3, Options{})

			if got := e.send(t, tt.frame); got != tt.wantVerdict {
				t.Errorf("verdict = %d, want %d", got, tt.wantVerdict)
			}
			if counted := sum(e.counts(t)) == 1; counted != tt.wantCounted {
				t.Errorf("counted = %v, want %v", counted, tt.wantCounted)
			}
		})
	}
}

func TestFlowStickiness(t *testing.T) {
	const packets = 100
	e := newTestEngine(t, 3, Options{})

	for range packets {
		e.send(t, tcpFrame("10.0.0.2", 55555))
	}

	var hit int
	for _, c := range e.counts(t) {
		switch c {
		case 0:
		case packets:
			hit++
		default:
			t.Fatalf("flow was split across backends: %v", e.counts(t))
		}
	}
	if hit != 1 {
		t.Fatalf("expected exactly one backend to receive the flow, got %v", e.counts(t))
	}
}

func TestFlowDistribution(t *testing.T) {
	const (
		backends  = 3
		clients   = 50
		ports     = 200
		flows     = clients * ports
		tolerance = 0.05
	)
	e := newTestEngine(t, backends, Options{})

	for c := range clients {
		src := netip.AddrFrom4([4]byte{10, 0, byte(c), 2}).String()
		for p := range ports {
			e.send(t, tcpFrame(src, uint16(1024+p)))
		}
	}

	counts := e.counts(t)
	t.Logf("%d flows across %d backends: %v", flows, backends, counts)

	want := float64(flows) / backends
	for i, c := range counts {
		if deviation := (float64(c) - want) / want; deviation < -tolerance || deviation > tolerance {
			t.Errorf("backend %d received %d flows, %.1f%% from the mean %d", i, c, deviation*100, int(want))
		}
	}
}

func TestBackendLimits(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF programs requires root")
	}

	t.Run("none", func(t *testing.T) {
		if _, err := NewEngine(nil, Options{}); err == nil {
			t.Fatal("expected an error for an empty backend list")
		}
	})

	t.Run("maximum", func(t *testing.T) {
		newTestEngine(t, 10, Options{})
	})

	t.Run("above maximum", func(t *testing.T) {
		if _, err := NewEngine(testBackends(11), Options{}); err == nil {
			t.Fatal("expected an error for 11 backends")
		}
	})
}

// BenchmarkDataPlane measures the per-packet cost of the XDP program using
// BPF_PROG_TEST_RUN: the kernel runs the loaded program b.N times on one frame.
func BenchmarkDataPlane(b *testing.B) {
	benchmarks := []struct {
		name  string
		opts  Options
		frame frame
	}{
		{"tcp", Options{}, frame{}},
		{"tcp/tracing", Options{Debug: true}, frame{}},
		{"passthrough/udp", Options{}, frame{proto: protoUDP}},
		{"passthrough/non-ip", Options{}, frame{etherType: etherTypeARP}},
	}

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			e := newTestEngine(b, 3, bm.opts)
			prog := e.objs.XdpLoadBalancer
			pkt := bm.frame.bytes()

			b.ResetTimer()
			verdict, err := prog.Run(&ebpf.RunOptions{Data: pkt, Repeat: uint32(b.N)})
			b.StopTimer()

			if err != nil {
				b.Fatal(err)
			}
			if verdict != xdpPass {
				b.Fatalf("verdict = %d, want XDP_PASS", verdict)
			}
			b.ReportMetric(float64(instructionCount(b, prog)), "insns")
		})
	}
}

func instructionCount(tb testing.TB, prog *ebpf.Program) int {
	tb.Helper()
	info, err := prog.Info()
	if err != nil {
		tb.Fatal(err)
	}
	insns, err := info.Instructions()
	if err != nil {
		tb.Fatal(err)
	}
	return len(insns)
}
