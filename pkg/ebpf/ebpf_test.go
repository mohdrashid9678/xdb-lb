package ebpf

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	xdpDrop = 1
	xdpPass = 2
	xdpTx   = 3
)

func testService(backends int) Service {
	svc := Service{VIP: testVIP, Backends: make([]Backend, backends)}
	for i := range svc.Backends {
		svc.Backends[i] = Backend{
			Addr:   netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(11 + i)}),
			MAC:    net.HardwareAddr{0x02, 0, 0, 0, 0xbe, byte(i)},
			Weight: 1,
		}
	}
	return svc
}

func newTestEngine(tb testing.TB, backends int, opts Options) *Engine {
	tb.Helper()
	return newServiceEngine(tb, testService(backends), opts)
}

func newServiceEngine(tb testing.TB, svc Service, opts Options) *Engine {
	tb.Helper()
	if os.Geteuid() != 0 {
		tb.Skip("loading eBPF programs requires root")
	}
	e, err := NewEngine(svc, opts)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { e.Close() })
	return e
}

// send runs the program on the frame and returns its verdict and the frame
// as the program left it.
func (e *Engine) send(tb testing.TB, f frame) (uint32, []byte) {
	tb.Helper()
	verdict, out, err := e.objs.XdpLoadBalancer.Test(f.bytes())
	if err != nil {
		tb.Fatal(err)
	}
	return verdict, out
}

func (e *Engine) counts(tb testing.TB) []uint64 {
	tb.Helper()
	counts, err := e.PacketCounts()
	if err != nil {
		tb.Fatal(err)
	}
	return counts
}

func TestVerdicts(t *testing.T) {
	other := netip.MustParseAddr("10.0.0.1")

	tests := []struct {
		name  string
		frame frame
		want  uint32
	}{
		{"tcp to the service", frame{}, xdpTx},
		{"tcp to the service with ip options", frame{ipOptions: 8}, xdpTx},
		{"tcp to another address", frame{dst: other}, xdpPass},
		{"tcp to another port", frame{dport: 22}, xdpPass},
		{"udp to the service", frame{proto: protoUDP}, xdpPass},
		{"fragment", frame{fragOff: 0x2000}, xdpPass},
		{"later fragment", frame{fragOff: 0x00b9}, xdpPass},
		{"arp", frame{etherType: etherTypeARP}, xdpPass},
		{"ipv6", frame{etherType: etherTypeIPv6}, xdpPass},
		{"truncated ip header", frame{truncate: ethHdrLen + ipHdrLen - 1}, xdpDrop},
		{"truncated tcp header", frame{truncate: ethHdrLen + ipHdrLen + tcpHdrLen - 1}, xdpDrop},
		{"ip header length below minimum", frame{ihl: 4}, xdpDrop},
		{"ip header length beyond packet", frame{ihl: 15}, xdpDrop},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEngine(t, 3, Options{})
			in := tt.frame.bytes()

			verdict, out := e.send(t, tt.frame)
			if verdict != tt.want {
				t.Errorf("verdict = %d, want %d", verdict, tt.want)
			}

			forwarded := verdict == xdpTx
			if counted := sum(e.counts(t)) == 1; counted != forwarded {
				t.Errorf("counted = %v, want %v", counted, forwarded)
			}
			if !forwarded && !bytes.Equal(out, in) {
				t.Error("a frame that was not forwarded was modified")
			}
		})
	}
}

func TestForwardingRewritesOnlyTheEthernetHeader(t *testing.T) {
	e := newTestEngine(t, 3, Options{})
	f := tcpFrame("10.0.0.2", 55555)
	in := f.bytes()

	verdict, out := e.send(t, f)
	if verdict != xdpTx {
		t.Fatalf("verdict = %d, want XDP_TX", verdict)
	}

	dst, src := net.HardwareAddr(out[0:6]), net.HardwareAddr(out[6:12])
	if !bytes.Equal(src, balancerMAC) {
		t.Errorf("source MAC = %s, want the balancer's %s", src, balancerMAC)
	}
	if backendIndex(testService(3), dst) < 0 {
		t.Errorf("destination MAC %s is not a backend", dst)
	}
	if !bytes.Equal(out[12:], in[12:]) {
		t.Error("bytes after the MAC addresses changed")
	}
}

func TestFlowStickiness(t *testing.T) {
	e := newTestEngine(t, 3, Options{})

	_, first := e.send(t, tcpFrame("10.0.0.2", 55555))
	for range 100 {
		if _, out := e.send(t, tcpFrame("10.0.0.2", 55555)); !bytes.Equal(out[0:6], first[0:6]) {
			t.Fatalf("flow moved from %s to %s", net.HardwareAddr(first[0:6]), net.HardwareAddr(out[0:6]))
		}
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
	svc := testService(backends)

	byMAC := make([]int, backends)
	for c := range clients {
		src := netip.AddrFrom4([4]byte{10, 1, byte(c), 2}).String()
		for p := range ports {
			_, out := e.send(t, tcpFrame(src, uint16(1024+p)))
			byMAC[backendIndex(svc, out[0:6])]++
		}
	}
	t.Logf("%d flows across %d backends: %v", flows, backends, byMAC)

	want := float64(flows) / backends
	for i, got := range byMAC {
		if deviation := (float64(got) - want) / want; deviation < -tolerance || deviation > tolerance {
			t.Errorf("backend %d received %d flows, %.1f%% from the mean %d", i, got, deviation*100, int(want))
		}
		if counted := e.counts(t)[i]; counted != uint64(got) {
			t.Errorf("backend %d: counter = %d, forwarded = %d", i, counted, got)
		}
	}
}

func TestWeightedDistribution(t *testing.T) {
	const (
		flows     = 20000
		tolerance = 0.05
	)
	svc := testService(3)
	weights := []int{1, 2, 5}
	total := 0
	for i, w := range weights {
		svc.Backends[i].Weight = w
		total += w
	}
	e := newServiceEngine(t, svc, Options{})

	got := make([]int, len(weights))
	for i := range flows {
		_, out := e.send(t, tcpFrame("10.0.0.2", uint16(1024+i)))
		got[backendIndex(svc, out[0:6])]++
	}
	t.Logf("%d flows across weights %v: %v", flows, weights, got)

	for i, w := range weights {
		want := float64(flows) * float64(w) / float64(total)
		if deviation := (float64(got[i]) - want) / want; deviation < -tolerance || deviation > tolerance {
			t.Errorf("weight %d received %d flows, %.1f%% from the expected %d", w, got[i], deviation*100, int(want))
		}
	}
}

// Flows on the surviving backends must stay where they are when another
// backend is removed. With a modulo table most of them would move.
func TestRemovingABackendKeepsOtherFlows(t *testing.T) {
	const flows = 20000
	svc := testService(10)
	removed := svc.Backends[0].MAC

	before := newServiceEngine(t, svc, Options{})
	svc.Backends = svc.Backends[1:]
	after := newServiceEngine(t, svc, Options{})

	survivors, moved := 0, 0
	for i := range flows {
		f := tcpFrame("10.0.0.2", uint16(1024+i))
		_, was := before.send(t, f)
		if bytes.Equal(was[0:6], removed) {
			continue
		}
		survivors++
		if _, is := after.send(t, f); !bytes.Equal(is[0:6], was[0:6]) {
			moved++
		}
	}
	t.Logf("%d of %d flows on surviving backends moved", moved, survivors)

	if fraction := float64(moved) / float64(survivors); fraction > 0.02 {
		t.Errorf("%.2f%% of flows on surviving backends moved, want under 2%%", fraction*100)
	}
}

func TestServiceValidation(t *testing.T) {
	invalid := map[string]func(*Service){
		"no backends":  func(s *Service) { s.Backends = nil },
		"ipv6 vip":     func(s *Service) { s.VIP = netip.MustParseAddrPort("[fe80::1]:80") },
		"zero port":    func(s *Service) { s.VIP = netip.AddrPortFrom(s.VIP.Addr(), 0) },
		"ipv6 backend": func(s *Service) { s.Backends[0].Addr = netip.MustParseAddr("fe80::1") },
		"short MAC":    func(s *Service) { s.Backends[0].MAC = net.HardwareAddr{1, 2, 3} },
		"zero weight":  func(s *Service) { s.Backends[0].Weight = 0 },
	}
	for name, mutate := range invalid {
		t.Run(name, func(t *testing.T) {
			svc := testService(3)
			mutate(&svc)
			if err := svc.validate(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	if err := testService(3).validate(); err != nil {
		t.Fatalf("valid service rejected: %v", err)
	}
}

func TestBackendLimit(t *testing.T) {
	const limit = 256
	newTestEngine(t, limit, Options{})

	if _, err := NewEngine(testService(limit+1), Options{}); err == nil {
		t.Fatalf("expected an error for %d backends", limit+1)
	}
}

// BenchmarkDataPlane measures the per-packet cost of the XDP program using
// BPF_PROG_TEST_RUN: the kernel runs the loaded program b.N times on one frame.
func BenchmarkDataPlane(b *testing.B) {
	benchmarks := []struct {
		name  string
		opts  Options
		frame frame
		want  uint32
	}{
		{"forward", Options{}, frame{}, xdpTx},
		{"forward/tracing", Options{Debug: true}, frame{}, xdpTx},
		{"passthrough/other-address", Options{}, frame{dst: netip.MustParseAddr("10.0.0.1")}, xdpPass},
		{"passthrough/other-port", Options{}, frame{dport: 22}, xdpPass},
		{"passthrough/non-ip", Options{}, frame{etherType: etherTypeARP}, xdpPass},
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
			if verdict != bm.want {
				b.Fatalf("verdict = %d, want %d", verdict, bm.want)
			}
			b.ReportMetric(float64(instructionCount(b, prog)), "insns")
		})
	}
}

func backendIndex(svc Service, mac []byte) int {
	for i, b := range svc.Backends {
		if bytes.Equal(b.MAC, mac) {
			return i
		}
	}
	return -1
}

func sum(counts []uint64) uint64 {
	var total uint64
	for _, c := range counts {
		total += c
	}
	return total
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
