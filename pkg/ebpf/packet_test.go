package ebpf

import (
	"encoding/binary"
	"net"
	"net/netip"
)

var (
	testVIP     = netip.MustParseAddrPort("10.0.0.100:80")
	clientMAC   = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	balancerMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806
	etherTypeIPv6 = 0x86DD

	protoTCP = 6
	protoUDP = 17

	ethHdrLen = 14
	ipHdrLen  = 20
	tcpHdrLen = 20
)

// frame describes an Ethernet frame for the data plane tests. Zero-valued
// fields take the defaults applied by bytes.
type frame struct {
	etherType uint16
	proto     uint8
	src, dst  netip.Addr
	sport     uint16
	dport     uint16
	ihl       uint8
	ipOptions int
	fragOff   uint16
	truncate  int
}

func tcpFrame(src string, sport uint16) frame {
	return frame{src: netip.MustParseAddr(src), sport: sport}
}

func (f frame) bytes() []byte {
	if f.etherType == 0 {
		f.etherType = etherTypeIPv4
	}
	if f.proto == 0 {
		f.proto = protoTCP
	}
	if !f.src.IsValid() {
		f.src = netip.MustParseAddr("10.0.0.2")
	}
	if !f.dst.IsValid() {
		f.dst = testVIP.Addr()
	}
	if f.dport == 0 {
		f.dport = testVIP.Port()
	}
	ipLen := ipHdrLen + f.ipOptions
	if f.ihl == 0 {
		f.ihl = uint8(ipLen / 4)
	}

	pkt := make([]byte, ethHdrLen+ipLen+tcpHdrLen)
	copy(pkt[0:], balancerMAC)
	copy(pkt[6:], clientMAC)
	binary.BigEndian.PutUint16(pkt[12:], f.etherType)

	ip := pkt[ethHdrLen:]
	ip[0] = 4<<4 | f.ihl
	binary.BigEndian.PutUint16(ip[2:], uint16(ipLen+tcpHdrLen))
	binary.BigEndian.PutUint16(ip[6:], f.fragOff)
	ip[8] = 64
	ip[9] = f.proto
	copy(ip[12:], f.src.AsSlice())
	copy(ip[16:], f.dst.AsSlice())

	l4 := ip[ipLen:]
	binary.BigEndian.PutUint16(l4[0:], f.sport)
	binary.BigEndian.PutUint16(l4[2:], f.dport)
	l4[12] = 5 << 4
	l4[13] = 0x02

	if f.truncate > 0 {
		pkt = pkt[:f.truncate]
	}
	return pkt
}
