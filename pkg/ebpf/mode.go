package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf/link"
)

// AttachMode selects where in the receive path the XDP program runs.
type AttachMode string

const (
	// ModeAuto lets the kernel use native mode when the driver supports it
	// and fall back to generic mode otherwise.
	ModeAuto AttachMode = "auto"
	// ModeNative runs the program inside the NIC driver.
	ModeNative AttachMode = "native"
	// ModeGeneric runs the program in the network stack, after sk_buff allocation.
	ModeGeneric AttachMode = "generic"
	// ModeOffload runs the program on the NIC hardware.
	ModeOffload AttachMode = "offload"
)

var attachFlags = map[AttachMode]link.XDPAttachFlags{
	ModeAuto:    0,
	ModeNative:  link.XDPDriverMode,
	ModeGeneric: link.XDPGenericMode,
	ModeOffload: link.XDPOffloadMode,
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (m *AttachMode) UnmarshalText(text []byte) error {
	mode := AttachMode(text)
	if _, ok := attachFlags[mode]; !ok {
		return fmt.Errorf("unknown XDP mode %q (want auto, native, generic or offload)", text)
	}
	*m = mode
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (m AttachMode) MarshalText() ([]byte, error) {
	return []byte(m), nil
}
