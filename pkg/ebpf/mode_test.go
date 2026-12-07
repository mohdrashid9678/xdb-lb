package ebpf

import "testing"

func TestAttachModeUnmarshalText(t *testing.T) {
	for _, valid := range []AttachMode{ModeAuto, ModeNative, ModeGeneric, ModeOffload} {
		var mode AttachMode
		if err := mode.UnmarshalText([]byte(valid)); err != nil {
			t.Errorf("%q: unexpected error: %v", valid, err)
		}
		if mode != valid {
			t.Errorf("got %q, want %q", mode, valid)
		}
	}

	for _, invalid := range []string{"", "turbo", "Native"} {
		mode := ModeAuto
		if err := mode.UnmarshalText([]byte(invalid)); err == nil {
			t.Errorf("%q: expected an error", invalid)
		}
		if mode != ModeAuto {
			t.Errorf("%q: mode changed to %q on error", invalid, mode)
		}
	}
}
