package netif

import (
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	t.Run("existing interface", func(t *testing.T) {
		got, err := Resolve("lo")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "lo" {
			t.Fatalf("got %q, want lo", got)
		}
	})

	t.Run("unknown interface", func(t *testing.T) {
		_, err := Resolve("nope0")
		if err == nil || !strings.Contains(err.Error(), "nope0") {
			t.Fatalf("expected an error naming the interface, got %v", err)
		}
	})
}
