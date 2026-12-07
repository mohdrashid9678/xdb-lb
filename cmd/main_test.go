package main

import (
	"errors"
	"flag"
	"io"
	"testing"
	"time"

	"github.com/mohdrashid9678/xdb-lb/pkg/ebpf"
)

func TestParseFlags(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		opts, err := parseFlags(nil, io.Discard)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := options{configPath: "config.json", mode: ebpf.ModeAuto, statsInterval: 3 * time.Second}
		if opts != want {
			t.Fatalf("got %+v, want %+v", opts, want)
		}
	})

	t.Run("all flags", func(t *testing.T) {
		opts, err := parseFlags([]string{
			"-config", "lb.json", "-interface", "eth1", "-xdp-mode", "native",
			"-stats-interval", "500ms", "-debug",
		}, io.Discard)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := options{
			configPath: "lb.json", iface: "eth1", mode: ebpf.ModeNative,
			statsInterval: 500 * time.Millisecond, debug: true,
		}
		if opts != want {
			t.Fatalf("got %+v, want %+v", opts, want)
		}
	})

	invalid := map[string][]string{
		"unknown mode":        {"-xdp-mode", "turbo"},
		"zero interval":       {"-stats-interval", "0s"},
		"negative interval":   {"-stats-interval", "-1s"},
		"positional argument": {"extra"},
		"unknown flag":        {"-nope"},
	}
	for name, args := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := parseFlags(args, io.Discard); err == nil {
				t.Fatalf("expected an error for %v", args)
			}
		})
	}

	t.Run("help", func(t *testing.T) {
		if _, err := parseFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("got %v, want flag.ErrHelp", err)
		}
	})
}
