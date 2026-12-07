package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mohdrashid9678/xdb-lb/pkg/config"
	"github.com/mohdrashid9678/xdb-lb/pkg/ebpf"
	"github.com/mohdrashid9678/xdb-lb/pkg/netif"
	"github.com/mohdrashid9678/xdb-lb/pkg/telemetry"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	configPath    string
	iface         string
	mode          ebpf.AttachMode
	statsInterval time.Duration
	debug         bool
	showVersion   bool
}

// parseFlags reports usage errors to out, so callers only need the exit code.
func parseFlags(args []string, out io.Writer) (options, error) {
	opts := options{mode: ebpf.ModeAuto}

	fs := flag.NewFlagSet("xdp-lb", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.configPath, "config", "config.json", "path to the JSON configuration file")
	fs.StringVar(&opts.iface, "interface", "", "interface to attach to (overrides the configuration file)")
	fs.TextVar(&opts.mode, "xdp-mode", ebpf.ModeAuto, "XDP attach mode: auto, native, generic or offload")
	fs.DurationVar(&opts.statsInterval, "stats-interval", 3*time.Second, "interval between telemetry reports")
	fs.BoolVar(&opts.debug, "debug", false, "trace every packet to the kernel trace pipe (slow)")
	fs.BoolVar(&opts.showVersion, "version", false, "print the version and exit")

	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if err := opts.validate(fs.Args()); err != nil {
		fmt.Fprintln(out, err)
		fs.Usage()
		return options{}, err
	}
	return opts, nil
}

func (o options) validate(positional []string) error {
	if len(positional) > 0 {
		return fmt.Errorf("unexpected argument %q", positional[0])
	}
	if o.statsInterval <= 0 {
		return errors.New("-stats-interval must be positive")
	}
	return nil
}

func main() {
	opts, err := parseFlags(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		os.Exit(2)
	}
	if opts.showVersion {
		fmt.Println(version)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, opts); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, opts options) (err error) {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ifaceName := cfg.Interface
	if opts.iface != "" {
		ifaceName = opts.iface
	}
	ifaceName, err = netif.Resolve(ifaceName)
	if err != nil {
		return err
	}

	engine, err := ebpf.NewEngine(cfg.Backends, ebpf.Options{Debug: opts.debug})
	if err != nil {
		return fmt.Errorf("initialize eBPF engine: %w", err)
	}
	defer func() {
		if closeErr := engine.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("detach: %w", closeErr)
		}
	}()

	if err := engine.Attach(ifaceName, opts.mode); err != nil {
		return fmt.Errorf("attach to interface %s: %w", ifaceName, err)
	}
	log.Printf("XDP L4 Balancer %s attached to %s (%s mode)", version, ifaceName, opts.mode)
	log.Printf("Hashing TCP flows across %d backends", len(cfg.Backends))

	telemetry.Run(ctx, engine, cfg.Backends, opts.statsInterval)

	log.Println("Detaching XDP program and shutting down...")
	return nil
}
