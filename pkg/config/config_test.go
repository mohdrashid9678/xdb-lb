package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name         string
		json         string
		wantVIP      string
		wantBackends []Backend
		wantErrs     []string
	}{
		{
			name:         "valid",
			json:         `{"interface":"eth0","vip":"10.0.0.100","port":80,"backends":["10.0.0.1","10.0.0.2"]}`,
			wantVIP:      "10.0.0.100:80",
			wantBackends: []Backend{backend("10.0.0.1", 1), backend("10.0.0.2", 1)},
		},
		{
			name:         "weighted backends",
			json:         `{"vip":"10.0.0.100","port":80,"backends":["10.0.0.1",{"address":"10.0.0.2","weight":3},{"address":"10.0.0.3"}]}`,
			wantVIP:      "10.0.0.100:80",
			wantBackends: []Backend{backend("10.0.0.1", 1), backend("10.0.0.2", 3), backend("10.0.0.3", 1)},
		},
		{
			name:         "ipv4-mapped ipv6 is unmapped",
			json:         `{"vip":"::ffff:10.0.0.100","port":443,"backends":["::ffff:10.0.0.1"]}`,
			wantVIP:      "10.0.0.100:443",
			wantBackends: []Backend{backend("10.0.0.1", 1)},
		},
		{
			name:     "missing vip, port and backends are all reported",
			json:     `{"interface":"eth0"}`,
			wantErrs: []string{"vip: required", "at least one backend"},
		},
		{
			name:     "missing port",
			json:     `{"vip":"10.0.0.100","backends":["10.0.0.1"]}`,
			wantErrs: []string{"port: required"},
		},
		{
			name:     "port out of range",
			json:     `{"vip":"10.0.0.100","port":70000,"backends":["10.0.0.1"]}`,
			wantErrs: []string{"parse"},
		},
		{
			name:     "ipv6 vip",
			json:     `{"vip":"fe80::1","port":80,"backends":["10.0.0.1"]}`,
			wantErrs: []string{`vip: "fe80::1" is not IPv4`},
		},
		{
			name:     "backend equal to vip",
			json:     `{"vip":"10.0.0.100","port":80,"backends":["10.0.0.100"]}`,
			wantErrs: []string{`backends[0]: "10.0.0.100" is the vip`},
		},
		{
			name: "weight out of range",
			json: `{"vip":"10.0.0.100","port":80,"backends":[{"address":"10.0.0.1","weight":0},{"address":"10.0.0.2","weight":257}]}`,
			wantErrs: []string{
				"backends[0]: weight 0 is not between 1 and 256",
				"backends[1]: weight 257 is not between 1 and 256",
			},
		},
		{
			name:     "unknown backend key",
			json:     `{"vip":"10.0.0.100","port":80,"backends":[{"address":"10.0.0.1","wieght":2}]}`,
			wantErrs: []string{`unknown field "wieght"`},
		},
		{
			name:     "unknown key",
			json:     `{"vip":"10.0.0.100","port":80,"backend":["10.0.0.1"]}`,
			wantErrs: []string{`unknown field "backend"`},
		},
		{
			name:     "malformed json",
			json:     `{"backends":`,
			wantErrs: []string{"parse"},
		},
		{
			name: "every invalid backend is reported",
			json: `{"vip":"10.0.0.100","port":80,"backends":["10.0.0.1","bad","10.0.0.1","fe80::1"]}`,
			wantErrs: []string{
				`backends[1]: "bad" is not an IP address`,
				`backends[2]: "10.0.0.1" duplicates backends[0]`,
				`backends[3]: "fe80::1" is not IPv4`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tt.json))
			if len(tt.wantErrs) > 0 {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				for _, want := range tt.wantErrs {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not mention %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.VIP != netip.MustParseAddrPort(tt.wantVIP) {
				t.Errorf("vip = %v, want %s", cfg.VIP, tt.wantVIP)
			}
			if len(cfg.Backends) != len(tt.wantBackends) {
				t.Fatalf("got %d backends, want %d", len(cfg.Backends), len(tt.wantBackends))
			}
			for i, want := range tt.wantBackends {
				if cfg.Backends[i] != want {
					t.Errorf("backends[%d] = %v, want %v", i, cfg.Backends[i], want)
				}
			}
		})
	}
}

func backend(addr string, weight int) Backend {
	return Backend{Addr: netip.MustParseAddr(addr), Weight: weight}
}

func TestLoad(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("valid file", func(t *testing.T) {
		cfg, err := Load(write(t, `{"interface":"eth0","vip":"10.0.0.100","port":80,"backends":["10.0.0.1"]}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Interface != "eth0" {
			t.Fatalf("interface = %q, want eth0", cfg.Interface)
		}
	})

	t.Run("invalid file names its path", func(t *testing.T) {
		path := write(t, `{"backends":[]}`)
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("expected an error naming %s, got %v", path, err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
			t.Fatal("expected an error for a missing file")
		}
	})
}
