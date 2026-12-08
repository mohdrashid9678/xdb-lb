# XDP-LB: High-Performance Layer 4 Load Balancer

XDP-LB is a kernel-level Layer 4 load balancer built on **eBPF** and **XDP (eXpress Data Path)**. It forwards TCP connections for a virtual IP to a pool of backends from inside the Network Interface Card (NIC) driver, before the Linux networking stack allocates any per-packet state, so the per-packet cost is measured in nanoseconds.

## Architecture
The system is divided into two decoupled layers that share state through eBPF maps and global data:

* **The Data Plane (C):** A C program compiled to eBPF bytecode and attached at the XDP hook. It runs in the kernel once per received packet.
* **The Control Plane (Go):** A user-space daemon built with `cilium/ebpf`. It validates the configuration, resolves backend MAC addresses, builds the Maglev lookup table, loads the program and reports telemetry.

```
 user space                                        kernel
┌──────────────────────────┐              ┌──────────────────────────────┐
│ config.json              │              │  NIC driver (XDP hook)       │
│      │                   │              │        │                     │
│      ▼                   │   writes     │        ▼                     │
│ xdp-lb (Go) ─────────────┼─► ring ──────┼─► XDP program                │
│      ▲                   │   backends   │   match → hash → select      │
│      │       reads       │              │        │                     │
│      └───────────────────┼── backend_stats ◄─────┤ count               │
│                          │              │        ▼                     │
│                          │              │   rewrite MAC → XDP_TX       │
└──────────────────────────┘              └──────────────────────────────┘
```

### Forwarding model: Direct Server Return
XDP-LB is a one-armed, Layer 2 Direct Server Return (DSR) balancer. Only the Ethernet header of a forwarded packet changes; the IP and TCP headers are untouched, so no checksum is recomputed.

```
            ① SYN to VIP                    ② same packet, new destination MAC
 client ─────────────────────► XDP-LB ─────────────────────────────► backend
    ▲                                                                   │
    └───────────────────────────────────────────────────────────────────┘
                 ③ reply from VIP, straight to the client
```

* The balancer sees only client-to-server packets. Replies, which are usually most of the bytes, never pass through it.
* The balancer and the backends must share a Layer 2 segment.
* Each backend holds the VIP on its loopback interface and must not answer ARP for it (see [Backend setup](#backend-setup)).

### Packet path
For every received frame the data plane:

1. Validates the Ethernet and IPv4 headers with explicit bounds checks. Truncated frames are dropped.
2. Passes everything that is not TCP to the virtual IP and port through to the host stack untouched. The match is against load-time constants: two compares, no map lookup.
3. Hashes the 5-Tuple (Src IP, Dst IP, Src Port, Dst Port, Protocol).
4. Maps the hash onto the 65,537-slot Maglev table (`ring`) to select a backend, so every packet of a connection reaches the same backend. The mapping is a multiply and a shift, not a division.
5. Increments that backend's packet counter (`backend_stats`).
6. Rewrites the Ethernet header (source: the balancer, destination: the backend) and returns `XDP_TX`, sending the frame back out of the interface it arrived on.

### Consistent hashing
Backends are selected with [Maglev hashing](https://research.google/pubs/maglev-a-fast-and-reliable-software-network-load-balancer/). The control plane fills a table of 65,537 slots in which every backend claims slots in its own pseudo-random order, taking turns in proportion to its weight. The data plane only indexes the table.

* **Even:** with equal weights, the slot counts of any two backends differ by at most one.
* **Weighted:** a backend with weight 2 owns twice the slots, and so receives twice the flows, of a backend with weight 1.
* **Stable:** when a backend is removed, its flows are shared out among the others, and under 1% of the flows on the remaining backends move. A plain `hash % backends` table moves half of them with 3 backends and almost 90% with 10.
* **Reproducible:** the table depends only on the backend addresses and weights, not on their order, so balancers with the same backends make the same choice for the same connection.

### State
| Name | Kind | Contents | Written by |
| --- | --- | --- | --- |
| `ring` | Global data, 65,537 × 1 byte | Maglev slot → backend ID | Control plane, at start |
| `backends` | Global data, 256 entries | backend ID → IPv4 and MAC address | Control plane, at start |
| `backend_stats` | Array map, 256 entries | backend ID → packet count | Data plane, per packet |

The table and the backends are global data rather than maps: the program reads them with a plain memory access instead of a lookup call, and the whole table fits in 64 KiB of CPU cache.

## ✨ Core Features
* **Direct Server Return:** Forwards with a MAC rewrite and `XDP_TX`; replies bypass the balancer.
* **Maglev Consistent Hashing:** A 5-Tuple hash against the Maglev table keeps every packet of a TCP connection on the same backend, and keeps connections in place when the backend set changes.
* **Weighted Backends:** Each backend receives a share of connections proportional to its weight.
* **Automatic Backend Discovery:** Backend MAC addresses are resolved from the kernel neighbour table at startup; a backend that is down or off-segment fails the start with a clear error.
* **Kernel-Space to User-Space Telemetry:** Per-backend counters are aggregated in kernel memory and polled asynchronously by Go.
* **Validated Configuration:** Checked before anything touches the kernel. Every problem in the file is reported at once.
* **Zero-Cost Debug Tracing:** Per-packet tracing is compiled in, but the verifier removes it from the loaded program unless `-debug` is set.

## Getting Started

### 1. Prerequisites
* Linux kernel **5.9+** (`-debug` tracing needs **5.16+**)
* Go **1.24+**
* clang/LLVM and the libbpf headers

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev linux-headers-generic
```

### 2. Build
The Makefile compiles the C code to eBPF, generates the Go bindings and builds the daemon.
```bash
make
```

### 3. Configure
`config.json`:
```json
{
    "interface": "eth0",
    "vip": "10.0.0.100",
    "port": 80,
    "backends": [
        "10.0.0.11",
        "10.0.0.12",
        "10.0.0.13"
    ]
}
```

| Key | Description |
| --- | --- |
| `interface` | Interface to attach to. `"auto"` selects the interface that carries the default route. Overridden by `-interface`. |
| `vip` | Virtual IPv4 address clients connect to. |
| `port` | TCP port of the service, 1 to 65535. |
| `backends` | 1 to 256 unique IPv4 addresses on the same Layer 2 segment as the balancer. Each entry is an address, or an object with an `address` and a `weight` from 1 to 256. The weight defaults to 1. |

A backend with a weight receives a proportionally larger share of connections. Here `10.0.0.13` receives half of them:
```json
"backends": [
    "10.0.0.11",
    "10.0.0.12",
    {"address": "10.0.0.13", "weight": 2}
]
```

### 4. Network setup
On the balancer, add the VIP to the attached interface so the host answers ARP for it:
```bash
sudo ip addr add 10.0.0.100/32 dev eth0
```

#### Backend setup
On every backend, add the VIP to loopback, stop the host from answering ARP for it, and bind the service to the VIP:
```bash
sudo ip addr add 10.0.0.100/32 dev lo
sudo sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
```

### 5. Run
Loading eBPF programs requires root, or `CAP_BPF` and `CAP_NET_ADMIN`. The backends must be up: their MAC addresses are resolved at startup.
```bash
sudo ./xdp-lb -config config.json -xdp-mode native
```

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | `config.json` | Path to the configuration file. |
| `-interface` | | Interface to attach to. Overrides the configuration file. |
| `-xdp-mode` | `auto` | Where the program runs: `auto`, `native`, `generic` or `offload`. |
| `-stats-interval` | `3s` | Interval between telemetry reports. |
| `-debug` | `false` | Trace every packet to the kernel trace pipe. Slow; not for use under load. |
| `-version` | | Print the version and exit. |
| `-h` | | Print usage. |

Stop the daemon with `Ctrl-C`; the XDP program is detached on exit.

### XDP modes
| Mode | Where the program runs | Use |
| --- | --- | --- |
| `native` | Inside the NIC driver, before `sk_buff` allocation. | Production. Fails if the driver has no XDP support. |
| `generic` | In the network stack, after `sk_buff` allocation. | Any interface. Slower. |
| `offload` | On the NIC hardware. | SmartNICs that support it. |
| `auto` | Native when the driver supports it, otherwise generic. | Default. |

Use `-xdp-mode native` when measuring performance, so a silent fallback to generic mode cannot skew the result.

## Try It Locally
The demo builds a complete topology out of network namespaces, with nothing touching the host network: a client, the balancer and three HTTP backends, all connected to one virtual switch. It then sends requests to the VIP and prints which backend answered.

```
 xlb-client ──┐
 10.0.0.2     │
              ├── br0 (xlb-sw) ──┬── xlb-be1  10.0.0.11
 xlb-lb ──────┘                  ├── xlb-be2  10.0.0.12
 10.0.0.1, VIP 10.0.0.100        └── xlb-be3  10.0.0.13
```

Requires `iproute2`, `ethtool`, `curl` and `python3`.
```bash
sudo make demo
```
```
2026/12/08 13:43:49 XDP L4 Balancer 05e55ea-dirty attached to eth0 (native mode)
2026/12/08 13:43:49 Backend 10.0.0.11 at 6e:28:ca:9d:27:ec, weight 1
2026/12/08 13:43:49 Backend 10.0.0.12 at 42:c9:f4:8d:08:37, weight 1
2026/12/08 13:43:49 Backend 10.0.0.13 at 06:34:4c:a9:21:83, weight 1

Sending 60 requests to http://10.0.0.100:80/
     25 backend-1 (10.0.0.11)
     17 backend-2 (10.0.0.12)
     18 backend-3 (10.0.0.13)

2026/12/08 13:43:51 Backend [10.0.0.11]: 161 packets routed
2026/12/08 13:43:51 Backend [10.0.0.12]: 108 packets routed
2026/12/08 13:43:51 Backend [10.0.0.13]: 110 packets routed
```

Pass a request count, or choose the attach mode or the backend weights:
```bash
sudo scripts/demo.sh 300
sudo XDP_MODE=generic scripts/demo.sh
sudo WEIGHTS="1 2 5" scripts/demo.sh 400
```

Everything is removed when the script exits.

### veth and native XDP
Two things are specific to virtual ethernet pairs; physical NICs need neither. The demo handles both.

* A veth only delivers frames sent with `XDP_TX` when its peer also has an XDP program attached, so the demo attaches a pass-through program (`scripts/xdp_pass.c`) to the switch side.
* Packets between veths normally carry no real TCP checksum. A frame that goes through native XDP loses that marker, so the demo turns checksum offload off on the client (`ethtool -K eth0 tx off`).

### Telemetry and tracing
The daemon logs per-backend counters every `-stats-interval`:

![Screenshot](assets/telemetry.png)

With `-debug`, every forwarded packet is traced to the kernel trace pipe:
```bash
sudo cat /sys/kernel/debug/tracing/trace_pipe
```
![Screenshot](assets/trace.png)

## Benchmarks
The data plane is benchmarked with `BPF_PROG_TEST_RUN`: the kernel executes the loaded program repeatedly on a single frame. This measures program execution only. It excludes the NIC driver and memory costs, so it is a per-packet cost, not a throughput figure.

| Packet | Path | Time per packet |
| --- | --- | --- |
| TCP to the service | match → hash → select → count → rewrite → `XDP_TX` | 19.9 ns |
| TCP to another port | parse, then pass through | 9.5 ns |
| TCP to another address | pass through at the IP header | 9.2 ns |
| Non-IP (ARP) | pass through at the Ethernet header | 9.7 ns |
| TCP to the service with `-debug` | as forwarding, plus per-packet tracing | 524 ns |

Median of 5 runs. The loaded program is 136 instructions (152 with `-debug`). Intel Xeon @ 2.10GHz (virtualized, 4 vCPU), Linux 6.18, clang 18, Go 1.24.

Reproduce:
```bash
make bench GOTESTFLAGS="-exec sudo"
```

## Limitations
* IPv4 and TCP only, one virtual IP and port.
* Backends must be on the balancer's Layer 2 segment; their MAC addresses are resolved once, at startup.
* The backend list and weights are read once, at startup.
* No health checks: a backend that goes down keeps its share of the table.
* IP fragments addressed to the service are passed to the host, not balanced.

## Development
| Command | Description |
| --- | --- |
| `make` | Generate the eBPF bindings and build `xdp-lb`. |
| `make test` | Run the tests. |
| `make bench` | Run the data plane benchmark. |
| `make demo` | Run the local demo (requires root). |
| `make lint` | Check formatting, `go vet` and `go.mod`. |
| `make clean` | Remove the binary and generated files. |

The data plane tests and benchmark load the eBPF program into the kernel and run it on crafted packets, with no network interface involved. They need root and are skipped without it:
```bash
make test GOTESTFLAGS="-exec sudo"
```

They cover the verdict for each packet type, the rewritten Ethernet header, malformed headers, flow stickiness, the spread of flows across equal and weighted backends, and how few flows move when a backend is removed.

The eBPF C code is compiled with `-Wall -Werror`.

```
bpf/              eBPF data plane (C)
cmd/              daemon entry point and flags
pkg/config/       configuration parsing and validation
pkg/ebpf/         program loading, table programming, data plane tests
pkg/maglev/       Maglev lookup table construction
pkg/neigh/        backend MAC address resolution
pkg/netif/        interface resolution
pkg/telemetry/    counter reporting
scripts/          local demo
```

## Future Roadmap
* **IPIP Encapsulation:** Tunnel packets to backends so they no longer need to share a Layer 2 segment with the balancer.
* **Active Health Checks:** Add a background worker in the Go control plane to probe backend servers and remove a dead node from the Maglev table.
* **LRU Connection Cache:** Implement a Least Recently Used (LRU) eBPF Map to handle IP fragmentation and graceful backend draining.

## Contributing
1. Open an issue describing the change.
2. Create a branch named `t-<issue-number>-<short-description>`.
3. Run `make lint` and `make test GOTESTFLAGS="-exec sudo"` before pushing.
4. Open a pull request that references the issue.

## Author
**Mohd Rashid** - [@mohdrashid9678](https://github.com/mohdrashid9678)

## License
[Apache-2.0](LICENSE)
