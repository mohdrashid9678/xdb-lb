#!/usr/bin/env bash
# Runs xdp-lb in front of three HTTP backends, each in its own network
# namespace on one virtual switch, then sends requests through the VIP.
#
# Usage: sudo scripts/demo.sh [requests]
#   XDP_MODE=native|generic   attach mode (default: native)
#   WEIGHTS="1 2 5"           backend weights (default: "1 1 1")
set -euo pipefail

REQUESTS=${1:-60}
XDP_MODE=${XDP_MODE:-native}
read -r -a WEIGHTS <<<"${WEIGHTS:-1 1 1}"

VIP=10.0.0.100
PORT=80
LB_IP=10.0.0.1
CLIENT_IP=10.0.0.2
BACKEND_IPS=(10.0.0.11 10.0.0.12 10.0.0.13)

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
NAMESPACES=(xlb-sw xlb-lb xlb-client)
PIDS=()

cleanup() {
    for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    for ns in "${NAMESPACES[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT

# attach <namespace> <address>: connect the namespace to the switch as eth0.
attach() {
    local ns=$1 addr=$2 port="sw-${1#xlb-}"
    ip netns add "$ns"
    ip link add eth0 netns "$ns" type veth peer name "$port" netns xlb-sw
    ip -n xlb-sw link set "$port" master br0 up
    ip -n "$ns" link set lo up
    ip -n "$ns" addr add "$addr/24" dev eth0
    ip -n "$ns" link set eth0 up
}

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -x $ROOT/xdp-lb ]] || { echo "build first: make" >&2; exit 1; }

ip netns add xlb-sw
ip -n xlb-sw link add br0 type bridge
ip -n xlb-sw link set br0 up

attach xlb-lb "$LB_IP"
attach xlb-client "$CLIENT_IP"
ip -n xlb-lb addr add "$VIP/32" dev eth0

if [[ $XDP_MODE == native ]]; then
    # A veth only delivers XDP_TX frames when its peer runs an XDP program.
    clang -O2 -g -target bpf -c "$ROOT/scripts/xdp_pass.c" -o "$WORK/xdp_pass.o"
    ip -n xlb-sw link set sw-lb xdp obj "$WORK/xdp_pass.o" sec xdp

    # Frames rebuilt from XDP lose the "checksum pending" mark that veth
    # relies on, so the client must compute real checksums, as a NIC would.
    ip netns exec xlb-client ethtool -K eth0 tx off >/dev/null
fi

for i in "${!BACKEND_IPS[@]}"; do
    ns="xlb-be$((i + 1))"
    NAMESPACES+=("$ns")
    attach "$ns" "${BACKEND_IPS[$i]}"

    # Direct server return: the backend owns the VIP on loopback and must
    # not answer ARP for it.
    ip -n "$ns" addr add "$VIP/32" dev lo
    ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2

    mkdir -p "$WORK/$ns"
    echo "backend-$((i + 1)) (${BACKEND_IPS[$i]})" >"$WORK/$ns/index.html"
    ip netns exec "$ns" python3 -m http.server "$PORT" --bind "$VIP" --directory "$WORK/$ns" >/dev/null 2>&1 &
    PIDS+=($!)
done

cat >"$WORK/config.json" <<JSON
{
    "interface": "eth0",
    "vip": "$VIP",
    "port": $PORT,
    "backends": [
        {"address": "${BACKEND_IPS[0]}", "weight": ${WEIGHTS[0]}},
        {"address": "${BACKEND_IPS[1]}", "weight": ${WEIGHTS[1]}},
        {"address": "${BACKEND_IPS[2]}", "weight": ${WEIGHTS[2]}}
    ]
}
JSON

ip netns exec xlb-lb "$ROOT/xdp-lb" -config "$WORK/config.json" -xdp-mode "$XDP_MODE" -stats-interval 1s >"$WORK/lb.log" 2>&1 &
PIDS+=($!)
sleep 1
if ! kill -0 "${PIDS[-1]}" 2>/dev/null; then
    cat "$WORK/lb.log" >&2
    exit 1
fi
grep -E "attached|Backend " "$WORK/lb.log"

echo
echo "Sending $REQUESTS requests to http://$VIP:$PORT/"
for _ in $(seq "$REQUESTS"); do
    ip netns exec xlb-client curl -s --max-time 2 "http://$VIP:$PORT/" || echo "request failed"
done | sort | uniq -c

sleep 1.2
echo
grep "packets routed" "$WORK/lb.log" | tail -n "${#BACKEND_IPS[@]}"
