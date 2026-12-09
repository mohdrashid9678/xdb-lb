#ifndef __MAPS_H
#define __MAPS_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>

// The Maglev table size must be prime. 65537 slots keep every backend's share
// within 1% of its weight for up to a few hundred backends.
#define RING_SIZE 65537
#define MAX_BACKENDS 256

struct backend {
    __be32 ip;
    __u8 mac[ETH_ALEN];
};

// Maglev lookup table (slot -> backend id) and the backends it refers to.
// Both are global data, which the program reads directly instead of through
// a map lookup helper. One byte per slot keeps the whole table in 64 KiB.
__u8 ring[RING_SIZE];
struct backend backends[MAX_BACKENDS];

// Telemetry Map (Backend ID -> Packet Count)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, __u64);
} backend_stats SEC(".maps");

#endif
