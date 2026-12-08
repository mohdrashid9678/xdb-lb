#ifndef __MAPS_H
#define __MAPS_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>

#define RING_SIZE 251
#define MAX_BACKENDS 10

struct backend {
    __be32 ip;
    __u8 mac[ETH_ALEN];
};

// Consistent Hashing Ring Map (Hash -> Backend ID)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RING_SIZE);
    __type(key, __u32);
    __type(value, __u32);
} ch_ring SEC(".maps");

// Backend Map (Backend ID -> IP and MAC address)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend);
} backends SEC(".maps");

// Telemetry Map (Backend ID -> Packet Count)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, __u64);
} backend_stats SEC(".maps");

#endif
