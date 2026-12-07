// bpf/xdp.c
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "maps.h"
#include "jhash.h"

#define IP_FRAGMENTED bpf_htons(0x3FFF)

// Set by the loader before verification, so the verifier treats them as
// constants: the service match costs two compares and no map lookup, and the
// tracing block is removed when debug_enabled is 0.
volatile const __be32 vip = 0;
volatile const __be16 vip_port = 0;
volatile const __u8 debug_enabled = 0;

SEC("xdp")
int xdp_load_balancer(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Layer 2: Ethernet
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_DROP;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    // Layer 3: IPv4
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return XDP_DROP;
    if (iph->daddr != vip) return XDP_PASS;
    if (iph->protocol != IPPROTO_TCP) return XDP_PASS;
    if (iph->frag_off & IP_FRAGMENTED) return XDP_PASS;

    // Layer 4: TCP
    __u32 ip_hdr_len = iph->ihl * 4;
    if (ip_hdr_len < sizeof(struct iphdr)) return XDP_DROP;
    struct tcphdr *tcph = (void *)iph + ip_hdr_len;
    if ((void *)(tcph + 1) > data_end) return XDP_DROP;
    if (tcph->dest != vip_port) return XDP_PASS;

    __u32 hash = jhash_5tuple(iph->saddr, iph->daddr, tcph->source, tcph->dest, iph->protocol);

    __u32 ring_index = hash % RING_SIZE;
    __u32 *backend_id = bpf_map_lookup_elem(&ch_ring, &ring_index);
    if (!backend_id) return XDP_PASS;

    struct backend *backend = bpf_map_lookup_elem(&backends, backend_id);
    if (!backend) return XDP_PASS;

    __u64 *stats = bpf_map_lookup_elem(&backend_stats, backend_id);
    if (stats) {
        __sync_fetch_and_add(stats, 1);
    }

    if (debug_enabled) {
        bpf_printk("TCP Conntrack -> Hash: %u | SRC: %pI4:%d -> Target: %pI4\n",
                   hash, &iph->saddr, bpf_ntohs(tcph->source), &backend->ip);
    }

    // Direct server return: only the Ethernet header changes. The backend
    // receives the packet still addressed to the VIP and replies to the
    // client directly.
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, backend->mac, ETH_ALEN);
    return XDP_TX;
}

char __license[] SEC("license") = "Dual MIT/GPL";
