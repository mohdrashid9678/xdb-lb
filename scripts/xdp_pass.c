// Pass-through XDP program for the demo. A veth only delivers frames sent
// with XDP_TX when its peer also has an XDP program attached.
__attribute__((section("xdp"), used))
int xdp_pass(void *ctx) {
    return 2; // XDP_PASS
}

char _license[] __attribute__((section("license"), used)) = "Dual MIT/GPL";
