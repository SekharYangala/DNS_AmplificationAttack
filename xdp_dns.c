#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define DNS_PORT 53

// Detection thresholds
#define SOURCE_LIMIT 20
#define GLOBAL_LIMIT 50

// Measurement interval: 1 second
#define WINDOW_NS 1000000000ULL

// Statistics map indices
#define STAT_TOTAL 0
#define STAT_DNS   1
#define STAT_PASS  2
#define STAT_DROP  3

// Per-source rate information
struct rate_data {
    __u64 window_start;
    __u32 packets;
    __u32 padding;
};

// Map 1: General packet statistics
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

// Map 2: Per-source DNS response tracking
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct rate_data);
} source_map SEC(".maps");

// Map 3: Global DNS response tracking
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rate_data);
} global_map SEC(".maps");

// Increment a statistics counter
static __always_inline void increment_stat(__u32 key)
{
    __u64 *value;

    value = bpf_map_lookup_elem(&stats_map, &key);

    if (value)
        __sync_fetch_and_add(value, 1);
}

// Update rate information and classify traffic
static __always_inline int check_rate(
    void *map,
    __u32 key,
    __u32 limit,
    __u64 now)
{
    struct rate_data *data;
    struct rate_data initial = {};

    data = bpf_map_lookup_elem(map, &key);

    // First packet from this source
    if (!data) {
        initial.window_start = now;
        initial.packets = 1;

        bpf_map_update_elem(
            map,
            &key,
            &initial,
            BPF_ANY
        );

        return 0;
    }

    // Start a new measurement window
    if (now - data->window_start >= WINDOW_NS) {
        data->window_start = now;
        data->packets = 1;

        return 0;
    }

    // Increment packet count atomically.
    // Do not use the atomic instruction's return value.
    __sync_fetch_and_add(&data->packets, 1);

    // Separate read for threshold comparison
    return data->packets > limit;
}

SEC("xdp")
int dns_xdp_filter(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;

    // Count all incoming packets
    increment_stat(STAT_TOTAL);

    // Ethernet header
    eth = data;

    if ((void *)(eth + 1) > data_end)
        goto pass;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        goto pass;

    // IPv4 header
    ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        goto pass;

    if (ip->version != 4)
        goto pass;

    if (ip->ihl < 5)
        goto pass;

    if (ip->protocol != IPPROTO_UDP)
        goto pass;

    // Skip fragmented IPv4 packets
    if (ip->frag_off & bpf_htons(0x3FFF))
        goto pass;

    // UDP header
    udp = (void *)ip + ip->ihl * 4;

    if ((void *)(udp + 1) > data_end)
        goto pass;

    // DNS responses originate from UDP port 53
    if (udp->source != bpf_htons(DNS_PORT))
        goto pass;

    // DNS header starts after UDP header
    unsigned char *dns = (void *)(udp + 1);

    // DNS header must have at least 12 bytes
    if ((void *)(dns + 12) > data_end)
        goto pass;

    // QR bit = 1 means DNS response
    if (!(dns[2] & 0x80))
        goto pass;

    // Identified DNS response
    increment_stat(STAT_DNS);

    __u64 now = bpf_ktime_get_ns();

    // Source IPv4 address
    __u32 source = ip->saddr;

    // Global map key
    __u32 global_key = 0;

    // Check individual source rate
    int source_attack = check_rate(
        &source_map,
        source,
        SOURCE_LIMIT,
        now
    );

    // Check global DNS response rate
    int global_attack = check_rate(
        &global_map,
        global_key,
        GLOBAL_LIMIT,
        now
    );

    // Drop suspicious traffic
    if (source_attack || global_attack) {
        increment_stat(STAT_DROP);

        return XDP_DROP;
    }

pass:

    // Allow normal traffic
    increment_stat(STAT_PASS);

    return XDP_PASS;
}

// License required for GPL-compatible BPF helpers
char LICENSE[] SEC("license") = "GPL";
