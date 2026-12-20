/**
 * @file netStats.c
 * @brief Managed-mode aggregation, sampling and the once-per-second summary.
 */
#define _GNU_SOURCE
#include "netStats.h"

#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "addr.h"
#include "flowTable.h"
#include "dashboard_sender.h"

// ----------------------------------------------------------------- counters
enum { P_TCP, P_UDP, P_ICMP, P_ICMPV6, P_ARP, P_IPV4, P_IPV6, P_OTHER, P_COUNT };
static const char* const P_NAMES[P_COUNT] = {
    "TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv4-other", "IPv6-other", "Other"};

typedef struct {
    uint64_t pkts, bytes;
    uint64_t cat_pkts[P_COUNT];
    uint64_t cat_bytes[P_COUNT];
    uint32_t samples;
} Interval;

static FlowTable g_flows;
static int       g_ready = 0;
static Interval  g_iv;
static uint64_t  g_total_pkts, g_total_bytes;
static uint64_t  g_flows_dropped_reported;

// Time: the hot path only reads the cached g_now_s; it is refreshed by
// netstats_report_due(), which the capture loop calls every N packets.
static uint32_t g_now_s;
static uint64_t g_last_report_ms;
static uint64_t g_interval_start_ns;
static int      g_fake_clock = 0;

// Sampling: spread the per-second sample budget across the second by taking
// every `stride`-th packet, where stride comes from the previous second's rate.
static uint64_t g_sample_stride = 1;
static uint64_t g_sample_counter;

static uint64_t clock_ns(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int netstats_init(uint32_t flow_capacity) {
    if (flowtable_init(&g_flows, flow_capacity) != 0) return -1;
    memset(&g_iv, 0, sizeof(g_iv));
    g_total_pkts = g_total_bytes = 0;
    g_flows_dropped_reported = 0;
    g_sample_stride = 1;
    g_sample_counter = 0;
    uint64_t coarse = clock_ns(CLOCK_MONOTONIC_COARSE);
    g_now_s = (uint32_t)(coarse / 1000000000ull);
    g_last_report_ms = coarse / 1000000ull;
    g_interval_start_ns = clock_ns(CLOCK_MONOTONIC);
    g_ready = 1;
    return 0;
}

void netstats_free(void) {
    if (!g_ready) return;
    flowtable_free(&g_flows);
    g_ready = 0;
}

void netstats_set_time_for_test(uint32_t now_s) {
    g_fake_clock = 1;
    g_now_s = now_s;
}

static inline int classify(const PacketMetadata* m) {
    if (m->ip_version == 4) {
        switch (m->l3_protocol) {
            case IPPROTO_TCP:  return P_TCP;
            case IPPROTO_UDP:  return P_UDP;
            case IPPROTO_ICMP: return P_ICMP;
            default:           return P_IPV4;
        }
    }
    if (m->ip_version == 6) {
        switch (m->l3_protocol) {
            case IPPROTO_TCP:    return P_TCP;
            case IPPROTO_UDP:    return P_UDP;
            case IPPROTO_ICMPV6: return P_ICMPV6;
            default:             return P_IPV6;
        }
    }
    return (m->ether_type == 0x0806) ? P_ARP : P_OTHER;
}

int netstats_observe(const PacketMetadata* m) {
    if (!g_ready) return 1;
    const uint32_t len = (uint32_t)m->packet_size;
    const int cat = classify(m);

    g_iv.pkts++;
    g_iv.bytes += len;
    g_iv.cat_pkts[cat]++;
    g_iv.cat_bytes[cat] += len;

    if (m->ip_version) {
        FlowKey k;
        flowkey_make(&k, m->ip_version, m->src_addr, m->dest_addr,
                     m->src_port, m->dest_port, m->l3_protocol);
        flowtable_update(&g_flows, &k, len, m->tcp_flags, g_now_s);
    }

    if (g_iv.samples < NETSTATS_SAMPLES_PER_SEC &&
        (g_sample_counter++ % g_sample_stride) == 0) {
        g_iv.samples++;
        return 1;
    }
    return 0;
}

int netstats_report_due(void) {
    if (!g_ready) return 0;
    uint64_t now_ms = clock_ns(CLOCK_MONOTONIC_COARSE) / 1000000ull;
    if (!g_fake_clock) g_now_s = (uint32_t)(now_ms / 1000ull);
    return now_ms - g_last_report_ms >= 1000;
}

// ------------------------------------------------------------ report build
typedef struct {
    uint32_t pkts;
    uint64_t bytes;
    FlowKey key; // copied: entries can move during expiry, which runs after
} TopFlow;

#define TALKER_SLOTS 4096
typedef struct {
    uint8_t  addr[16];
    uint8_t  ip_version;
    uint8_t  used;
    uint32_t pkts;
    uint64_t bytes;
} Talker;

typedef struct {
    TopFlow flows[NETSTATS_TOP_N];
    int     n_flows;
    Talker  talkers[TALKER_SLOTS];
    uint32_t active;
} ReportCtx;

static ReportCtx g_rc; // ~160 KB; static to keep it off the stack

static uint32_t addr_hash(const uint8_t a[16]) {
    uint64_t w[2];
    memcpy(w, a, 16);
    uint64_t h = (w[0] ^ (w[1] * 0x9E3779B97F4A7C15ull)) * 0xBF58476D1CE4E5B9ull;
    return (uint32_t)(h >> 32);
}

static void on_flow(const FlowEntry* e, uint32_t dp, uint64_t db, void* vctx) {
    ReportCtx* c = vctx;
    c->active++;
    if (dp == 0) return; // idle this interval

    // Top-N by bytes this interval (N is tiny: linear insert beats a heap).
    int slot = -1;
    if (c->n_flows < NETSTATS_TOP_N) {
        slot = c->n_flows++;
    } else {
        int min = 0;
        for (int i = 1; i < NETSTATS_TOP_N; i++)
            if (c->flows[i].bytes < c->flows[min].bytes) min = i;
        if (db > c->flows[min].bytes) slot = min;
    }
    if (slot >= 0) c->flows[slot] = (TopFlow){dp, db, e->key};

    // Talkers: aggregate interval bytes per source address.
    uint32_t i = addr_hash(e->key.src) & (TALKER_SLOTS - 1);
    for (int probe = 0; probe < 32; probe++, i = (i + 1) & (TALKER_SLOTS - 1)) {
        Talker* t = &c->talkers[i];
        if (!t->used) {
            memcpy(t->addr, e->key.src, 16);
            t->ip_version = e->key.ip_version;
            t->used = 1;
        }
        if (t->ip_version == e->key.ip_version && memcmp(t->addr, e->key.src, 16) == 0) {
            t->pkts += dp;
            t->bytes += db;
            return;
        }
    }
    // Talker map full: this source is left out of the top list (approximate).
}

static int cmp_flow_desc(const void* a, const void* b) {
    uint64_t x = ((const TopFlow*)a)->bytes, y = ((const TopFlow*)b)->bytes;
    return (x < y) - (x > y);
}

static const char* proto_name(uint8_t p) {
    switch (p) {
        case IPPROTO_TCP:    return "TCP";
        case IPPROTO_UDP:    return "UDP";
        case IPPROTO_ICMP:   return "ICMP";
        case IPPROTO_ICMPV6: return "ICMPv6";
        default:             return "IP";
    }
}

typedef struct { char* buf; size_t n, len; } Out;

static void outf(Out* o, const char* fmt, ...) {
    if (o->len >= o->n) return;
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(o->buf + o->len, o->n - o->len, fmt, ap);
    va_end(ap);
    if (w > 0) o->len += (size_t)w;
    if (o->len >= o->n) o->len = o->n - 1; // truncated; keep it terminated
}

size_t netstats_build_report(char* buf, size_t n, double interval_s,
                             uint32_t kernel_pkts, uint32_t kernel_drops) {
    memset(&g_rc, 0, sizeof(g_rc));
    flowtable_collect_deltas(&g_flows, on_flow, &g_rc);
    qsort(g_rc.flows, (size_t)g_rc.n_flows, sizeof(TopFlow), cmp_flow_desc);

    // Top talkers out of the aggregation map.
    Talker top[NETSTATS_TOP_N];
    int nt = 0;
    for (int i = 0; i < TALKER_SLOTS; i++) {
        const Talker* t = &g_rc.talkers[i];
        if (!t->used) continue;
        if (nt < NETSTATS_TOP_N) { top[nt++] = *t; continue; }
        int min = 0;
        for (int j = 1; j < NETSTATS_TOP_N; j++) if (top[j].bytes < top[min].bytes) min = j;
        if (t->bytes > top[min].bytes) top[min] = *t;
    }
    for (int a = 0; a < nt; a++)            // tiny selection sort, N = 10
        for (int b = a + 1; b < nt; b++)
            if (top[b].bytes > top[a].bytes) { Talker tmp = top[a]; top[a] = top[b]; top[b] = tmp; }

    if (interval_s <= 0) interval_s = 1.0;
    const uint64_t dropped_iv = g_flows.dropped - g_flows_dropped_reported;
    Out o = {buf, n, 0};
    char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];

    outf(&o, "{\"msg_type\":\"net_summary\",\"interval_s\":%.3f,", interval_s);
    outf(&o, "\"pkts\":%llu,\"bytes\":%llu,\"pps\":%.0f,\"mbps\":%.3f,",
         (unsigned long long)g_iv.pkts, (unsigned long long)g_iv.bytes,
         g_iv.pkts / interval_s, g_iv.bytes * 8.0 / 1e6 / interval_s);
    outf(&o, "\"total_pkts\":%llu,\"total_bytes\":%llu,",
         (unsigned long long)(g_total_pkts + g_iv.pkts),
         (unsigned long long)(g_total_bytes + g_iv.bytes));
    outf(&o, "\"active_flows\":%u,\"flow_capacity\":%u,\"flows_untracked\":%llu,",
         g_rc.active, g_flows.capacity, (unsigned long long)dropped_iv);
    outf(&o, "\"kernel_pkts\":%u,\"kernel_drops\":%u,\"sampled\":%u,\"dashboard_drops\":%lu,",
         kernel_pkts, kernel_drops, g_iv.samples, dashboard_send_drops());

    outf(&o, "\"protocols\":[");
    int first = 1;
    for (int i = 0; i < P_COUNT; i++) {
        if (!g_iv.cat_pkts[i]) continue;
        outf(&o, "%s[\"%s\",%llu,%llu]", first ? "" : ",", P_NAMES[i],
             (unsigned long long)g_iv.cat_pkts[i], (unsigned long long)g_iv.cat_bytes[i]);
        first = 0;
    }
    outf(&o, "],\"talkers\":[");
    for (int i = 0; i < nt; i++) {
        addr_to_str(top[i].ip_version, top[i].addr, s);
        outf(&o, "%s{\"ip\":\"%s\",\"pkts\":%u,\"bytes\":%llu}", i ? "," : "", s,
             top[i].pkts, (unsigned long long)top[i].bytes);
    }
    outf(&o, "],\"flows\":[");
    for (int i = 0; i < g_rc.n_flows; i++) {
        const TopFlow* f = &g_rc.flows[i];
        addr_to_str(f->key.ip_version, f->key.src, s);
        addr_to_str(f->key.ip_version, f->key.dst, d);
        outf(&o, "%s{\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,"
                 "\"proto\":\"%s\",\"pkts\":%u,\"bytes\":%llu}",
             i ? "," : "", s, d, f->key.sport, f->key.dport, proto_name(f->key.proto),
             f->pkts, (unsigned long long)f->bytes);
    }
    outf(&o, "]}");

    // Start the next interval.
    g_total_pkts += g_iv.pkts;
    g_total_bytes += g_iv.bytes;
    g_flows_dropped_reported = g_flows.dropped;
    uint64_t pkts = g_iv.pkts;
    memset(&g_iv, 0, sizeof(g_iv));
    g_sample_stride = pkts > NETSTATS_SAMPLES_PER_SEC ? pkts / NETSTATS_SAMPLES_PER_SEC : 1;
    g_sample_counter = 0;
    return o.len;
}

void netstats_report(uint32_t kernel_pkts, uint32_t kernel_drops) {
    if (!g_ready) return;
    uint64_t t = clock_ns(CLOCK_MONOTONIC);
    double interval_s = (double)(t - g_interval_start_ns) / 1e9;

    static char json[8192];
    netstats_build_report(json, sizeof(json), interval_s, kernel_pkts, kernel_drops);
    send_dashboard_json(json);

    flowtable_expire(&g_flows, g_now_s, NETSTATS_IDLE_TIMEOUT_S);

    g_interval_start_ns = t;
    g_last_report_ms = clock_ns(CLOCK_MONOTONIC_COARSE) / 1000000ull;
}
