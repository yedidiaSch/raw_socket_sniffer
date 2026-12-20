/**
 * @file netStats.c
 * @brief Per-worker aggregation and the control-thread summary.
 *        See netStats.h for the threading model.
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
#include "dashboard_sender.h"
#include "flowTable.h"
#include "spscRing.h"

// ----------------------------------------------------------------- counters
enum { P_TCP, P_UDP, P_ICMP, P_ICMPV6, P_ARP, P_IPV4, P_IPV6, P_OTHER, P_COUNT };
static const char* const P_NAMES[P_COUNT] = {
    "TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv4-other", "IPv6-other", "Other"};

/** Cumulative counters, written by one worker, read by the control thread.
 *  The control thread derives interval values by subtracting its previous
 *  snapshot, so the worker never has to reset anything. */
typedef struct {
    uint64_t pkts, bytes;
    uint64_t cat_pkts[P_COUNT];
    uint64_t cat_bytes[P_COUNT];
    uint64_t samples;
    uint64_t flows_active;     // current table occupancy
    uint64_t flows_untracked;  // packets not tracked: table full
    uint64_t deltas_dropped;   // flow deltas lost: SPSC ring full
} Counters;

// Single writer: a relaxed atomic store of (old + v). On x86 this is a plain
// load/add/store, with no lock prefix; it only makes the cross-thread read
// well defined.
// Upper bound on sweep work per tick (~25 us at ~12 ns/slot). Leftover time
// budget carries over, so the pass still completes about once per second while
// packets flow; on an idle link (one tick per poll timeout) it takes a few
// seconds, which only delays idle expiry slightly.
#define SWEEP_MAX_SLOTS_PER_TICK 2048

#define PUB_ADD(w, field, v) \
    __atomic_store_n(&(w)->pub.field, (w)->pub.field + (v), __ATOMIC_RELAXED)
#define PUB_SET(w, field, v) __atomic_store_n(&(w)->pub.field, (v), __ATOMIC_RELAXED)
#define PUB_GET(w, field)    __atomic_load_n(&(w)->pub.field, __ATOMIC_RELAXED)

/** What a worker sends to the control thread for one flow. */
typedef struct {
    FlowKey  key;    // 40
    uint32_t pkts;
    uint32_t pad;
    uint64_t bytes;
} FlowDelta;         // 56 bytes


struct NsWorker {
    // Published counters on their own cache lines: the control thread reads
    // them, and they must not share a line with another worker's hot data.
    _Alignas(64) Counters pub;

    _Alignas(64) FlowTable flows;
    uint32_t now_s;
    // Sweep pacing: one full pass over the table per second, in slices sized
    // by the time elapsed since the previous tick.
    uint64_t last_tick_ns;
    uint64_t sweep_budget_ns;
    uint64_t ns_per_slot;
    uint32_t sweep_cursor;
    // Sampling: this worker's share of the per-second sample budget, spread
    // over the second with a stride based on the previous second's rate.
    uint32_t sample_budget;
    uint32_t sample_sec;
    uint32_t samples_this_sec;
    uint64_t sec_pkts;
    uint64_t sample_stride;
    uint64_t sample_counter;

    SpscRing deltas;
};

// ------------------------------------------------------------- global state
static NsWorker* g_workers;
static unsigned  g_n;
static int       g_fake_clock;
static uint32_t  g_fake_now_s;

// Control thread only.
static FlowTable g_merge;          // flow deltas of the current interval
static uint64_t  g_merge_dropped;  // deltas lost because the merge table was full
static Counters* g_prev;           // per-worker snapshot at the last report
static uint64_t  g_last_report_ns;

static uint64_t clock_ns(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int netstats_init(unsigned n_workers, uint32_t flow_capacity) {
    if (n_workers == 0 || n_workers > NETSTATS_MAX_WORKERS) return -1;
    g_workers = aligned_alloc(64, sizeof(NsWorker) * n_workers);
    g_prev = calloc(n_workers, sizeof(Counters));
    if (!g_workers || !g_prev) goto fail;
    memset(g_workers, 0, sizeof(NsWorker) * n_workers);
    g_n = n_workers;

    const uint64_t coarse = clock_ns(CLOCK_MONOTONIC_COARSE);
    uint32_t budget = NETSTATS_SAMPLES_PER_SEC / n_workers;
    if (budget == 0) budget = 1;
    for (unsigned i = 0; i < n_workers; i++) {
        NsWorker* w = &g_workers[i];
        if (flowtable_init(&w->flows, flow_capacity) != 0) goto fail;
        // Room for two full sweeps: a whole table's deltas fit even when the
        // control thread is a second behind or a shutdown flush lands on a
        // ring that is not empty yet.
        if (spsc_init(&w->deltas, 2 * w->flows.capacity, sizeof(FlowDelta)) != 0) goto fail;
        w->now_s = (uint32_t)(coarse / 1000000000ull);
        w->last_tick_ns = coarse;
        w->ns_per_slot = 1000000000ull / w->flows.capacity;
        if (w->ns_per_slot == 0) w->ns_per_slot = 1;
        w->sample_budget = budget;
        w->sample_sec = w->now_s;
        w->sample_stride = 1;
    }

    // The merge table holds the flows seen by all workers in one interval.
    // Twice the workers' combined capacity keeps it at most half full, so
    // probe chains stay short and it never drops when every flow is active.
    uint64_t cap = (uint64_t)flow_capacity * n_workers * 2;
    if (cap > (1u << 23)) cap = 1u << 23;   // 8M slots: ~0.6 GB, enough for 4M concurrent flows
    if (flowtable_init(&g_merge, (uint32_t)cap) != 0) goto fail;
    g_merge_dropped = 0;
    g_last_report_ns = clock_ns(CLOCK_MONOTONIC);
    return 0;

fail:
    netstats_free();
    return -1;
}

void netstats_free(void) {
    if (g_workers) {
        for (unsigned i = 0; i < g_n; i++) {
            if (g_workers[i].flows.entries) flowtable_free(&g_workers[i].flows);
            spsc_free(&g_workers[i].deltas);
        }
        free(g_workers);
    }
    if (g_merge.entries) flowtable_free(&g_merge);
    free(g_prev);
    g_workers = NULL;
    g_prev = NULL;
    g_n = 0;
    g_fake_clock = 0;
}

unsigned netstats_workers(void) { return g_n; }

NsWorker* netstats_worker(unsigned i) { return (g_workers && i < g_n) ? &g_workers[i] : NULL; }

uint64_t netstats_delta_drops(void) {
    uint64_t d = g_merge_dropped;
    for (unsigned i = 0; i < g_n; i++) d += PUB_GET(&g_workers[i], deltas_dropped);
    return d;
}

void netstats_set_time_for_test(uint32_t now_s) {
    g_fake_clock = 1;
    g_fake_now_s = now_s;
    for (unsigned i = 0; i < g_n; i++) g_workers[i].now_s = now_s;
}

// --------------------------------------------------------------- hot path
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

int netstats_observe(NsWorker* w, const PacketMetadata* m) {
    if (!w) return 1;
    const uint32_t len = (uint32_t)m->packet_size;
    const int cat = classify(m);

    PUB_ADD(w, pkts, 1);
    PUB_ADD(w, bytes, len);
    PUB_ADD(w, cat_pkts[cat], 1);
    PUB_ADD(w, cat_bytes[cat], len);

    if (m->ip_version) {
        FlowKey k;
        flowkey_make(&k, m->ip_version, m->src_addr, m->dest_addr,
                     m->src_port, m->dest_port, m->l3_protocol);
        flowtable_update(&w->flows, &k, len, m->tcp_flags, w->now_s);
    }

    w->sec_pkts++;
    if (w->samples_this_sec < w->sample_budget &&
        (w->sample_counter++ % w->sample_stride) == 0) {
        w->samples_this_sec++;
        PUB_ADD(w, samples, 1);
        return 1;
    }
    return 0;
}

// ------------------------------------------------------------ worker tick
static void push_delta(const FlowEntry* e, uint32_t dp, uint64_t db, void* ctx) {
    NsWorker* w = ctx;
    FlowDelta d = {e->key, dp, 0, db};
    if (!spsc_push(&w->deltas, &d)) PUB_ADD(w, deltas_dropped, 1);
}

static void publish_table_state(NsWorker* w) {
    PUB_SET(w, flows_active, w->flows.count);
    PUB_SET(w, flows_untracked, w->flows.dropped);
}

void netstats_worker_tick(NsWorker* w) {
    if (!w) return;
    const uint64_t now_ns = clock_ns(CLOCK_MONOTONIC_COARSE);
    w->now_s = g_fake_clock ? g_fake_now_s : (uint32_t)(now_ns / 1000000000ull);

    if (w->now_s != w->sample_sec) {                 // new second: re-plan sampling
        w->sample_stride = w->sec_pkts > w->sample_budget ? w->sec_pkts / w->sample_budget : 1;
        w->sec_pkts = 0;
        w->samples_this_sec = 0;
        w->sample_counter = 0;
        w->sample_sec = w->now_s;
    }

    // Advance the sweep in proportion to elapsed time: capacity slots/second.
    w->sweep_budget_ns += now_ns - w->last_tick_ns;
    w->last_tick_ns = now_ns;
    const uint64_t full_pass_ns = w->ns_per_slot * w->flows.capacity;
    if (w->sweep_budget_ns > full_pass_ns) w->sweep_budget_ns = full_pass_ns;
    uint32_t slots = (uint32_t)(w->sweep_budget_ns / w->ns_per_slot);
    if (slots > SWEEP_MAX_SLOTS_PER_TICK) slots = SWEEP_MAX_SLOTS_PER_TICK;
    if (slots) {
        w->sweep_budget_ns -= (uint64_t)slots * w->ns_per_slot;
        w->sweep_cursor = flowtable_sweep(&w->flows, w->sweep_cursor, slots, w->now_s,
                                          NETSTATS_IDLE_TIMEOUT_S, push_delta, w, NULL);
    }
    publish_table_state(w);
}

void netstats_worker_flush(NsWorker* w) {
    if (!w) return;
    w->sweep_cursor = flowtable_sweep(&w->flows, w->sweep_cursor, w->flows.capacity, w->now_s,
                                      NETSTATS_IDLE_TIMEOUT_S, push_delta, w, NULL);
    publish_table_state(w);
}

// ----------------------------------------------------------- control side
void netstats_control_drain(void) {
    FlowDelta d;
    for (unsigned i = 0; i < g_n; i++) {
        while (spsc_pop(&g_workers[i].deltas, &d)) {
            if (!flowtable_add(&g_merge, &d.key, d.pkts, d.bytes, 0)) g_merge_dropped++;
        }
    }
}

typedef struct {
    uint32_t pkts;
    uint64_t bytes;
    FlowKey key;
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
    if (dp == 0) return;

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

/** Snapshot of every worker's counters (relaxed loads), summed. */
static void snapshot(Counters* per_worker, Counters* sum) {
    memset(sum, 0, sizeof(*sum));
    for (unsigned i = 0; i < g_n; i++) {
        NsWorker* w = &g_workers[i];
        Counters* c = &per_worker[i];
        c->pkts = PUB_GET(w, pkts);
        c->bytes = PUB_GET(w, bytes);
        for (int p = 0; p < P_COUNT; p++) {
            c->cat_pkts[p] = PUB_GET(w, cat_pkts[p]);
            c->cat_bytes[p] = PUB_GET(w, cat_bytes[p]);
        }
        c->samples = PUB_GET(w, samples);
        c->flows_active = PUB_GET(w, flows_active);
        c->flows_untracked = PUB_GET(w, flows_untracked);
        c->deltas_dropped = PUB_GET(w, deltas_dropped);

        const uint64_t* src = (const uint64_t*)c;
        uint64_t* dst = (uint64_t*)sum;
        for (size_t k = 0; k < sizeof(Counters) / sizeof(uint64_t); k++) dst[k] += src[k];
    }
}

size_t netstats_build_report(char* buf, size_t n, double interval_s,
                             uint32_t kernel_pkts, uint32_t kernel_drops) {
    if (!g_workers) { if (n) buf[0] = '\0'; return 0; }
    netstats_control_drain();

    Counters cur[NETSTATS_MAX_WORKERS], now_sum, prev_sum;
    snapshot(cur, &now_sum);
    memset(&prev_sum, 0, sizeof(prev_sum));
    for (unsigned i = 0; i < g_n; i++) {
        const uint64_t* src = (const uint64_t*)&g_prev[i];
        uint64_t* dst = (uint64_t*)&prev_sum;
        for (size_t k = 0; k < sizeof(Counters) / sizeof(uint64_t); k++) dst[k] += src[k];
    }
    // Interval = now - previous snapshot (counters are cumulative).
    Counters iv;
    {
        const uint64_t* a = (const uint64_t*)&now_sum;
        const uint64_t* b = (const uint64_t*)&prev_sum;
        uint64_t* d = (uint64_t*)&iv;
        for (size_t k = 0; k < sizeof(Counters) / sizeof(uint64_t); k++) d[k] = a[k] - b[k];
    }

    memset(&g_rc, 0, sizeof(g_rc));
    flowtable_collect_deltas(&g_merge, on_flow, &g_rc);
    qsort(g_rc.flows, (size_t)g_rc.n_flows, sizeof(TopFlow), cmp_flow_desc);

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
    Out o = {buf, n, 0};
    char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];

    outf(&o, "{\"msg_type\":\"net_summary\",\"interval_s\":%.3f,\"workers\":%u,", interval_s, g_n);
    outf(&o, "\"pkts\":%llu,\"bytes\":%llu,\"pps\":%.0f,\"mbps\":%.3f,",
         (unsigned long long)iv.pkts, (unsigned long long)iv.bytes,
         iv.pkts / interval_s, iv.bytes * 8.0 / 1e6 / interval_s);
    outf(&o, "\"total_pkts\":%llu,\"total_bytes\":%llu,",
         (unsigned long long)now_sum.pkts, (unsigned long long)now_sum.bytes);
    outf(&o, "\"active_flows\":%llu,\"flow_capacity\":%llu,\"flows_untracked\":%llu,",
         (unsigned long long)now_sum.flows_active,
         (unsigned long long)g_workers[0].flows.capacity * g_n,
         (unsigned long long)iv.flows_untracked);
    outf(&o, "\"kernel_pkts\":%u,\"kernel_drops\":%u,\"sampled\":%llu,\"dashboard_drops\":%lu,"
             "\"delta_drops\":%llu,",
         kernel_pkts, kernel_drops, (unsigned long long)iv.samples, dashboard_send_drops(),
         (unsigned long long)(now_sum.deltas_dropped + g_merge_dropped));

    outf(&o, "\"protocols\":[");
    int first = 1;
    for (int i = 0; i < P_COUNT; i++) {
        if (!iv.cat_pkts[i]) continue;
        outf(&o, "%s[\"%s\",%llu,%llu]", first ? "" : ",", P_NAMES[i],
             (unsigned long long)iv.cat_pkts[i], (unsigned long long)iv.cat_bytes[i]);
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

    // Next interval.
    memcpy(g_prev, cur, sizeof(Counters) * g_n);
    flowtable_clear(&g_merge);
    return o.len;
}

void netstats_report(uint32_t kernel_pkts, uint32_t kernel_drops) {
    if (!g_workers) return;
    const uint64_t t = clock_ns(CLOCK_MONOTONIC);
    const double interval_s = (double)(t - g_last_report_ns) / 1e9;
    g_last_report_ns = t;

    static char json[8192];
    netstats_build_report(json, sizeof(json), interval_s, kernel_pkts, kernel_drops);
    send_dashboard_json(json);
}
