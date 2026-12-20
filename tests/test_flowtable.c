/**
 * @file test_flowtable.c
 * @brief Flow table + net summary tests (offline, ASan/UBSan).
 */
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flowTable.h"
#include "netStats.h"

volatile sig_atomic_t keep_running = 1; // referenced by the capture loop

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void key_n(FlowKey* k, uint32_t n) {
    uint8_t s[16] = {0}, d[16] = {0};
    memcpy(s, &n, 4);
    d[0] = 192; d[1] = 168;
    flowkey_make(k, 4, s, d, (uint16_t)(n * 7), 443, IPPROTO_TCP);
}

static void test_update_and_find(void) {
    FlowTable t;
    CHECK(flowtable_init(&t, 1024) == 0);
    FlowKey k; key_n(&k, 1);
    flowtable_update(&t, &k, 100, 0x02, 10);
    flowtable_update(&t, &k, 200, 0x10, 11);
    flowtable_update(&t, &k, 300, 0x10, 12);
    const FlowEntry* e = flowtable_find(&t, &k);
    CHECK(e && e->pkts == 3 && e->bytes == 600);
    CHECK(e && e->tcp_flags == (0x02 | 0x10) && e->last_seen_s == 12);
    CHECK(t.count == 1);
    flowtable_free(&t);
}

static void test_many_flows(void) {
    FlowTable t;
    CHECK(flowtable_init(&t, 16384) == 0);
    for (uint32_t n = 0; n < 10000; n++) { FlowKey k; key_n(&k, n); flowtable_update(&t, &k, 64, 0, 1); }
    CHECK(t.count == 10000 && t.dropped == 0);
    int found = 0;
    for (uint32_t n = 0; n < 10000; n++) { FlowKey k; key_n(&k, n); found += flowtable_find(&t, &k) != NULL; }
    CHECK(found == 10000);
    flowtable_free(&t);
}

static void test_full_table_counts_drops(void) {
    FlowTable t;
    CHECK(flowtable_init(&t, 16) == 0);
    for (uint32_t n = 0; n < 100; n++) { FlowKey k; key_n(&k, n); flowtable_update(&t, &k, 64, 0, 1); }
    CHECK(t.count <= 16);
    CHECK(t.count + t.dropped == 100);
    flowtable_free(&t);
}

// Randomized check of backward-shift deletion against a brute-force model:
// a small, heavily loaded table makes long probe chains and wrap-around.
static void test_expire_random_vs_model(void) {
    enum { CAP = 256, KEYS = 600, ROUNDS = 4000 };
    FlowTable t;
    CHECK(flowtable_init(&t, CAP) == 0);
    int present[KEYS] = {0};
    uint32_t last[KEYS] = {0};
    uint32_t seed = 7, now = 1000;
    for (int r = 0; r < ROUNDS; r++) {
        seed = seed * 1103515245u + 12345u;
        uint32_t n = (seed >> 8) % KEYS;
        now += (seed >> 20) % 3;
        FlowKey k; key_n(&k, n);
        if (flowtable_update(&t, &k, 64, 0, now)) { present[n] = 1; last[n] = now; }
        if (r % 50 == 49) {
            const uint32_t idle = 20;
            flowtable_expire(&t, now, idle);
            for (int i = 0; i < KEYS; i++)
                if (present[i] && now - last[i] > idle) present[i] = 0;
            int mismatch = 0, live = 0;
            for (int i = 0; i < KEYS; i++) {
                FlowKey q; key_n(&q, (uint32_t)i);
                int in_table = flowtable_find(&t, &q) != NULL;
                if (in_table != present[i]) mismatch++;
                live += present[i];
            }
            CHECK(mismatch == 0);
            CHECK((int)t.count == live);
            if (mismatch) break;
        }
    }
    flowtable_free(&t);
}

typedef struct { uint32_t pkts; uint64_t bytes; int calls; } Sum;
static void sum_fn(const FlowEntry* e, uint32_t dp, uint64_t db, void* c) {
    (void)e; Sum* s = c; s->pkts += dp; s->bytes += db; s->calls++;
}

static void test_deltas(void) {
    FlowTable t;
    CHECK(flowtable_init(&t, 64) == 0);
    FlowKey a, b; key_n(&a, 1); key_n(&b, 2);
    flowtable_update(&t, &a, 100, 0, 1);
    flowtable_update(&t, &b, 50, 0, 1);
    Sum s1 = {0}; flowtable_collect_deltas(&t, sum_fn, &s1);
    CHECK(s1.pkts == 2 && s1.bytes == 150 && s1.calls == 2);
    flowtable_update(&t, &a, 10, 0, 2);
    Sum s2 = {0}; flowtable_collect_deltas(&t, sum_fn, &s2);
    CHECK(s2.pkts == 1 && s2.bytes == 10);
    flowtable_free(&t);
}

// Incremental sweep vs. a model: random traffic, random slice sizes, clock
// jumps that expire flows. Invariant: every packet is reported exactly once
// as a delta (none lost to expiry or backward shifts, none doubled), and
// flows idle past the timeout are gone after a full pass.
typedef struct { uint64_t pkts[512]; uint64_t bytes[512]; } DeltaSum;
static void sweep_sum(const FlowEntry* e, uint32_t dp, uint64_t db, void* ctx) {
    DeltaSum* s = ctx;
    uint32_t id; memcpy(&id, e->key.src, 4);
    s->pkts[id] += dp;
    s->bytes[id] += db;
}

static void test_sweep_random_vs_model(void) {
    FlowTable t;
    CHECK(flowtable_init(&t, 256) == 0);       // small: long probe chains, many shifts
    static DeltaSum got;
    memset(&got, 0, sizeof(got));
    uint64_t want_pkts[512] = {0}, want_bytes[512] = {0};
    uint32_t last_seen[512] = {0};
    uint32_t now = 1000, cursor = 0, seed = 0xC0FFEEu;

    for (int step = 0; step < 200000; step++) {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        uint32_t r = seed;
        if ((r & 7) != 0) {                       // traffic on one of 200 flows
            uint32_t id = (r >> 8) % 200;
            uint32_t len = 60 + (r >> 20) % 1400;
            FlowKey k; memset(&k, 0, sizeof(k));
            memcpy(k.src, &id, 4); k.ip_version = 4; k.proto = 6;
            if (flowtable_update(&t, &k, len, 0, now)) {
                want_pkts[id]++; want_bytes[id] += len; last_seen[id] = now;
            }
        } else if ((r & 0xF0) == 0) {
            now += (r >> 12) % 40;                // time passes, sometimes past the timeout
        } else {
            cursor = flowtable_sweep(&t, cursor, 1 + (r >> 16) % 64, now, 30, sweep_sum, &got, NULL);
        }
    }
    flowtable_sweep(&t, cursor, t.capacity, now, 30, sweep_sum, &got, NULL);  // full pass

    int mismatched = 0;
    for (int id = 0; id < 200; id++) {
        if (got.pkts[id] != want_pkts[id] || got.bytes[id] != want_bytes[id]) mismatched++;
        FlowKey k; memset(&k, 0, sizeof(k));
        uint32_t u = (uint32_t)id; memcpy(k.src, &u, 4); k.ip_version = 4; k.proto = 6;
        const FlowEntry* e = flowtable_find(&t, &k);
        if (want_pkts[id] && now - last_seen[id] > 30) CHECK(e == NULL);   // expired
    }
    CHECK(mismatched == 0);
    flowtable_free(&t);
}

static PacketMetadata meta_tcp(uint8_t last_octet, uint16_t dport, int size) {
    PacketMetadata m; memset(&m, 0, sizeof(m));
    m.ip_version = 4; m.l3_protocol = IPPROTO_TCP; m.ether_type = 0x0800;
    m.src_addr[0] = 10; m.src_addr[3] = last_octet;
    m.dest_addr[0] = 1; m.dest_addr[1] = 1; m.dest_addr[2] = 1; m.dest_addr[3] = 1;
    m.src_port = 40000; m.dest_port = dport; m.packet_size = size;
    return m;
}

static void test_net_summary(void) {
    CHECK(netstats_init(1, 1024) == 0);
    NsWorker* w = netstats_worker(0);
    CHECK(w != NULL);
    netstats_set_time_for_test(100);
    int sampled = 0;
    PacketMetadata big = meta_tcp(5, 443, 1500), small = meta_tcp(6, 80, 100);
    PacketMetadata arp; memset(&arp, 0, sizeof(arp)); arp.ether_type = 0x0806; arp.packet_size = 60;
    for (int i = 0; i < 1000; i++) sampled += netstats_observe(w, &big);
    for (int i = 0; i < 10; i++) sampled += netstats_observe(w, &small);
    sampled += netstats_observe(w, &arp);
    CHECK(sampled <= NETSTATS_SAMPLES_PER_SEC);
    CHECK(sampled > 0);
    netstats_worker_flush(w);   // the worker hands its flow deltas over

    char buf[8192];
    size_t len = netstats_build_report(buf, sizeof(buf), 1.0, 1011, 3);
    CHECK(len > 0 && buf[len - 1] == '}');
    CHECK(strstr(buf, "\"msg_type\":\"net_summary\"") != NULL);
    CHECK(strstr(buf, "\"pkts\":1011") != NULL);
    CHECK(strstr(buf, "\"active_flows\":2") != NULL);
    CHECK(strstr(buf, "\"kernel_drops\":3") != NULL);
    CHECK(strstr(buf, "[\"ARP\",1,60]") != NULL);
    // Heaviest flow must be listed first.
    char* first = strstr(buf, "\"flows\":[{\"src\":\"10.0.0.5\"");
    CHECK(first != NULL);

    // Second interval with no traffic: counters reset, totals kept.
    netstats_worker_flush(w);
    len = netstats_build_report(buf, sizeof(buf), 1.0, 0, 0);
    CHECK(strstr(buf, "\"pkts\":0,") != NULL);
    CHECK(strstr(buf, "\"total_pkts\":1011") != NULL);
    CHECK(strstr(buf, "\"flows\":[]") != NULL);
    netstats_free();
}

int main(void) {
    test_update_and_find();
    test_many_flows();
    test_full_table_counts_drops();
    test_expire_random_vs_model();
    test_deltas();
    test_sweep_random_vs_model();
    test_net_summary();
    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all flow-table tests passed\n");
    return 0;
}
