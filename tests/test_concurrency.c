/**
 * @file test_concurrency.c
 * @brief Multi-threaded tests, built with ThreadSanitizer.
 *
 *  1. SPSC ring stress: one producer, one consumer, strict FIFO, nothing lost.
 *  2. The real threading model: 4 workers observe packets and tick while the
 *     control thread drains and builds reports concurrently. Every packet must
 *     show up exactly once in the summaries, both in the counters and in the
 *     per-flow deltas, and TSan must see no data race.
 */
#define _GNU_SOURCE
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "netStats.h"
#include "spscRing.h"

volatile sig_atomic_t keep_running = 1;   // referenced by the core library

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

// ------------------------------------------------------------- SPSC stress
#define SPSC_N 2000000ull
static SpscRing g_ring;

static void* producer(void* arg) {
    (void)arg;
    for (uint64_t i = 1; i <= SPSC_N; i++)
        while (!spsc_push(&g_ring, &i)) { /* full: spin */ }
    return NULL;
}

static void test_spsc_stress(void) {
    CHECK(spsc_init(&g_ring, 1024, sizeof(uint64_t)) == 0);
    pthread_t th;
    pthread_create(&th, NULL, producer, NULL);
    uint64_t expect = 1, v, out_of_order = 0;
    while (expect <= SPSC_N) {
        if (spsc_pop(&g_ring, &v)) {
            if (v != expect) out_of_order++;
            expect++;
        }
    }
    pthread_join(th, NULL);
    CHECK(out_of_order == 0);
    CHECK(!spsc_pop(&g_ring, &v));   // drained
    spsc_free(&g_ring);
}

// ------------------------------------------------- workers + control thread
#define WORKERS 4
#define FLOWS_PER_WORKER 2          // 8 flows in total: all fit in the top-10 list
#define PKTS_PER_WORKER 300000

static int g_finished;

static void* worker(void* arg) {
    unsigned id = (unsigned)(uintptr_t)arg;
    NsWorker* w = netstats_worker(id);
    PacketMetadata m;
    memset(&m, 0, sizeof(m));
    m.ip_version = 4; m.l3_protocol = IPPROTO_TCP; m.ether_type = 0x0800;
    m.src_addr[0] = 10; m.src_addr[2] = (uint8_t)id;
    m.dest_addr[0] = 1; m.dest_port = 443; m.packet_size = 100;
    for (int i = 0; i < PKTS_PER_WORKER; i++) {
        m.src_addr[3] = (uint8_t)(i % FLOWS_PER_WORKER);
        netstats_observe(w, &m);
        if ((i & 1023) == 1023) netstats_worker_tick(w);
    }
    netstats_worker_flush(w);
    __atomic_add_fetch(&g_finished, 1, __ATOMIC_RELEASE);
    return NULL;
}

/** Sums every "pkts" value inside the report's "flows" array. */
static uint64_t sum_flow_pkts(const char* json) {
    const char* p = strstr(json, "\"flows\":[");
    uint64_t sum = 0;
    while (p && (p = strstr(p, "\"pkts\":")) != NULL) {
        p += 7;
        sum += strtoull(p, NULL, 10);
    }
    return sum;
}

static void test_workers_and_control(void) {
    CHECK(netstats_init(WORKERS, 1024) == 0);
    pthread_t th[WORKERS];
    for (uintptr_t i = 0; i < WORKERS; i++) pthread_create(&th[i], NULL, worker, (void*)i);

    static char buf[8192];
    uint64_t interval_pkts = 0, flow_pkts = 0;
    int reports = 0;
    while (__atomic_load_n(&g_finished, __ATOMIC_ACQUIRE) < WORKERS) {
        netstats_control_drain();
        netstats_build_report(buf, sizeof(buf), 1.0, 0, 0);
        const char* p = strstr(buf, "\"pkts\":");
        interval_pkts += p ? strtoull(p + 7, NULL, 10) : 0;
        flow_pkts += sum_flow_pkts(buf);
        reports++;
        struct timespec ts = {0, 200000};
        nanosleep(&ts, NULL);
    }
    for (int i = 0; i < WORKERS; i++) pthread_join(th[i], NULL);
    netstats_build_report(buf, sizeof(buf), 1.0, 0, 0);   // whatever is left
    const char* p = strstr(buf, "\"pkts\":");
    interval_pkts += p ? strtoull(p + 7, NULL, 10) : 0;
    flow_pkts += sum_flow_pkts(buf);

    const uint64_t total = (uint64_t)WORKERS * PKTS_PER_WORKER;
    CHECK(reports > 1);                                  // really ran concurrently
    CHECK(interval_pkts == total);                       // counters: exact
    CHECK(flow_pkts == total);                           // flow deltas: exact
    CHECK(strstr(buf, "\"delta_drops\":0") != NULL);
    CHECK(strstr(buf, "\"workers\":4") != NULL);
    netstats_free();
}

int main(void) {
    test_spsc_stress();
    test_workers_and_control();
    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all concurrency tests passed\n");
    return 0;
}
