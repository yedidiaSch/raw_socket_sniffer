/**
 * @file bench_pipeline.c
 * @brief Offline hot-path benchmark: no root, no NIC.
 *
 * Runs the same threads as the real engine, minus the NIC: N worker threads
 * feed pre-built Ethernet/IPv4/TCP packets (distinct flows per worker, as the
 * kernel's fanout hash would give them) into process_packet() and tick once
 * per "block"; the main thread is the control plane (drains flow deltas,
 * builds the 1 Hz summary and sends it). The logger thread runs unless
 * --no-logger is given.
 *
 *   ./build/bench_pipeline [packets-per-worker] [flows-per-worker] [--workers N] [--no-logger] [--json]
 *
 * --json: after the human lines, one line of JSON (schema sniffer-pipeline/1).
 * Flow tables are sized 2x flows-per-worker when that exceeds the default
 * (65536), so 1M flows per worker (1<<20) runs at 50% load.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#include "logger.h"
#include "packetParser.h"
#include "netStats.h"

volatile sig_atomic_t keep_running = 1; // normally defined in main.c

#define PKT_LEN 64

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint32_t xorshift(uint32_t* s) {
    uint32_t x = *s;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *s = x;
}

static void build_packet(unsigned char* p, uint32_t* seed) {
    memset(p, 0, PKT_LEN);
    p[12] = 0x08; p[13] = 0x00;                          // IPv4
    unsigned char* ip = p + 14;
    ip[0] = 0x45; ip[9] = 6;                             // TCP
    uint32_t s = 0x0A000000u | (xorshift(seed) & 0xFFFF); // 10.0.x.y
    uint32_t d = 0xC0A80000u | (xorshift(seed) & 0xFF);   // 192.168.0.z
    s = htonl(s); d = htonl(d);
    memcpy(ip + 12, &s, 4); memcpy(ip + 16, &d, 4);
    unsigned char* tcp = ip + 20;
    uint16_t sp = htons((uint16_t)(1024 + xorshift(seed) % 60000));
    uint16_t dp = htons((uint16_t)((xorshift(seed) & 1) ? 443 : 80));
    memcpy(tcp, &sp, 2); memcpy(tcp + 2, &dp, 2);
    tcp[12] = 0x50; tcp[13] = 0x10;                      // ACK
}

#define PKTS_PER_BLOCK 2048   // ~one 256 KB TPACKET_V3 block of 64-byte packets

typedef struct {
    unsigned id;
    long n_pkts;
    int n_flows;
    unsigned char* pkts;
    NsWorker* ns;
    pthread_barrier_t* start;
    uint64_t ns_elapsed;
    uint64_t max_tick_ns;     // longest single tick: the worst pause the sweep adds
    uint64_t full_pass_ns;    // one whole-table pass at once: what the old design paid every second
} BenchWorker;

static void* bench_worker(void* arg) {
    BenchWorker* b = arg;
    const unsigned mask = (unsigned)b->n_flows - 1;
    for (long i = 0; i < 200000; i++)                       // warm-up
        process_packet(b->ns, b->pkts + (size_t)(i & mask) * PKT_LEN, PKT_LEN, PKT_LEN);
    pthread_barrier_wait(b->start);

    uint64_t t0 = now_ns();
    for (long i = 0; i < b->n_pkts; i++) {
        process_packet(b->ns, b->pkts + (size_t)(i & mask) * PKT_LEN, PKT_LEN, PKT_LEN);
        if ((i % PKTS_PER_BLOCK) == PKTS_PER_BLOCK - 1) {
            uint64_t a = now_ns();
            netstats_worker_tick(b->ns);
            uint64_t d = now_ns() - a;
            if (d > b->max_tick_ns) b->max_tick_ns = d;
        }
    }
    // Reference: dirty every flow, then pass over the whole table at once, as
    // the old capture loop did once per second (deltas + expiry check).
    for (int i = 0; i < b->n_flows; i++)
        process_packet(b->ns, b->pkts + (size_t)i * PKT_LEN, PKT_LEN, PKT_LEN);
    uint64_t a = now_ns();
    netstats_worker_flush(b->ns);
    b->full_pass_ns = now_ns() - a;
    __atomic_store_n(&b->ns_elapsed, now_ns() - t0, __ATOMIC_RELEASE);
    return NULL;
}

int main(int argc, char** argv) {
    long n_pkts = 20000000;
    int n_flows = 4096; // power of two
    unsigned n_workers = 1;
    int use_logger = 1;
    int json = 0;
    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-logger") == 0) { use_logger = 0; continue; }
        if (strcmp(argv[i], "--json") == 0) { json = 1; continue; }
        if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) { n_workers = (unsigned)atoi(argv[++i]); continue; }
        if (pos == 0) n_pkts = atol(argv[i]);
        else if (pos == 1) n_flows = atoi(argv[i]);
        pos++;
    }
    if (n_flows <= 0 || (n_flows & (n_flows - 1)) || n_flows > (1 << 20)) {
        fprintf(stderr, "flows must be a power of two, at most %d\n", 1 << 20);
        return 1;
    }
    if (n_pkts <= 0) { fprintf(stderr, "packets must be > 0\n"); return 1; }
    if (n_workers < 1 || n_workers > NETSTATS_MAX_WORKERS) { fprintf(stderr, "bad --workers\n"); return 1; }

    if (use_logger) init_logger(NULL);
    set_monitor_mode(0);
    uint32_t table = (uint32_t)n_flows * 2 > NETSTATS_DEFAULT_FLOWS ? (uint32_t)n_flows * 2 : NETSTATS_DEFAULT_FLOWS;
    if (netstats_init(n_workers, table) != 0) { fprintf(stderr, "netstats_init failed\n"); return 1; }

    BenchWorker* bw = calloc(n_workers, sizeof(BenchWorker));
    pthread_t* th = calloc(n_workers, sizeof(pthread_t));
    pthread_barrier_t start;
    pthread_barrier_init(&start, NULL, n_workers + 1);
    for (unsigned w = 0; w < n_workers; w++) {
        bw[w] = (BenchWorker){w, n_pkts, n_flows, aligned_alloc(64, (size_t)n_flows * PKT_LEN),
                              netstats_worker(w), &start, 0, 0, 0};
        uint32_t seed = 0x12345678u + w * 0x9E3779B9u;   // different flows per worker
        for (int i = 0; i < n_flows; i++) build_packet(bw[w].pkts + (size_t)i * PKT_LEN, &seed);
        pthread_create(&th[w], NULL, bench_worker, &bw[w]);
    }

    // Control plane, as in capture_run(): drain every 50 ms, report every second.
    pthread_barrier_wait(&start);
    const uint64_t t0 = now_ns();
    uint64_t next_report = t0 + 1000000000ull;
    int reports = 0;
    unsigned finished = 0;
    while (finished < n_workers) {
        struct timespec ts = {0, 50 * 1000000L};
        nanosleep(&ts, NULL);
        netstats_control_drain();
        if (now_ns() >= next_report) { netstats_report(0, 0); reports++; next_report += 1000000000ull; }
        finished = 0;
        for (unsigned w = 0; w < n_workers; w++) finished += __atomic_load_n(&bw[w].ns_elapsed, __ATOMIC_ACQUIRE) != 0;
    }
    for (unsigned w = 0; w < n_workers; w++) pthread_join(th[w], NULL);
    const uint64_t wall = now_ns() - t0;

    char buf[8192];
    netstats_build_report(buf, sizeof(buf), 1.0, 0, 0);
    const char* dd = strstr(buf, "\"delta_drops\":");

    double sum_ns = 0;
    uint64_t max_tick = 0, full_pass = 0;
    for (unsigned w = 0; w < n_workers; w++) {
        sum_ns += (double)bw[w].ns_elapsed / (double)n_pkts;
        if (bw[w].max_tick_ns > max_tick) max_tick = bw[w].max_tick_ns;
        if (bw[w].full_pass_ns > full_pass) full_pass = bw[w].full_pass_ns;
    }
    const double per_pkt = sum_ns / n_workers;
    const double total = (double)n_pkts * n_workers;
    printf("workers=%u flows/worker=%d logger=%s  %.1f ns/pkt per worker  %.2f Mpps per worker  "
           "%.2f Mpps total (wall)  reports=%d  %.*s\n",
           n_workers, n_flows, use_logger ? "on" : "off", per_pkt, 1000.0 / per_pkt,
           total / ((double)wall / 1000.0), reports, dd ? (int)strcspn(dd, ",") : 0, dd ? dd : "");
    printf("  worst tick on a capture thread: %.1f us   (a whole-table pass at once: %.1f us)\n",
           max_tick / 1000.0, full_pass / 1000.0);

    if (json) {
        const double dds = dd ? strtod(dd + strlen("\"delta_drops\":"), NULL) : 0;
        printf("{\"schema\":\"sniffer-pipeline/1\",\"workers\":%u,\"flows_per_worker\":%d,\"pkts\":%.0f,"
               "\"elapsed_s\":%.6f,\"mpps_total\":%.4f,\"mpps_per_worker\":%.4f,\"ns_per_pkt\":%.2f,"
               "\"delta_drops\":%.0f,\"worst_tick_us\":%.1f,\"full_pass_us\":%.1f}\n",
               n_workers, n_flows, total, (double)wall / 1e9, total / ((double)wall / 1000.0),
               1000.0 / per_pkt, per_pkt, dds, max_tick / 1000.0, full_pass / 1000.0);
    }

    if (use_logger) cleanup_logger();
    netstats_free();
    for (unsigned w = 0; w < n_workers; w++) free(bw[w].pkts);
    free(bw); free(th);
    return 0;
}
