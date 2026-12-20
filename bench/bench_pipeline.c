/**
 * @file bench_pipeline.c
 * @brief Offline hot-path benchmark: no root, no NIC.
 *
 * Feeds pre-built Ethernet/IPv4/TCP packets (many distinct flows) straight
 * into process_packet(), exactly as the capture loop would, and reports
 * nanoseconds per packet on the capture thread. The logger thread runs as in
 * production unless --no-logger is given.
 *
 *   ./build/bench_pipeline [packets] [flows] [--no-logger]
 */
#define _GNU_SOURCE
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

int main(int argc, char** argv) {
    long n_pkts = 5000000;
    int n_flows = 4096; // power of two
    int use_logger = 1;
    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-logger") == 0) { use_logger = 0; continue; }
        if (pos == 0) n_pkts = atol(argv[i]);
        else if (pos == 1) n_flows = atoi(argv[i]);
        pos++;
    }
    if (n_flows <= 0 || (n_flows & (n_flows - 1))) { fprintf(stderr, "flows must be a power of two\n"); return 1; }

    unsigned char* pkts = aligned_alloc(64, (size_t)n_flows * PKT_LEN);
    uint32_t seed = 0x12345678u;
    for (int i = 0; i < n_flows; i++) build_packet(pkts + (size_t)i * PKT_LEN, &seed);

    if (use_logger) init_logger(NULL);
    set_monitor_mode(0);
    // Same setup as main.c in managed mode: flow table + summaries.
    if (netstats_init(NETSTATS_DEFAULT_FLOWS) != 0) { fprintf(stderr, "netstats_init failed\n"); return 1; }

    const unsigned mask = (unsigned)n_flows - 1;
    for (long i = 0; i < 200000; i++)                       // warm-up
        process_packet(pkts + (size_t)(i & mask) * PKT_LEN, PKT_LEN, PKT_LEN);

    // Mirrors the capture loop, including the every-256-packets report check
    // (the once-per-second summary cost is therefore part of the number).
    uint64_t t0 = now_ns();
    for (long i = 0; i < n_pkts; i++) {
        process_packet(pkts + (size_t)(i & mask) * PKT_LEN, PKT_LEN, PKT_LEN);
        if ((i & 255) == 255 && netstats_report_due()) netstats_report(0, 0);
    }
    uint64_t t1 = now_ns();

    if (use_logger) cleanup_logger();
    netstats_free();

    double ns = (double)(t1 - t0) / (double)n_pkts;
    printf("packets=%ld flows=%d logger=%s  %.1f ns/pkt  %.2f Mpps (capture thread)\n",
           n_pkts, n_flows, use_logger ? "on" : "off", ns, 1000.0 / ns);
    free(pkts);
    return 0;
}
