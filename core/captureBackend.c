/**
 * @file captureBackend.c
 * @brief Backend registry and the control loop / accounting shared by all backends.
 */
#define _GNU_SOURCE
#include "captureBackend.h"
#include "logger.h"
#include "netStats.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <linux/if_packet.h>

extern volatile sig_atomic_t keep_running;   // main.c (and the bench programs)

#define CONTROL_MS 50   // drain cadence

static const CaptureBackend* const REGISTRY[] = {
    &capture_backend_mmap_v3,
    &capture_backend_recvfrom,
    &capture_backend_recvmmsg,
    &capture_backend_pcap,
};
#define N_BACKENDS (sizeof(REGISTRY) / sizeof(REGISTRY[0]))

const CaptureBackend* capture_backend_find(const char* name) {
    if (!name) return NULL;
    for (size_t i = 0; i < N_BACKENDS; i++)
        if (strcmp(REGISTRY[i]->name, name) == 0) return REGISTRY[i];
    return NULL;
}

void capture_backend_list(FILE* out) {
    for (size_t i = 0; i < N_BACKENDS; i++)
        fprintf(out, "%-10s root=%-3s %s\n", REGISTRY[i]->name,
                REGISTRY[i]->needs_root ? "yes" : "no", REGISTRY[i]->description);
}

uint64_t capture_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int capture_fanout_group(void) {
    uint64_t x = capture_now_ns() ^ ((uint64_t)getpid() << 32);
    x ^= x >> 29; x *= 0xbf58476d1ce4e5b9ull; x ^= x >> 32;
    return (int)(x & 0xffff);
}

/**
 * PACKET_FANOUT_HASH: the kernel picks the socket from a symmetric flow hash,
 * so every packet of a connection (both directions) reaches the same worker
 * and that worker's flow table stays the only place the flow lives.
 * FLAG_DEFRAG: IP fragments are reassembled first, so they hash like the
 * rest of their flow.
 */
int capture_join_fanout(int fd, int group) {
    int arg = (group & 0xffff) | ((PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_DEFRAG) << 16);
    if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &arg, sizeof(arg)) < 0) {
        perror("[ERROR] setsockopt PACKET_FANOUT");
        return -1;
    }
    return 0;
}

static void sleep_ms(long ms) {
    struct timespec ts = {0, ms * 1000000L};
    nanosleep(&ts, NULL);   // EINTR on Ctrl+C is fine: the caller re-checks
}

static double tv_s(struct timeval tv) { return (double)tv.tv_sec + (double)tv.tv_usec / 1e6; }

int capture_control_run(const CaptureConfig* cfg, const CaptureHooks* h, CaptureResult* out) {
    memset(out, 0, sizeof(*out));
    struct rusage ru0, ru1;
    getrusage(RUSAGE_SELF, &ru0);
    const uint64_t t0 = capture_now_ns();

    if (h->start && h->start(h->ctx) != 0) {
        if (h->join) h->join(h->ctx);
        return -1;
    }

    // Polling slice: fine when the run can end by itself (short replays must
    // not be rounded up to 50 ms), coarse otherwise.
    const long slice_ms = h->finished ? 1 : CONTROL_MS;
    uint64_t next_drain = t0 + (uint64_t)CONTROL_MS * 1000000ull;
    uint64_t next_report = t0 + 1000000000ull;
    const uint64_t deadline = cfg->duration_s > 0 ? t0 + (uint64_t)(cfg->duration_s * 1e9) : 0;

    while (keep_running) {
        sleep_ms(slice_ms);
        const uint64_t now = capture_now_ns();
        if (deadline && now >= deadline) { keep_running = 0; break; }
        if (h->finished && h->finished(h->ctx)) break;
        if (now >= next_drain) {
            next_drain = now + (uint64_t)CONTROL_MS * 1000000ull;
            if (cfg->managed) netstats_control_drain();
        }
        if (now >= next_report) {
            next_report = now + 1000000000ull;
            uint32_t kp = 0, kd = 0;
            if (h->kernel_stats) h->kernel_stats(h->ctx, &kp, &kd);
            out->kernel_pkts += kp;
            out->kernel_drops += kd;
            if (cfg->managed) netstats_report(kp, kd);
            if (kd) log_message("[WARN] Kernel dropped %u packets in the last second\n", kd);
        }
    }

    if (h->join) h->join(h->ctx);
    const uint64_t t1 = capture_now_ns();
    getrusage(RUSAGE_SELF, &ru1);

    if (cfg->managed) netstats_control_drain();
    if (h->kernel_stats) {   // counts of the final partial second
        uint32_t kp = 0, kd = 0;
        h->kernel_stats(h->ctx, &kp, &kd);
        out->kernel_pkts += kp;
        out->kernel_drops += kd;
    }
    for (unsigned i = 0; i < h->n_counters; i++) {
        out->pkts += __atomic_load_n(&h->counters[i].pkts, __ATOMIC_RELAXED);
        out->bytes += __atomic_load_n(&h->counters[i].bytes, __ATOMIC_RELAXED);
    }
    if (cfg->managed) out->delta_drops = netstats_delta_drops();
    out->elapsed_s = (double)(t1 - t0) / 1e9;
    out->cpu_user_s = tv_s(ru1.ru_utime) - tv_s(ru0.ru_utime);
    out->cpu_sys_s = tv_s(ru1.ru_stime) - tv_s(ru0.ru_stime);
    return 0;
}
