/**
 * @file captureBackend.h
 * @brief Pluggable capture backends behind one interface, plus the control
 *        loop and accounting they all share.
 *
 * Every backend runs N worker threads whose loop is process_packet() +
 * netstats_worker_tick(); only the way packets reach the worker differs
 * (TPACKET_V3 ring, recvfrom, recvmmsg, in-memory pcap replay). That is what
 * makes their numbers comparable.
 */
#ifndef CAPTURE_BACKEND_H
#define CAPTURE_BACKEND_H

#include <stdint.h>
#include <stdio.h>

typedef struct {
    const char* iface;        // live backends
    const char* pcap_path;    // pcap backend
    unsigned    n_workers;    // >=1; live backends use PACKET_FANOUT_HASH when >1; pcap emulates it with a symmetric 5-tuple hash
    int         managed;      // 1 = netstats path (monitor mode only supported by mmap_v3)
    unsigned    pcap_loops;   // pcap: replay the file this many times (default 1)
    double      duration_s;   // 0 = until Ctrl+C (live) / end of replay (pcap)
} CaptureConfig;

typedef struct {
    uint64_t pkts, bytes;               // processed by workers
    uint64_t kernel_pkts, kernel_drops; // cumulative from PACKET_STATISTICS (0 for pcap)
    uint64_t delta_drops;               // netstats ring+merge drops
    double   elapsed_s;                 // wall time of the capture phase only (pcap: excludes file loading)
    double   cpu_user_s, cpu_sys_s;     // getrusage(RUSAGE_SELF) delta over the capture phase
} CaptureResult;

typedef struct {
    const char* name;          // "mmap_v3" | "recvfrom" | "recvmmsg" | "pcap"
    const char* description;
    int needs_root;
    int (*run)(const CaptureConfig* cfg, CaptureResult* out);   // blocking; 0 ok, -1 setup failure
} CaptureBackend;

const CaptureBackend* capture_backend_find(const char* name);
void capture_backend_list(FILE* out);   // one line per backend: name, needs_root, description

// ---- Shared by the backends (not part of the user-facing interface) --------

/** Per-worker counters: written only by the owning worker (relaxed stores),
 *  read by the control thread. One cache line each, no false sharing. */
typedef struct {
    _Alignas(64) uint64_t pkts;
    uint64_t bytes;
} CaptureCounters;

static inline void capture_counters_add(CaptureCounters* c, uint64_t pkts, uint64_t bytes) {
    __atomic_store_n(&c->pkts, c->pkts + pkts, __ATOMIC_RELAXED);
    __atomic_store_n(&c->bytes, c->bytes + bytes, __ATOMIC_RELAXED);
}

/** Callbacks a backend gives the shared control loop. All optional except start. */
typedef struct {
    void* ctx;
    /** Called once, after the clock started: launch (or release) the workers. 0 ok. */
    int  (*start)(void* ctx);
    /** Interval counts since the last call (PACKET_STATISTICS resets on read). */
    void (*kernel_stats)(void* ctx, uint32_t* pkts, uint32_t* drops);
    /** Non-NULL: the run also ends when this returns 1 (pcap: replay finished). */
    int  (*finished)(void* ctx);
    /** Called once after the loop ends: stop and join the workers. */
    void (*join)(void* ctx);
    /** Sum of the per-worker counters (valid after join). */
    const CaptureCounters* counters;
    unsigned n_counters;
} CaptureHooks;

/**
 * The control plane shared by every backend: start the clock, call start(),
 * then until keep_running clears / duration_s elapses / finished() says so:
 * drain flow deltas every 50 ms and, once per second, read kernel counters
 * and emit the dashboard summary. Then join(), final drain, and fill the
 * result (pkts, bytes, kernel_*, delta_drops, elapsed_s, cpu_*).
 * @return 0, or -1 if start() failed.
 */
int capture_control_run(const CaptureConfig* cfg, const CaptureHooks* h, CaptureResult* out);

/** A fanout group id unlikely to collide with another process's. */
int capture_fanout_group(void);

/** Joins a PACKET_FANOUT_HASH group. 0 ok. */
int capture_join_fanout(int fd, int group);

/** CLOCK_MONOTONIC in nanoseconds. */
uint64_t capture_now_ns(void);

extern const CaptureBackend capture_backend_mmap_v3;
extern const CaptureBackend capture_backend_recvfrom;
extern const CaptureBackend capture_backend_recvmmsg;
extern const CaptureBackend capture_backend_pcap;

#define PCAP_LINKTYPE_ETHERNET 1
#define PCAP_LINKTYPE_RADIOTAP 127   // 802.11 frames with a radiotap header (monitor-mode captures)

/** Link type of a pcap file (1 Ethernet, 127 radiotap, ...), or -1 if it is not a readable pcap. */
int pcap_file_linktype(const char* path);

#endif // CAPTURE_BACKEND_H
