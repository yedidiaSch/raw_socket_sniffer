/**
 * @file pcapBackend.c
 * @brief Backend `pcap`: replays a libpcap file from memory, as fast as the
 *        workers can go. No NIC, no root. It is the reproducible way to feed
 *        the pipeline a dataset of any size and flow count.
 *
 * The file is untrusted: every length is validated against the bytes that
 * are really there before it is used. The packet index is partitioned per
 * worker BEFORE the clock starts, by a symmetric 5-tuple hash (A->B and B->A
 * land on the same worker, like PACKET_FANOUT_HASH), so the timed phase is
 * only process_packet() + the per-block tick.
 */
#define _GNU_SOURCE
#include "captureBackend.h"
#include "packetParser.h"
#include "logger.h"
#include "netStats.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

extern volatile sig_atomic_t keep_running;

#define PCAP_MAX_CAPLEN   (256u * 1024u)   // anything larger is treated as corruption
#define PKTS_PER_TICK     2048             // ~ one TPACKET_V3 block of small packets
#define PCAP_GLOBAL_HDR   24u
#define PCAP_REC_HDR      16u

/* Index cost: 16 bytes per packet (pointer + caplen + wirelen), so 1 billion
 * packets need 16 GB of index on top of the mapped file. */
typedef struct {
    const uint8_t* data;
    uint32_t caplen;
    uint32_t wirelen;
} PktRef;

typedef struct {
    PktRef* refs;
    size_t n;
} Partition;

typedef struct {
    unsigned id;
    const Partition* part;
    unsigned loops;
    NsWorker* ns;
    CaptureCounters* cnt;
    pthread_barrier_t* barrier;
    uint64_t end_ns;      // written before the worker exits
    int done;
    pthread_t thread;
    int started;
} Replay;

typedef struct {
    Replay* rw;
    unsigned n;
    pthread_barrier_t barrier;
    uint64_t start_ns;
} Ctx;

// ---------------------------------------------------------------- hashing
static inline uint16_t rd16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdull;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ull;
    x ^= x >> 33;
    return x;
}

/** Symmetric flow hash: swapping source and destination gives the same value.
 *  Never reads past len. Non-IP frames hash on the (sorted) MAC pair. */
static uint64_t flow_hash(const uint8_t* p, uint32_t len) {
    if (len < 14) return 0;
    uint64_t a_ip = 0, b_ip = 0;
    uint32_t a_pt = 0, b_pt = 0, proto = 0;
    uint32_t off = 14;
    uint16_t et = rd16(p + 12);
    while ((et == 0x8100 || et == 0x88a8) && len >= off + 4) {   // VLAN tags
        et = rd16(p + off + 2);
        off += 4;
    }
    if (et == 0x0800 && len >= off + 20) {
        const uint8_t* ip = p + off;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0f) * 4;
        proto = ip[9];
        a_ip = rd32(ip + 12);
        b_ip = rd32(ip + 16);
        const int frag = (rd16(ip + 6) & 0x3fff) != 0;   // MF or offset: no ports
        if (!frag && ihl >= 20 && (proto == 6 || proto == 17 || proto == 132) && len >= off + ihl + 4) {
            a_pt = rd16(ip + ihl);
            b_pt = rd16(ip + ihl + 2);
        }
    } else if (et == 0x86dd && len >= off + 40) {
        const uint8_t* ip = p + off;
        proto = ip[6];
        for (int i = 0; i < 16; i += 8) {
            a_ip ^= ((uint64_t)rd32(ip + 8 + i) << 32) | rd32(ip + 12 + i);
            b_ip ^= ((uint64_t)rd32(ip + 24 + i) << 32) | rd32(ip + 28 + i);
        }
        if ((proto == 6 || proto == 17 || proto == 132) && len >= off + 44) {
            a_pt = rd16(ip + 40);
            b_pt = rd16(ip + 42);
        }
    } else {
        for (int i = 0; i < 6; i++) { a_ip = (a_ip << 8) | p[6 + i]; b_ip = (b_ip << 8) | p[i]; }
        proto = 0x100 | et;
    }
    // Order the two endpoints so the direction does not matter.
    uint64_t ka = (a_ip << 16) | a_pt, kb = (b_ip << 16) | b_pt;
    if (ka > kb) { uint64_t t = ka; ka = kb; kb = t; }
    return mix64(ka * 0x9E3779B97F4A7C15ull ^ mix64(kb) ^ proto);
}

// ------------------------------------------------------------ file loading
/* The file is mapped, not read into the heap: a 10 GB capture needs page
 * cache, not 10 GB of malloc. Pages are pre-faulted here (untimed) so the
 * replay does not measure page faults. */
static int load_file(const char* path, uint8_t** buf, size_t* len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[ERROR] Cannot open %s: %s\n", path, strerror(errno)); return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        fprintf(stderr, "[ERROR] %s is not a non-empty regular file\n", path);
        close(fd);
        return -1;
    }
    void* m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) { fprintf(stderr, "[ERROR] mmap %s: %s\n", path, strerror(errno)); return -1; }
    madvise(m, (size_t)st.st_size, MADV_WILLNEED);
    volatile uint8_t sink = 0;
    for (size_t o = 0; o < (size_t)st.st_size; o += 4096) sink ^= ((const uint8_t*)m)[o];
    (void)sink;
    *buf = m;
    *len = (size_t)st.st_size;
    return 0;
}

typedef struct { int swap; int nsec; } PcapFmt;

static int parse_global_header(const uint8_t* b, size_t len, PcapFmt* fmt, uint32_t* linktype) {
    if (len < PCAP_GLOBAL_HDR) { fprintf(stderr, "[ERROR] pcap: file shorter than the global header\n"); return -1; }
    uint32_t m;
    memcpy(&m, b, 4);
    if (m == 0xa1b2c3d4u)      { fmt->swap = 0; fmt->nsec = 0; }
    else if (m == 0xa1b23c4du) { fmt->swap = 0; fmt->nsec = 1; }
    else if (m == 0xd4c3b2a1u) { fmt->swap = 1; fmt->nsec = 0; }
    else if (m == 0x4d3cb2a1u) { fmt->swap = 1; fmt->nsec = 1; }
    else { fprintf(stderr, "[ERROR] pcap: bad magic 0x%08x (pcapng is not supported)\n", m); return -1; }
    uint32_t lt;
    memcpy(&lt, b + 20, 4);
    if (fmt->swap) lt = __builtin_bswap32(lt);
    *linktype = lt & 0x0fffffffu;   // upper bits carry FCS info
    return 0;
}

int pcap_file_linktype(const char* path) {
    uint8_t hdr[PCAP_GLOBAL_HDR];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (n != (ssize_t)sizeof(hdr)) return -1;
    PcapFmt fmt;
    uint32_t lt;
    if (parse_global_header(hdr, sizeof(hdr), &fmt, &lt) != 0) return -1;
    return (int)lt;
}

static inline uint32_t rdf(const uint8_t* p, int swap) {
    uint32_t v;
    memcpy(&v, p, 4);
    return swap ? __builtin_bswap32(v) : v;
}

/** Walks the records once. With parts == NULL it only counts per worker; with
 *  parts it also fills the refs. Stops at the first invalid record (keeps
 *  what came before). Returns total packets. */
static size_t walk_records(const uint8_t* b, size_t len, const PcapFmt* fmt, unsigned nw,
                           size_t* counts, Partition* parts, int* truncated) {
    size_t off = PCAP_GLOBAL_HDR, total = 0;
    size_t fill[NETSTATS_MAX_WORKERS] = {0};
    *truncated = 0;
    while (off < len) {
        if (len - off < PCAP_REC_HDR) { *truncated = 1; break; }
        uint32_t incl = rdf(b + off + 8, fmt->swap);
        uint32_t orig = rdf(b + off + 12, fmt->swap);
        off += PCAP_REC_HDR;
        if (incl > PCAP_MAX_CAPLEN || incl > len - off) { *truncated = 1; break; }
        const uint8_t* d = b + off;
        unsigned w = nw > 1 ? (unsigned)(flow_hash(d, incl) % nw) : 0;
        if (parts) {
            parts[w].refs[fill[w]++] = (PktRef){d, incl, orig < incl ? incl : orig};
        } else {
            counts[w]++;
        }
        off += incl;
        total++;
    }
    return total;
}

// ----------------------------------------------------------------- workers
static void* replay_main(void* arg) {
    Replay* r = arg;
    const PktRef* refs = r->part->refs;
    const size_t n = r->part->n;
    pthread_barrier_wait(r->barrier);

    for (unsigned loop = 0; loop < r->loops && keep_running; loop++) {
        size_t i = 0;
        while (i < n) {
            size_t end = i + PKTS_PER_TICK < n ? i + PKTS_PER_TICK : n;
            uint64_t bytes = 0;
            for (size_t k = i; k < end; k++) {
                if (k + 8 < n) __builtin_prefetch(refs[k + 8].data);
                process_packet(r->ns, refs[k].data, (int)refs[k].caplen, (int)refs[k].wirelen);
                bytes += refs[k].wirelen;
            }
            capture_counters_add(r->cnt, end - i, bytes);
            netstats_worker_tick(r->ns);
            i = end;
            if (!keep_running) break;
        }
    }
    netstats_worker_flush(r->ns);
    r->end_ns = capture_now_ns();
    __atomic_store_n(&r->done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int start_replay(void* ctx) {
    Ctx* c = ctx;
    c->start_ns = capture_now_ns();
    pthread_barrier_wait(&c->barrier);   // releases the workers (they are already created)
    return 0;
}

static int replay_finished(void* ctx) {
    Ctx* c = ctx;
    for (unsigned i = 0; i < c->n; i++)
        if (!__atomic_load_n(&c->rw[i].done, __ATOMIC_ACQUIRE)) return 0;
    return 1;
}

static void replay_join(void* ctx) {
    Ctx* c = ctx;
    for (unsigned i = 0; i < c->n; i++)
        if (c->rw[i].started) pthread_join(c->rw[i].thread, NULL);
}

static int pcap_run(const CaptureConfig* cfg, CaptureResult* out) {
    if (!cfg->pcap_path) { fprintf(stderr, "[ERROR] pcap backend needs --pcap FILE\n"); return -1; }
    unsigned nw = cfg->n_workers ? cfg->n_workers : 1;
    if (nw > NETSTATS_MAX_WORKERS) nw = NETSTATS_MAX_WORKERS;
    unsigned loops = cfg->pcap_loops ? cfg->pcap_loops : 1;

    // ---- load + index (not timed) ----
    const uint64_t tl0 = capture_now_ns();
    uint8_t* file = NULL;
    size_t flen = 0;
    if (load_file(cfg->pcap_path, &file, &flen) != 0) return -1;
    PcapFmt fmt;
    uint32_t linktype;
    if (parse_global_header(file, flen, &fmt, &linktype) != 0) { munmap(file, flen); return -1; }
    // Ethernet replays the managed path; radiotap (802.11) replays the monitor
    // path: the WiFi tracker is single-threaded, and the 5-tuple hash only
    // understands Ethernet, so a radiotap file always runs on one worker.
    const int radiotap = linktype == PCAP_LINKTYPE_RADIOTAP;
    if (linktype != PCAP_LINKTYPE_ETHERNET && !radiotap) {
        fprintf(stderr, "[ERROR] pcap: linktype %u not supported (need 1 = Ethernet or 127 = radiotap)\n", linktype);
        munmap(file, flen);
        return -1;
    }
    if (radiotap == cfg->managed) {
        fprintf(stderr, "[ERROR] pcap: linktype %u needs %s mode\n", linktype, radiotap ? "monitor" : "managed");
        munmap(file, flen);
        return -1;
    }
    if (radiotap) nw = 1;
    size_t counts[NETSTATS_MAX_WORKERS] = {0};
    int truncated = 0;
    size_t total = walk_records(file, flen, &fmt, nw, counts, NULL, &truncated);
    Partition parts[NETSTATS_MAX_WORKERS] = {0};
    int ok = 1;
    for (unsigned w = 0; w < nw; w++) {
        parts[w].refs = malloc((counts[w] ? counts[w] : 1) * sizeof(PktRef));
        if (!parts[w].refs) ok = 0;
        parts[w].n = counts[w];
    }
    Replay* rw = calloc(nw, sizeof(Replay));
    CaptureCounters* cnt = aligned_alloc(64, sizeof(CaptureCounters) * nw);
    if (!ok || !rw || !cnt) {
        fprintf(stderr, "[ERROR] pcap: out of memory building the packet index\n");
        goto fail;
    }
    memset(cnt, 0, sizeof(CaptureCounters) * nw);
    walk_records(file, flen, &fmt, nw, NULL, parts, &truncated);
    if (truncated) fprintf(stderr, "[WARN] pcap: file is truncated or has an invalid record; using the %zu packets before it\n", total);
    if (total == 0) fprintf(stderr, "[WARN] pcap: no packets in %s\n", cfg->pcap_path);
    log_message("[INFO] pcap: %zu packets (%zu MB file) indexed over %u worker(s) in %.2f s; replaying x%u\n",
                total, flen >> 20, nw, (double)(capture_now_ns() - tl0) / 1e9, loops);

    // ---- replay (timed) ----
    Ctx ctx = {.rw = rw, .n = nw};
    pthread_barrier_init(&ctx.barrier, NULL, nw + 1);
    unsigned created = 0;
    for (unsigned w = 0; w < nw; w++) {
        rw[w] = (Replay){.id = w, .part = &parts[w], .loops = loops, .ns = cfg->managed ? netstats_worker(w) : NULL,
                         .cnt = &cnt[w], .barrier = &ctx.barrier};
        if (pthread_create(&rw[w].thread, NULL, replay_main, &rw[w]) != 0) { perror("[ERROR] pthread_create"); break; }
        rw[w].started = 1;
        created++;
    }
    int rc = -1;
    if (created == nw) {
        CaptureHooks h = {.ctx = &ctx, .start = start_replay, .finished = replay_finished,
                          .join = replay_join, .counters = cnt, .n_counters = nw};
        rc = capture_control_run(cfg, &h, out);
        if (rc == 0 && replay_finished(&ctx)) {
            // Exact end of the slowest worker: the control loop only polls.
            uint64_t last = 0;
            for (unsigned w = 0; w < nw; w++) if (rw[w].end_ns > last) last = rw[w].end_ns;
            out->elapsed_s = (double)(last - ctx.start_ns) / 1e9;
        }
    } else {
        // Workers already created are parked at the barrier: cancel them.
        for (unsigned w = 0; w < created; w++) pthread_cancel(rw[w].thread);
        for (unsigned w = 0; w < created; w++) pthread_join(rw[w].thread, NULL);
    }
    pthread_barrier_destroy(&ctx.barrier);
    for (unsigned w = 0; w < nw; w++) free(parts[w].refs);
    free(rw); free(cnt); munmap(file, flen);
    return rc;

fail:
    for (unsigned w = 0; w < nw; w++) free(parts[w].refs);
    free(rw); free(cnt); munmap(file, flen);
    return -1;
}

const CaptureBackend capture_backend_pcap = {
    "pcap", "replay a libpcap file from memory, N workers, symmetric 5-tuple partition (no root)", 0, pcap_run};
