/**
 * @file recvBackend.c
 * @brief Baseline backends `recvfrom` (one syscall per packet) and `recvmmsg`
 *        (batch of 64 per syscall), on AF_PACKET SOCK_RAW sockets.
 *
 * Same worker shape as the ring engine: one socket + thread per worker,
 * PACKET_FANOUT_HASH when workers > 1, process_packet() per packet and
 * netstats_worker_tick() every TICK_PKTS packets. They exist to put a number
 * on what the TPACKET_V3 ring buys over the classic socket API: the copy per
 * packet and the syscall per packet/batch.
 *
 * Needs root (AF_PACKET); cannot be exercised without it.
 */
#define _GNU_SOURCE
#include "captureBackend.h"
#include "packetParser.h"
#include "logger.h"
#include "netStats.h"
#include "rawSocket.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <sys/uio.h>

extern volatile sig_atomic_t keep_running;

#define RECV_BATCH     64          // recvmmsg batch
#define TICK_PKTS      64          // tick + publish counters this often (= one recvmmsg batch)
#define RCV_TIMEOUT_MS 50          // so the loops notice keep_running / duration
#define SINGLE_BUF     65536       // recvfrom: fits a GRO super-packet
#define BATCH_BUF      2048        // recvmmsg: per-slot buffer (128 KB per worker, L2-resident)
#define SOCK_BUF_TOTAL (32u << 20) // same total kernel buffering as the TPACKET_V3 rings

typedef struct {
    int fd;
    unsigned id;
    int batch;                 // 0: recvfrom, 1: recvmmsg
    NsWorker* ns;
    CaptureCounters* cnt;
    pthread_t thread;
    int started;
} RWorker;

typedef struct {
    RWorker* ws;
    unsigned n;
} RCtx;

static void* worker_recvfrom(void* arg) {
    RWorker* w = arg;
    uint8_t* buf = aligned_alloc(64, SINGLE_BUF);
    if (!buf) return NULL;
    uint64_t pkts = 0, bytes = 0;
    while (keep_running) {
        // MSG_TRUNC: the return value is the real packet length even if it
        // does not fit the buffer.
        ssize_t n = recvfrom(w->fd, buf, SINGLE_BUF, MSG_TRUNC, NULL, NULL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {   // timeout: idle tick
                capture_counters_add(w->cnt, pkts, bytes);
                pkts = bytes = 0;
                netstats_worker_tick(w->ns);
                continue;
            }
            break;
        }
        const int caplen = n > SINGLE_BUF ? SINGLE_BUF : (int)n;
        process_packet(w->ns, buf, caplen, (int)n);
        pkts++;
        bytes += (uint64_t)n;
        if (pkts == TICK_PKTS) {
            capture_counters_add(w->cnt, pkts, bytes);
            pkts = bytes = 0;
            netstats_worker_tick(w->ns);
        }
    }
    capture_counters_add(w->cnt, pkts, bytes);
    netstats_worker_flush(w->ns);
    free(buf);
    return NULL;
}

static void* worker_recvmmsg(void* arg) {
    RWorker* w = arg;
    uint8_t* bufs = aligned_alloc(64, (size_t)RECV_BATCH * BATCH_BUF);
    if (!bufs) return NULL;
    struct mmsghdr msgs[RECV_BATCH];
    struct iovec iov[RECV_BATCH];
    for (int i = 0; i < RECV_BATCH; i++) {
        iov[i].iov_base = bufs + (size_t)i * BATCH_BUF;
        iov[i].iov_len = BATCH_BUF;
    }
    for (int i = 0; i < RECV_BATCH; i++) {   // set up once
        memset(&msgs[i], 0, sizeof(msgs[i]));
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    while (keep_running) {
        // Re-arm only what the kernel writes (no control buffer is used).
        for (int i = 0; i < RECV_BATCH; i++) {
            msgs[i].msg_len = 0;
            msgs[i].msg_hdr.msg_flags = 0;
        }
        // The timeout argument of recvmmsg is only checked between packets
        // (a known quirk), so SO_RCVTIMEO bounds the wait for the first one
        // and MSG_WAITFORONE returns as soon as one has arrived.
        int n = recvmmsg(w->fd, msgs, RECV_BATCH, MSG_WAITFORONE | MSG_TRUNC, NULL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                netstats_worker_tick(w->ns);
                continue;
            }
            break;
        }
        uint64_t bytes = 0;
        for (int i = 0; i < n; i++) {
            const unsigned len = msgs[i].msg_len;   // real length (MSG_TRUNC)
            const int caplen = len > BATCH_BUF ? BATCH_BUF : (int)len;
            process_packet(w->ns, (const unsigned char*)iov[i].iov_base, caplen, (int)len);
            bytes += len;
        }
        capture_counters_add(w->cnt, (uint64_t)n, bytes);
        netstats_worker_tick(w->ns);
    }
    netstats_worker_flush(w->ns);
    free(bufs);
    return NULL;
}

static int start_workers(void* ctx) {
    RCtx* c = ctx;
    for (unsigned i = 0; i < c->n; i++) {
        RWorker* w = &c->ws[i];
        if (pthread_create(&w->thread, NULL, w->batch ? worker_recvmmsg : worker_recvfrom, w) != 0) {
            perror("[ERROR] pthread_create");
            keep_running = 0;
            return -1;
        }
        w->started = 1;
        char name[16];
        snprintf(name, sizeof(name), "%s-%u", w->batch ? "rmmsg" : "rfrom", (unsigned)(uint8_t)i);
        pthread_setname_np(w->thread, name);
    }
    log_message("[INFO] Capture running. Summaries go to the dashboard once per second.\n");
    return 0;
}

static void join_workers(void* ctx) {
    RCtx* c = ctx;
    for (unsigned i = 0; i < c->n; i++)
        if (c->ws[i].started) pthread_join(c->ws[i].thread, NULL);
}

// PACKET_STATISTICS (non-ring sockets: struct tpacket_stats) resets on read.
static void read_kernel_stats(void* ctx, uint32_t* pkts, uint32_t* drops) {
    RCtx* c = ctx;
    *pkts = *drops = 0;
    for (unsigned i = 0; i < c->n; i++) {
        struct tpacket_stats st;
        socklen_t len = sizeof(st);
        memset(&st, 0, sizeof(st));
        if (getsockopt(c->ws[i].fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
            *pkts += st.tp_packets;   // includes the dropped ones
            *drops += st.tp_drops;
        }
    }
}

static int recv_run(const CaptureConfig* cfg, CaptureResult* out, int batch) {
    if (!cfg->iface) { fprintf(stderr, "[ERROR] this backend needs an interface\n"); return -1; }
    if (!cfg->managed) { fprintf(stderr, "[ERROR] monitor mode (radiotap) is only supported by the mmap_v3 backend\n"); return -1; }
    unsigned n = cfg->n_workers ? cfg->n_workers : 1;

    RWorker* ws = calloc(n, sizeof(RWorker));
    CaptureCounters* cnt = aligned_alloc(64, sizeof(CaptureCounters) * n);
    if (!ws || !cnt) { free(ws); free(cnt); return -1; }
    memset(cnt, 0, sizeof(CaptureCounters) * n);
    for (unsigned i = 0; i < n; i++) ws[i].fd = -1;

    const int group = capture_fanout_group();
    int bufsz = (int)(SOCK_BUF_TOTAL / n);
    if (bufsz < (8 << 20)) bufsz = 8 << 20;
    int ok = 1;
    for (unsigned i = 0; i < n && ok; i++) {
        RWorker* w = &ws[i];
        w->id = i;
        w->batch = batch;
        w->ns = netstats_worker(i);
        w->cnt = &cnt[i];
        w->fd = create_raw_socket(cfg->iface);
        if (w->fd < 0) { ok = 0; break; }
        struct timeval tv = {0, RCV_TIMEOUT_MS * 1000};
        if (setsockopt(w->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) { perror("[ERROR] SO_RCVTIMEO"); ok = 0; break; }
        // FORCE ignores net.core.rmem_max (needs CAP_NET_ADMIN, which we have as root).
        if (setsockopt(w->fd, SOL_SOCKET, SO_RCVBUFFORCE, &bufsz, sizeof(bufsz)) < 0)
            setsockopt(w->fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
        if (n > 1 && capture_join_fanout(w->fd, group) != 0) ok = 0;
    }
    if (!ok) {
        for (unsigned i = 0; i < n; i++) if (ws[i].fd >= 0) close(ws[i].fd);
        free(ws); free(cnt);
        return -1;
    }
    log_message("[INFO] Capture: %u worker(s), %s, %d MB socket buffer each%s\n", n,
                batch ? "recvmmsg x64" : "recvfrom", bufsz >> 20, n > 1 ? ", PACKET_FANOUT_HASH" : "");

    RCtx c = {ws, n};
    CaptureHooks h = {.ctx = &c, .start = start_workers, .kernel_stats = read_kernel_stats,
                      .join = join_workers, .counters = cnt, .n_counters = n};
    int rc = capture_control_run(cfg, &h, out);

    for (unsigned i = 0; i < n; i++) {
        if (i == 0) close_raw_socket(ws[i].fd, cfg->iface);   // logs + drops promisc
        else close(ws[i].fd);
    }
    free(ws);
    free(cnt);
    return rc;
}

static int recvfrom_run(const CaptureConfig* cfg, CaptureResult* out) { return recv_run(cfg, out, 0); }
static int recvmmsg_run(const CaptureConfig* cfg, CaptureResult* out) { return recv_run(cfg, out, 1); }

const CaptureBackend capture_backend_recvfrom = {
    "recvfrom", "AF_PACKET SOCK_RAW, one recvfrom() per packet (baseline)", 1, recvfrom_run};
const CaptureBackend capture_backend_recvmmsg = {
    "recvmmsg", "AF_PACKET SOCK_RAW, recvmmsg() batches of 64 (baseline)", 1, recvmmsg_run};
