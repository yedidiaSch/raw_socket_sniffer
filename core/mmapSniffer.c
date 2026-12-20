/**
 * @file mmapSniffer.c
 * @brief Multi-threaded capture engine: TPACKET_V3 block rings + PACKET_FANOUT.
 */
#define _GNU_SOURCE
#include "mmapSniffer.h"
#include "captureBackend.h"
#include "packetParser.h"
#include "logger.h"
#include "netStats.h"
#include "rawSocket.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>

// Global flag from main.c to control the loops
#include <signal.h>
extern volatile sig_atomic_t keep_running;

#define BLOCK_SIZE    (1u << 18)   // 256 KB per block; a GRO super-packet (64 KB) fits
#define BLOCK_TIMEOUT 10           // ms: hand over a partly filled block on a slow link
#define POLL_MS       50

typedef struct {
    int fd;
    uint8_t* map;
    size_t map_len;
    struct tpacket_req3 req;
    unsigned id;
    NsWorker* ns;                  // NULL in monitor mode
    pthread_t thread;
    int started;
    CaptureCounters* cnt;
} Worker;

/**
 * @brief Probes the kernel to check if interface creates Radiotap headers.
 * This is robust and doesn't rely on the interface name.
 */
int is_interface_monitor_mode(const char* iface_name) {
    int temp_sock = socket(AF_INET, SOCK_DGRAM, 0); 
    if (temp_sock < 0) return 0; // Fallback

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface_name, IFNAMSIZ - 1);

    
    if (ioctl(temp_sock, SIOCGIFHWADDR, &ifr) == -1) {
        close(temp_sock);
        return 0;
    }

    close(temp_sock);

    // 803 = Radiotap (WIFI Monitor)
    // 1 = Ethernet
    return (ifr.ifr_hwaddr.sa_family == ARPHRD_IEEE80211_RADIOTAP);
}



/**
 * TPACKET_V3 hands packets over in blocks instead of fixed frames: the kernel
 * packs as many packets as fit into a block and passes the whole block when
 * it is full or BLOCK_TIMEOUT expires. One status check and one poll per
 * block instead of per packet, and variable-size packets waste no space.
 */
static int setup_ring_v3(Worker* w, size_t ring_bytes) {
    int version = TPACKET_V3;
    if (setsockopt(w->fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) < 0) {
        perror("[ERROR] setsockopt PACKET_VERSION (TPACKET_V3)");
        return -1;
    }
    memset(&w->req, 0, sizeof(w->req));
    w->req.tp_block_size = BLOCK_SIZE;
    w->req.tp_block_nr = (unsigned)(ring_bytes / BLOCK_SIZE);
    w->req.tp_frame_size = 2048;   // V3: only used for the kernel's sanity checks
    w->req.tp_frame_nr = (w->req.tp_block_size * w->req.tp_block_nr) / w->req.tp_frame_size;
    w->req.tp_retire_blk_tov = BLOCK_TIMEOUT;
    w->req.tp_feature_req_word = 0;
    if (setsockopt(w->fd, SOL_PACKET, PACKET_RX_RING, &w->req, sizeof(w->req)) < 0) {
        perror("[ERROR] setsockopt PACKET_RX_RING");
        return -1;
    }
    w->map_len = (size_t)w->req.tp_block_size * w->req.tp_block_nr;
    // The ring pages are kernel memory and never swapped; no MAP_LOCKED needed.
    w->map = mmap(NULL, w->map_len, PROT_READ | PROT_WRITE, MAP_SHARED, w->fd, 0);
    if (w->map == MAP_FAILED) {
        perror("[ERROR] mmap ring");
        w->map = NULL;
        return -1;
    }
    return 0;
}

static void* worker_main(void* arg) {
    Worker* w = arg;
    unsigned blk = 0;
    struct pollfd pfd = {.fd = w->fd, .events = POLLIN | POLLERR};

    while (keep_running) {
        struct tpacket_block_desc* bd =
            (struct tpacket_block_desc*)(w->map + (size_t)blk * w->req.tp_block_size);

        // Acquire: the kernel fills the block, then sets TP_STATUS_USER. All
        // reads of the packets must happen after we observe that flag.
        const uint32_t status = __atomic_load_n(&bd->hdr.bh1.block_status, __ATOMIC_ACQUIRE);
        if ((status & TP_STATUS_USER) == 0) {
            int ret = poll(&pfd, 1, POLL_MS);
            if (ret < 0 && errno != EINTR) break;
            netstats_worker_tick(w->ns);   // keep the sweep and clock moving when idle
            continue;
        }

        const uint32_t n = bd->hdr.bh1.num_pkts;
        uint64_t blk_bytes = 0;
        struct tpacket3_hdr* ph =
            (struct tpacket3_hdr*)((uint8_t*)bd + bd->hdr.bh1.offset_to_first_pkt);
        for (uint32_t i = 0; i < n; i++) {
            // tp_snaplen = bytes in the block, tp_len = original size on the wire
            process_packet(w->ns, (const unsigned char*)ph + ph->tp_mac,
                           (int)ph->tp_snaplen, (int)ph->tp_len);
            blk_bytes += ph->tp_len;
            ph = (struct tpacket3_hdr*)((uint8_t*)ph + ph->tp_next_offset);
        }

        capture_counters_add(w->cnt, n, blk_bytes);

        // Release: our reads of the block finish before the kernel may reuse it.
        __atomic_store_n(&bd->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
        blk = (blk + 1) % w->req.tp_block_nr;

        netstats_worker_tick(w->ns);
    }
    netstats_worker_flush(w->ns);   // hand the last deltas to the control thread
    return NULL;
}

// PACKET_STATISTICS resets on read: each call returns the interval's counts.
typedef struct {
    Worker* ws;
    unsigned n;
    int managed;
    CaptureCounters* cnt;
} Mmap;

static void read_kernel_stats(void* ctx, uint32_t* pkts, uint32_t* drops) {
    Mmap* m = ctx;
    *pkts = *drops = 0;
    for (unsigned i = 0; i < m->n; i++) {
        struct tpacket_stats_v3 st;
        socklen_t len = sizeof(st);
        memset(&st, 0, sizeof(st));
        if (getsockopt(m->ws[i].fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
            *pkts += st.tp_packets;   // includes the dropped ones
            *drops += st.tp_drops;
        }
    }
}

static void teardown(Worker* ws, unsigned n, const char* iface) {
    for (unsigned i = 0; i < n; i++) {
        if (ws[i].map) munmap(ws[i].map, ws[i].map_len);
        if (ws[i].fd >= 0) {
            if (i == 0) close_raw_socket(ws[i].fd, iface);   // logs + drops promisc
            else close(ws[i].fd);                            // close drops it too
        }
    }
}

static int start_workers(void* ctx) {
    Mmap* m = ctx;
    for (unsigned i = 0; i < m->n; i++) {
        Worker* w = &m->ws[i];
        if (pthread_create(&w->thread, NULL, worker_main, w) != 0) {
            perror("[ERROR] pthread_create");
            keep_running = 0;
            return -1;
        }
        w->started = 1;
        char name[16];
        snprintf(name, sizeof(name), "capture-%u", (unsigned)(uint8_t)i);   // i < 64
        pthread_setname_np(w->thread, name);
    }
    log_message("[INFO] Capture running. Summaries go to the dashboard once per second.\n");
    return 0;
}

static void join_workers(void* ctx) {
    Mmap* m = ctx;
    for (unsigned i = 0; i < m->n; i++)
        if (m->ws[i].started) pthread_join(m->ws[i].thread, NULL);
}

static int mmap_v3_run(const CaptureConfig* cfg, CaptureResult* out) {
    unsigned n_workers = cfg->n_workers;
    const int managed = cfg->managed;
    const char* iface = cfg->iface;
    if (!managed) n_workers = 1;   // the WiFi tracker is single-threaded
    if (n_workers == 0) n_workers = 1;

    Worker* ws = calloc(n_workers, sizeof(Worker));
    CaptureCounters* cnt = aligned_alloc(64, sizeof(CaptureCounters) * n_workers);
    if (!ws || !cnt) { free(ws); free(cnt); return -1; }
    memset(cnt, 0, sizeof(CaptureCounters) * n_workers);
    for (unsigned i = 0; i < n_workers; i++) ws[i].fd = -1;

    size_t ring_bytes = CAPTURE_RING_TOTAL_BYTES / n_workers;
    if (ring_bytes < (8u << 20)) ring_bytes = 8u << 20;
    const int group = capture_fanout_group();

    // Setup order per socket: bind, ring, mmap, then join the fanout group, so
    // the kernel never steers packets to a socket that has no ring yet.
    for (unsigned i = 0; i < n_workers; i++) {
        Worker* w = &ws[i];
        w->id = i;
        w->cnt = &cnt[i];
        w->ns = managed ? netstats_worker(i) : NULL;
        w->fd = create_raw_socket(iface);
        if (w->fd < 0 || setup_ring_v3(w, ring_bytes) != 0 ||
            (n_workers > 1 && capture_join_fanout(w->fd, group) != 0)) {
            teardown(ws, n_workers, iface);
            free(ws);
            free(cnt);
            return -1;
        }
    }
    log_message("[INFO] Capture: %u worker(s), TPACKET_V3, %u x %u KB blocks per worker (%zu MB)%s\n",
                n_workers, ws[0].req.tp_block_nr, BLOCK_SIZE >> 10, ring_bytes >> 20,
                n_workers > 1 ? ", PACKET_FANOUT_HASH" : "");

    Mmap m = {ws, n_workers, managed, cnt};
    CaptureConfig c = *cfg;
    c.n_workers = n_workers;
    CaptureHooks h = {.ctx = &m, .start = start_workers, .kernel_stats = read_kernel_stats,
                      .join = join_workers, .counters = cnt, .n_counters = n_workers};
    int rc = capture_control_run(&c, &h, out);

    teardown(ws, n_workers, iface);
    free(ws);
    free(cnt);
    return rc;
}

const CaptureBackend capture_backend_mmap_v3 = {
    "mmap_v3", "AF_PACKET TPACKET_V3 block ring + PACKET_FANOUT_HASH (zero-copy, default)", 1, mmap_v3_run};
