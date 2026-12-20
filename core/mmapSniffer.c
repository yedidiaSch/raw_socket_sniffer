/**
 * @file mmapSniffer.c
 * @brief Multi-threaded capture engine: TPACKET_V3 block rings + PACKET_FANOUT.
 */
#define _GNU_SOURCE
#include "mmapSniffer.h"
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
#define CONTROL_MS    50           // control thread: drain cadence

typedef struct {
    int fd;
    uint8_t* map;
    size_t map_len;
    struct tpacket_req3 req;
    unsigned id;
    NsWorker* ns;                  // NULL in monitor mode
    pthread_t thread;
    int started;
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

/**
 * PACKET_FANOUT_HASH: the kernel picks the socket from a symmetric flow hash,
 * so every packet of a connection (both directions) reaches the same worker
 * and that worker's flow table stays the only place the flow lives.
 * FLAG_DEFRAG: IP fragments are reassembled first, so they hash like the
 * rest of their flow.
 */
static int join_fanout(int fd, int group) {
    int arg = (group & 0xffff) | ((PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_DEFRAG) << 16);
    if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &arg, sizeof(arg)) < 0) {
        perror("[ERROR] setsockopt PACKET_FANOUT");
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
        struct tpacket3_hdr* ph =
            (struct tpacket3_hdr*)((uint8_t*)bd + bd->hdr.bh1.offset_to_first_pkt);
        for (uint32_t i = 0; i < n; i++) {
            // tp_snaplen = bytes in the block, tp_len = original size on the wire
            process_packet(w->ns, (const unsigned char*)ph + ph->tp_mac,
                           (int)ph->tp_snaplen, (int)ph->tp_len);
            ph = (struct tpacket3_hdr*)((uint8_t*)ph + ph->tp_next_offset);
        }

        // Release: our reads of the block finish before the kernel may reuse it.
        __atomic_store_n(&bd->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
        blk = (blk + 1) % w->req.tp_block_nr;

        netstats_worker_tick(w->ns);
    }
    netstats_worker_flush(w->ns);   // hand the last deltas to the control thread
    return NULL;
}

// PACKET_STATISTICS resets on read: each call returns the interval's counts.
static void read_kernel_stats(Worker* ws, unsigned n, uint32_t* pkts, uint32_t* drops) {
    *pkts = *drops = 0;
    for (unsigned i = 0; i < n; i++) {
        struct tpacket_stats_v3 st;
        socklen_t len = sizeof(st);
        memset(&st, 0, sizeof(st));
        if (getsockopt(ws[i].fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
            *pkts += st.tp_packets;   // includes the dropped ones
            *drops += st.tp_drops;
        }
    }
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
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

int capture_run(const char* iface, unsigned n_workers, int managed) {
    if (!managed) n_workers = 1;   // the WiFi tracker is single-threaded
    if (n_workers == 0) n_workers = 1;

    Worker* ws = calloc(n_workers, sizeof(Worker));
    if (!ws) return -1;
    for (unsigned i = 0; i < n_workers; i++) ws[i].fd = -1;

    size_t ring_bytes = CAPTURE_RING_TOTAL_BYTES / n_workers;
    if (ring_bytes < (8u << 20)) ring_bytes = 8u << 20;
    const int group = getpid() & 0xffff;

    // Setup order per socket: bind, ring, mmap, then join the fanout group, so
    // the kernel never steers packets to a socket that has no ring yet.
    for (unsigned i = 0; i < n_workers; i++) {
        Worker* w = &ws[i];
        w->id = i;
        w->ns = managed ? netstats_worker(i) : NULL;
        w->fd = create_raw_socket(iface);
        if (w->fd < 0 || setup_ring_v3(w, ring_bytes) != 0 ||
            (n_workers > 1 && join_fanout(w->fd, group) != 0)) {
            teardown(ws, n_workers, iface);
            free(ws);
            return -1;
        }
    }
    log_message("[INFO] Capture: %u worker(s), TPACKET_V3, %u x %u KB blocks per worker (%zu MB)%s\n",
                n_workers, ws[0].req.tp_block_nr, BLOCK_SIZE >> 10, ring_bytes >> 20,
                n_workers > 1 ? ", PACKET_FANOUT_HASH" : "");

    for (unsigned i = 0; i < n_workers; i++) {
        if (pthread_create(&ws[i].thread, NULL, worker_main, &ws[i]) != 0) {
            perror("[ERROR] pthread_create");
            keep_running = 0;
            break;
        }
        ws[i].started = 1;
        char name[16];
        snprintf(name, sizeof(name), "capture-%u", (unsigned)(uint8_t)i);   // i < 64
        pthread_setname_np(ws[i].thread, name);
    }

    // This thread is the control plane: drain flow deltas, once per second
    // read the kernel counters and emit the summary.
    log_message("[INFO] Capture running. Summaries go to the dashboard once per second.\n");
    uint64_t next_report = mono_ms() + 1000;
    while (keep_running) {
        struct timespec ts = {0, CONTROL_MS * 1000000L};
        nanosleep(&ts, NULL);   // EINTR on Ctrl+C is fine: the loop re-checks
        if (managed) netstats_control_drain();
        const uint64_t now = mono_ms();
        if (now >= next_report) {
            next_report = now + 1000;
            uint32_t kp, kd;
            read_kernel_stats(ws, n_workers, &kp, &kd);
            if (managed) netstats_report(kp, kd);
            if (kd) log_message("[WARN] Kernel dropped %u packets in the last second\n", kd);
        }
    }

    for (unsigned i = 0; i < n_workers; i++)
        if (ws[i].started) pthread_join(ws[i].thread, NULL);
    if (managed) netstats_control_drain();

    teardown(ws, n_workers, iface);
    free(ws);
    return 0;
}
