#include "rawSocket.h"
#include "mmapSniffer.h"
#include "captureBackend.h"
#include "packetParser.h"
#include "logger.h"
#include "deviceTracker.h"
#include "netStats.h"
#include "dashboard_sender.h"
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>

// Global flag. sig_atomic_t is the only type the C standard guarantees can be
// written safely from within a signal handler.
volatile sig_atomic_t keep_running = 1;

void handle_signal(int signal) {
    (void)signal;
    keep_running = 0;
}

static void usage(const char* prog) {
    printf("Usage:\n"
           "  %s <interface> [--backend mmap_v3|recvfrom|recvmmsg] [--workers N] [--duration S]\n"
           "                 [--stats-json PATH] [--dashboard ENDPOINT]\n"
           "  %s --backend pcap --pcap FILE [--loops N] [--workers N] [--stats-json PATH] [--dashboard ENDPOINT]\n"
           "  %s --list-backends\n"
           "  --backend:    capture method (default mmap_v3); live backends need root\n"
           "  --pcap FILE:  libpcap file to replay from memory (pcap backend; no root, no interface)\n"
           "  --loops N:    replay the file N times (default 1)\n"
           "  --workers N:  capture threads in managed mode (default: min(4, CPUs); monitor mode uses 1)\n"
           "  --duration S: stop after S seconds (default: Ctrl+C for live, end of replay for pcap)\n"
           "  --stats-json PATH: write the run record (pps, gbps, drops, cpu) as JSON at exit\n"
           "  --flows-per-worker N: flow table size per worker (power of two, default %d)\n"
           "  ENDPOINT:     unix:@NAME (default %s), unix:/PATH, or udp:HOST:PORT\n",
           prog, prog, prog, NETSTATS_DEFAULT_FLOWS, DASHBOARD_DEFAULT_ENDPOINT);
}

static int write_run_record(const char* path, const char* backend, unsigned workers,
                            const CaptureResult* r, const TrackerSummary* wifi) {
    const double pps = r->elapsed_s > 0 ? (double)r->pkts / r->elapsed_s : 0;
    const double gbps = r->elapsed_s > 0 ? (double)r->bytes * 8.0 / r->elapsed_s / 1e9 : 0;
    const double nspp = r->pkts ? (r->cpu_user_s + r->cpu_sys_s) / (double)r->pkts * 1e9 : 0;
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE* f = fopen(tmp, "w");
    if (!f) { perror("[ERROR] --stats-json"); return -1; }
    fprintf(f,
            "{\"schema\":\"sniffer-run/1\",\"backend\":\"%s\",\"workers\":%u,\"elapsed_s\":%.6f,"
            "\"pkts\":%llu,\"bytes\":%llu,\"kernel_pkts\":%llu,\"kernel_drops\":%llu,"
            "\"delta_drops\":%llu,\"pps\":%.1f,\"gbps\":%.6f,\"cpu_user_s\":%.6f,"
            "\"cpu_sys_s\":%.6f,\"ns_per_pkt_cpu\":%.1f,\"link\":\"%s\"",
            backend, workers, r->elapsed_s, (unsigned long long)r->pkts, (unsigned long long)r->bytes,
            (unsigned long long)r->kernel_pkts, (unsigned long long)r->kernel_drops,
            (unsigned long long)r->delta_drops, pps, gbps, r->cpu_user_s, r->cpu_sys_s, nspp,
            wifi ? "radiotap" : "ethernet");
    // Monitor mode: what the WiFi tracker concluded, so a replay can be checked against ground truth.
    if (wifi)
        fprintf(f, ",\"wifi\":{\"aps\":%d,\"clients\":%d,\"open_networks\":%d,\"evil_twins\":%d,"
                   "\"hidden\":%d,\"karma\":%d,\"mac_leaks\":%d,\"deauth_sources\":%d,"
                   "\"deauths\":%u,\"deauth_flood\":%s}",
                wifi->aps, wifi->clients, wifi->open_networks, wifi->evil_twins, wifi->hidden,
                wifi->karma, wifi->mac_leaks, wifi->deauth_sources, wifi->deauths,
                wifi->deauth_flood ? "true" : "false");
    fprintf(f, "}\n");
    if (fclose(f) != 0 || rename(tmp, path) != 0) { perror("[ERROR] --stats-json"); return -1; }
    return 0;
}

static int parse_ulong(const char* s, unsigned long min, unsigned long max, unsigned long* out) {
    char* end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < min || v > max) return -1;
    *out = v;
    return 0;
}

int main(int argc, char** argv) {
    // Disable stdout buffering for immediate log output
    setbuf(stdout, NULL);

    const char* interface = NULL;
    const char* endpoint = NULL;   // NULL -> DASHBOARD_DEFAULT_ENDPOINT
    const char* backend_name = "mmap_v3";
    const char* pcap_path = NULL;
    const char* stats_json = NULL;
    unsigned long workers = 0;     // 0 -> automatic
    unsigned long loops = 1;
    unsigned long flows = NETSTATS_DEFAULT_FLOWS;
    double duration = 0;
    for (int i = 1; i < argc; i++) {
        const int has_val = i + 1 < argc;
        if (strcmp(argv[i], "--list-backends") == 0) {
            capture_backend_list(stdout);
            return 0;
        } else if (strcmp(argv[i], "--dashboard") == 0 && has_val) {
            endpoint = argv[++i];
        } else if (strcmp(argv[i], "--backend") == 0 && has_val) {
            backend_name = argv[++i];
        } else if (strcmp(argv[i], "--pcap") == 0 && has_val) {
            pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--stats-json") == 0 && has_val) {
            stats_json = argv[++i];
        } else if (strcmp(argv[i], "--workers") == 0 && has_val) {
            if (parse_ulong(argv[++i], 1, NETSTATS_MAX_WORKERS, &workers) != 0) {
                fprintf(stderr, "[ERROR] --workers must be 1..%d\n", NETSTATS_MAX_WORKERS);
                return 1;
            }
        } else if (strcmp(argv[i], "--loops") == 0 && has_val) {
            if (parse_ulong(argv[++i], 1, 1000000, &loops) != 0) {
                fprintf(stderr, "[ERROR] --loops must be 1..1000000\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--flows-per-worker") == 0 && has_val) {
            if (parse_ulong(argv[++i], 1024, 1ul << 24, &flows) != 0) {
                fprintf(stderr, "[ERROR] --flows-per-worker must be 1024..%lu\n", 1ul << 24);
                return 1;
            }
        } else if (strcmp(argv[i], "--duration") == 0 && has_val) {
            char* end = NULL;
            duration = strtod(argv[++i], &end);
            if (*end != '\0' || !(duration > 0) || duration > 1e7) {
                fprintf(stderr, "[ERROR] --duration must be a positive number of seconds\n");
                return 1;
            }
        } else if (argv[i][0] != '-' && !interface) {
            interface = argv[i];
        } else {
            usage(argv[0]);
            return 1;
        }
    }
    const CaptureBackend* backend = capture_backend_find(backend_name);
    if (!backend) {
        fprintf(stderr, "[ERROR] unknown backend '%s'. Available:\n", backend_name);
        capture_backend_list(stderr);
        return 1;
    }
    const int is_pcap = strcmp(backend->name, "pcap") == 0;
    if (is_pcap ? !pcap_path : !interface) {
        usage(argv[0]);
        return 1;
    }
    if (!is_pcap && pcap_path) {
        fprintf(stderr, "[ERROR] --pcap only applies to --backend pcap\n");
        return 1;
    }

    if (init_logger(endpoint) != 0) return 1;

    // Handle both Ctrl+C (SIGINT) and `kill` (SIGTERM) so the capture loop
    // exits cleanly: promiscuous mode is restored, the ring is unmapped, and
    // the logger thread is joined. sigaction gives reliable, portable
    // semantics (no SysV one-shot reset). SA_RESTART is deliberately omitted
    // so the blocking poll() returns EINTR and the loop can check the flag.
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    // Monitor mode: live, ask the kernel whether the interface delivers
    // radiotap; pcap, the file's link type decides (127 = radiotap 802.11).
    // Only the ring engine and the pcap replay support it.
    int is_monitor = 0;
    if (is_pcap) {
        const int lt = pcap_file_linktype(pcap_path);
        if (lt < 0) {
            fprintf(stderr, "[ERROR] %s is not a readable pcap file\n", pcap_path);
            cleanup_logger();
            return 1;
        }
        is_monitor = lt == PCAP_LINKTYPE_RADIOTAP;
    } else if (interface) {
        is_monitor = is_interface_monitor_mode(interface);
    }
    set_monitor_mode(is_monitor);

    // Stateful WiFi device inventory + security analysis (monitor mode).
    tracker_init();

    // Managed mode: one statistics state per capture worker (no sharing).
    if (is_monitor) {
        workers = 1;
    } else if (workers == 0) {
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        workers = cpus < 1 ? 1 : (cpus > 4 ? 4 : (unsigned long)cpus);
    }
    if (!is_monitor && netstats_init((unsigned)workers, (uint32_t)flows) != 0) {
        fprintf(stderr, "[ERROR] Could not allocate the flow tables\n");
        return 1;
    }

    if (is_pcap)
        log_message("[INFO] Initializing Sniffer: backend pcap, file %s...\n", pcap_path);
    else
        log_message("[INFO] Initializing Sniffer on %s (%s mode, backend %s)...\n",
                    interface, is_monitor ? "Monitor" : "Managed", backend->name);
    log_message("[INFO] Dashboard endpoint: %s\n", dashboard_endpoint());

    // Blocking: worker threads capture, this thread runs the control plane.
    CaptureConfig cfg = {
        .iface = interface, .pcap_path = pcap_path, .n_workers = (unsigned)workers,
        .managed = !is_monitor, .pcap_loops = (unsigned)loops, .duration_s = duration,
    };
    CaptureResult res;
    memset(&res, 0, sizeof(res));
    int rc = backend->run(&cfg, &res);

    // Final security report (capture threads have exited, so no concurrency).
    // Logger is still running here so the summary line is delivered.
    TrackerSummary wifi;
    if (rc == 0 && is_monitor) {
        tracker_final_report();
        tracker_get_summary(&wifi);
    }

    // The run record is written on a clean stop, which includes Ctrl+C.
    if (rc == 0 && stats_json &&
        write_run_record(stats_json, backend->name, (unsigned)workers, &res, is_monitor ? &wifi : NULL) != 0)
        rc = -1;

    netstats_free();
    cleanup_logger();
    if (rc != 0) return 1;

    printf("Sniffer stopped gracefully.\n");
    return 0;
}
