#include "rawSocket.h"
#include "mmapSniffer.h" // <--- The new API
#include "packetParser.h"
#include "logger.h"
#include "deviceTracker.h"
#include "netStats.h"
#include "dashboard_sender.h"
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <stdlib.h>

// Global flag. sig_atomic_t is the only type the C standard guarantees can be
// written safely from within a signal handler.
volatile sig_atomic_t keep_running = 1;

void handle_signal(int signal) {
    (void)signal;
    keep_running = 0;
}

static void usage(const char* prog) {
    printf("Usage: %s <interface> [--dashboard ENDPOINT]\n"
           "  ENDPOINT: unix:@NAME (default %s), unix:/PATH, or udp:HOST:PORT\n",
           prog, DASHBOARD_DEFAULT_ENDPOINT);
}

int main(int argc, char** argv) {
    // Disable stdout buffering for immediate log output
    setbuf(stdout, NULL);

    const char* interface = NULL;
    const char* endpoint = NULL;   // NULL -> DASHBOARD_DEFAULT_ENDPOINT
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dashboard") == 0 && i + 1 < argc) {
            endpoint = argv[++i];
        } else if (argv[i][0] != '-' && !interface) {
            interface = argv[i];
        } else {
            usage(argv[0]);
            return 1;
        }
    }
    if (!interface) {
        usage(argv[0]);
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

    // Detect monitor mode using Kernel IOCTL (Robust)
    int is_monitor = is_interface_monitor_mode(interface);
    set_monitor_mode(is_monitor);

    // Stateful WiFi device inventory + security analysis (monitor mode).
    tracker_init();

    // Managed mode: flow table + per-second summaries (data/control split).
    if (!is_monitor && netstats_init(NETSTATS_DEFAULT_FLOWS) != 0) {
        fprintf(stderr, "[ERROR] Could not allocate the flow table\n");
        return 1;
    }
    
    log_message("[INFO] Initializing Sniffer on %s (%s mode)...\n", 
                interface, is_monitor ? "Monitor" : "Managed");
    log_message("[INFO] Dashboard endpoint: %s\n", dashboard_endpoint());

    // 1. Create Socket (Standard)
    int sock_fd = create_raw_socket(interface);
    if (sock_fd == -1) return 1;

    // 2. Setup Zero-Copy Engine
    if (setup_zero_copy_ring(sock_fd) != 0) {
        close_raw_socket(sock_fd, interface);
        return 1;
    }

    // 3. Start The Loop (Blocking)
    start_zero_copy_capture(sock_fd);

    // 4. Final security report (capture loop has exited, so no concurrency).
    //    Logger is still running here so the summary line is delivered.
    if (is_monitor) {
        tracker_final_report();
    }

    // 5. Cleanup
    netstats_free();
    cleanup_zero_copy_ring();
    close_raw_socket(sock_fd, interface);
    cleanup_logger();

    printf("Sniffer stopped gracefully.\n");
    return 0;
}