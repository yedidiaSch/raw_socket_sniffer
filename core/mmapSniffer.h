/**
 * @file mmapSniffer.h
 * @brief Multi-threaded zero-copy capture engine (TPACKET_V3 + PACKET_FANOUT).
 *
 * N worker threads, each with its own AF_PACKET socket and its own mmap'ed
 * block ring. The sockets join one fanout group, so the kernel spreads packets
 * across the workers by flow hash (both directions of a connection land on the
 * same worker). Each worker owns its statistics state; the calling thread
 * becomes the control thread (summaries, kernel drop counters).
 */

#ifndef MMAP_SNIFFER_H
#define MMAP_SNIFFER_H

/** Total ring memory shared out between the workers (each gets at least 8 MB). */
#define CAPTURE_RING_TOTAL_BYTES (32u << 20)

/**
 * @brief Runs the capture until keep_running is cleared. Blocking.
 *
 * @param iface     Interface name.
 * @param n_workers Capture threads (forced to 1 in monitor mode).
 * @param managed   1: managed mode, netstats must already be initialized with
 *                  n_workers workers. 0: monitor mode (WiFi tracker).
 * @return 0 on a clean stop, -1 if setup failed.
 */
int capture_run(const char* iface, unsigned n_workers, int managed);

int is_interface_monitor_mode(const char* iface_name);

#endif // MMAP_SNIFFER_H
