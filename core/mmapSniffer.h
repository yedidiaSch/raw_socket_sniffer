/**
 * @file mmapSniffer.h
 * @brief Multi-threaded zero-copy capture engine (TPACKET_V3 + PACKET_FANOUT).
 *
 * N worker threads, each with its own AF_PACKET socket and its own mmap'ed
 * block ring. The sockets join one fanout group, so the kernel spreads packets
 * across the workers by flow hash (both directions of a connection land on the
 * same worker). Each worker owns its statistics state; the calling thread
 * becomes the control thread (summaries, kernel drop counters).
 * Exposed as backend `mmap_v3` (see captureBackend.h).
 */

#ifndef MMAP_SNIFFER_H
#define MMAP_SNIFFER_H

/** Total ring memory shared out between the workers (each gets at least 8 MB). */
#define CAPTURE_RING_TOTAL_BYTES (32u << 20)

int is_interface_monitor_mode(const char* iface_name);

#endif // MMAP_SNIFFER_H
