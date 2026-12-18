/**
 * @file netStats.h
 * @brief Managed-mode (Ethernet) data plane: aggregation + sampling.
 *
 * Instead of sending every packet to the dashboard, the capture thread
 * aggregates in C (flow table, protocol counters) and the dashboard receives:
 *   1. one "net_summary" JSON per second (top flows, top talkers, protocol mix,
 *      rates, kernel/flow-table drop counters), and
 *   2. a capped sample of individual packets for the live stream.
 *
 * THREADING: all functions run on the capture thread.
 */
#ifndef NETSTATS_H
#define NETSTATS_H

#include <stddef.h>
#include <stdint.h>

#include "Types.h"

#define NETSTATS_DEFAULT_FLOWS      65536  // 4 MB of flow entries
#define NETSTATS_SAMPLES_PER_SEC    50     // live-stream packets sent per second
#define NETSTATS_IDLE_TIMEOUT_S     60
#define NETSTATS_TOP_N              10

int  netstats_init(uint32_t flow_capacity);
void netstats_free(void);

/** Per packet: update counters and the flow table. Returns 1 if this packet
 *  should also be sent as a live-stream sample. */
int  netstats_observe(const PacketMetadata* meta);

/** Cheap check (coarse clock): is the once-per-second report due? */
int  netstats_report_due(void);

/** Emits the summary over the dashboard transport and starts a new interval.
 *  kernel_pkts/kernel_drops come from PACKET_STATISTICS for the interval. */
void netstats_report(uint32_t kernel_pkts, uint32_t kernel_drops);

/** Same report written into buf instead of sent (tests). Returns length. */
size_t netstats_build_report(char* buf, size_t n, double interval_s,
                             uint32_t kernel_pkts, uint32_t kernel_drops);

/** Test hooks: drive the clock explicitly. */
void netstats_set_time_for_test(uint32_t now_s);

#endif // NETSTATS_H
