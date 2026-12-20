/**
 * @file netStats.h
 * @brief Managed-mode (Ethernet) aggregation: per-worker data plane, one
 *        control plane.
 *
 * THREADING MODEL
 *   Workers (one per capture thread) own all their state: a flow table,
 *   counters, a sampling budget. Nothing on the hot path takes a lock or
 *   issues a lock-prefixed instruction.
 *     - Counters are published with relaxed atomic stores (plain moves on
 *       x86); only the owning worker writes them.
 *     - netstats_worker_tick() advances an incremental sweep of the worker's
 *       flow table (a full pass about once per second): it pushes per-flow
 *       deltas into a lock-free SPSC ring and expires idle flows. The work
 *       per tick is bounded by elapsed time, so there is no once-per-second
 *       pause on the capture thread.
 *   The control thread (one) drains every worker's ring into a merge table
 *   and, once per second, computes top flows / talkers, builds the JSON and
 *   sends it. It never touches a worker's flow table.
 *
 * The dashboard receives one "net_summary" per second plus a capped sample of
 * packets (logger thread) for the live stream.
 */
#ifndef NETSTATS_H
#define NETSTATS_H

#include <stddef.h>
#include <stdint.h>

#include "Types.h"

#define NETSTATS_DEFAULT_FLOWS      65536  // per worker: 4 MB of flow entries
#define NETSTATS_SAMPLES_PER_SEC    50     // live-stream packets per second (all workers)
#define NETSTATS_IDLE_TIMEOUT_S     60
#define NETSTATS_TOP_N              10
#define NETSTATS_MAX_WORKERS        64

typedef struct NsWorker NsWorker;

/** Allocates n_workers workers (each with its own flow table) and the control
 *  state. Call before any thread starts. Returns 0 on success. */
int  netstats_init(unsigned n_workers, uint32_t flow_capacity_per_worker);
void netstats_free(void);
unsigned netstats_workers(void);
NsWorker* netstats_worker(unsigned i);

// ---- Worker (capture thread) side -----------------------------------------

/** Per packet: counters + flow table. Returns 1 if the packet should also be
 *  sent as a live-stream sample. w == NULL (not initialized) returns 1. */
int  netstats_observe(NsWorker* w, const PacketMetadata* meta);

/** Call after each ring block and on idle polls: refreshes the worker's clock
 *  and sampling budget, advances the time-paced table sweep. */
void netstats_worker_tick(NsWorker* w);

/** Sweeps the whole table now (tests, shutdown). */
void netstats_worker_flush(NsWorker* w);

// ---- Control thread side ---------------------------------------------------

/** Moves pending flow deltas from all workers into the merge table. */
void netstats_control_drain(void);

/** Builds the summary for the interval since the previous one (drains first)
 *  and starts a new interval. Returns the JSON length. */
size_t netstats_build_report(char* buf, size_t n, double interval_s,
                             uint32_t kernel_pkts, uint32_t kernel_drops);

/** Build + send over the dashboard transport. The interval is measured here.
 *  kernel_pkts/kernel_drops: PACKET_STATISTICS summed over the workers. */
void netstats_report(uint32_t kernel_pkts, uint32_t kernel_drops);

/** Cumulative flow deltas lost (worker ring full + merge table full). Control thread. */
uint64_t netstats_delta_drops(void);

/** Test hook: freeze every worker's clock at now_s. */
void netstats_set_time_for_test(uint32_t now_s);

#endif // NETSTATS_H
