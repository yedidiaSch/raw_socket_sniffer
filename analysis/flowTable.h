/**
 * @file flowTable.h
 * @brief Fixed-size, allocation-free flow table for the capture hot path.
 *
 * Design:
 *  - Open addressing with linear probing over a power-of-two array.
 *  - One entry = one 64-byte cache line (key + hot counters), so a lookup
 *    that hits on the first probe touches exactly one line.
 *  - All memory is allocated once in flowtable_init(); nothing on the hot path
 *    allocates, locks or formats text.
 *  - Per-interval deltas (for "top flows right now") live in a separate,
 *    cold array that only the once-per-second report touches.
 *  - Expiry uses backward-shift deletion, so there are no tombstones and
 *    probe chains stay short.
 *
 * THREADING: single owner. Each capture worker owns one table; the control
 * thread owns its own merge table. Never shared between threads.
 */
#ifndef FLOWTABLE_H
#define FLOWTABLE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t  src[16];      // network byte order; IPv4 uses the first 4 bytes
    uint8_t  dst[16];
    uint16_t sport;        // host byte order
    uint16_t dport;
    uint8_t  proto;        // IPPROTO_*
    uint8_t  ip_version;   // 4 or 6
    uint8_t  pad[2];       // always zero, so keys compare with memcmp
} FlowKey;                 // 40 bytes

typedef struct {
    FlowKey  key;          // 40
    uint32_t hash;         // 0 = empty slot
    uint32_t last_seen_s;  // coarse seconds, for idle expiry
    uint64_t bytes;
    uint32_t pkts;
    uint8_t  tcp_flags;    // OR of all flags seen
    uint8_t  pad[3];
} FlowEntry;               // 64 bytes = one cache line

typedef struct {
    FlowEntry* entries;    // capacity entries, 64-byte aligned
    uint64_t*  rep_bytes;  // cold: bytes at last report (for deltas)
    uint32_t*  rep_pkts;   // cold: pkts at last report
    uint32_t   capacity;   // power of two
    uint32_t   mask;
    uint32_t   count;      // occupied slots
    uint64_t   dropped;    // packets not tracked because the table was full
} FlowTable;

/** Probes beyond this are treated as "table full" for that key. */
#define FLOWTABLE_MAX_PROBE 64

/** Allocates the table. capacity is rounded up to a power of two. 0 on success. */
int  flowtable_init(FlowTable* t, uint32_t capacity);
void flowtable_free(FlowTable* t);

/** Builds a canonical key (pad zeroed). */
void flowkey_make(FlowKey* k, uint8_t ip_version, const uint8_t src[16], const uint8_t dst[16],
                  uint16_t sport, uint16_t dport, uint8_t proto);

uint32_t flowkey_hash(const FlowKey* k);

/**
 * Finds or inserts the flow and adds one packet to it.
 * Returns the entry, or NULL if the table is full (counted in t->dropped).
 */
FlowEntry* flowtable_update(FlowTable* t, const FlowKey* k, uint32_t wire_len,
                            uint8_t tcp_flags, uint32_t now_s);

/** Looks a flow up without modifying anything (tests, tools). */
const FlowEntry* flowtable_find(const FlowTable* t, const FlowKey* k);

/** Removes flows idle for more than idle_s seconds. Returns how many were removed. */
uint32_t flowtable_expire(FlowTable* t, uint32_t now_s, uint32_t idle_s);

/**
 * Calls fn for every occupied slot with the packets/bytes added since the
 * previous call, then makes the current counters the new baseline.
 */
typedef void (*flow_delta_fn)(const FlowEntry* e, uint32_t d_pkts, uint64_t d_bytes, void* ctx);
void flowtable_collect_deltas(FlowTable* t, flow_delta_fn fn, void* ctx);

/**
 * Incremental pass over `count` slots starting at `start` (wrapping): for each
 * flow, reports the delta since its last report (if any) through fn, then
 * removes it if idle for more than idle_s. A flow's last delta is always
 * reported before it is removed, and a delta is never reported twice, even
 * when backward-shift deletion moves entries around the cursor.
 * Returns the slot to continue from. *removed (optional) gets the removal count.
 */
uint32_t flowtable_sweep(FlowTable* t, uint32_t start, uint32_t count, uint32_t now_s,
                         uint32_t idle_s, flow_delta_fn fn, void* ctx, uint32_t* removed);

/** Adds pkts/bytes to a flow, inserting it if needed (merge tables). */
FlowEntry* flowtable_add(FlowTable* t, const FlowKey* k, uint32_t pkts, uint64_t bytes,
                         uint32_t now_s);

/** Empties the table (keeps the allocation). */
void flowtable_clear(FlowTable* t);

#endif // FLOWTABLE_H
