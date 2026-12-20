/**
 * @file flowTable.c
 * @brief Open-addressing flow table. See flowTable.h for the design notes.
 */
#include "flowTable.h"

#include <stdlib.h>
#include <string.h>

#if defined(__SSE4_2__)
#include <nmmintrin.h>
#endif

_Static_assert(sizeof(FlowKey) == 40, "FlowKey must stay 40 bytes");
_Static_assert(sizeof(FlowEntry) == 64, "FlowEntry must be exactly one cache line");

static uint32_t round_pow2(uint32_t v) {
    if (v < 16) return 16;
    v--;
    v |= v >> 1; v |= v >> 2; v |= v >> 4; v |= v >> 8; v |= v >> 16;
    return v + 1;
}

int flowtable_init(FlowTable* t, uint32_t capacity) {
    memset(t, 0, sizeof(*t));
    t->capacity = round_pow2(capacity);
    t->mask = t->capacity - 1;
    t->entries = aligned_alloc(64, (size_t)t->capacity * sizeof(FlowEntry));
    t->rep_bytes = calloc(t->capacity, sizeof(uint64_t));
    t->rep_pkts = calloc(t->capacity, sizeof(uint32_t));
    if (!t->entries || !t->rep_bytes || !t->rep_pkts) {
        flowtable_free(t);
        return -1;
    }
    memset(t->entries, 0, (size_t)t->capacity * sizeof(FlowEntry));
    return 0;
}

void flowtable_free(FlowTable* t) {
    free(t->entries);
    free(t->rep_bytes);
    free(t->rep_pkts);
    memset(t, 0, sizeof(*t));
}

void flowkey_make(FlowKey* k, uint8_t ip_version, const uint8_t src[16], const uint8_t dst[16],
                  uint16_t sport, uint16_t dport, uint8_t proto) {
    memcpy(k->src, src, 16);
    memcpy(k->dst, dst, 16);
    k->sport = sport;
    k->dport = dport;
    k->proto = proto;
    k->ip_version = ip_version;
    k->pad[0] = k->pad[1] = 0;
}

// The key is 40 bytes = 5 x 64-bit words. With SSE4.2 (-march=native) use the
// hardware CRC32 instruction; otherwise a multiply-xorshift mix.
uint32_t flowkey_hash(const FlowKey* k) {
    uint64_t w[5];
    memcpy(w, k, sizeof(w));
#if defined(__SSE4_2__)
    uint64_t h = 0x9E3779B9u;
    for (int i = 0; i < 5; i++) h = _mm_crc32_u64(h, w[i]);
    uint32_t r = (uint32_t)h;
#else
    uint64_t h = 0x9E3779B97F4A7C15ull;
    for (int i = 0; i < 5; i++) {
        h ^= w[i];
        h *= 0xBF58476D1CE4E5B9ull;
        h ^= h >> 31;
    }
    uint32_t r = (uint32_t)(h ^ (h >> 32));
#endif
    return r ? r : 1; // 0 marks an empty slot
}

static inline int key_eq(const FlowKey* a, const FlowKey* b) {
    return memcmp(a, b, sizeof(FlowKey)) == 0;
}

static inline FlowEntry* upsert(FlowTable* t, const FlowKey* k, uint32_t pkts, uint64_t bytes,
                                uint8_t tcp_flags, uint32_t now_s) {
    const uint32_t h = flowkey_hash(k);
    uint32_t i = h & t->mask;

    for (uint32_t probe = 0; probe < FLOWTABLE_MAX_PROBE; probe++, i = (i + 1) & t->mask) {
        FlowEntry* e = &t->entries[i];
        if (e->hash == h && key_eq(&e->key, k)) {        // hit: the common case
            e->pkts += pkts;
            e->bytes += bytes;
            e->tcp_flags |= tcp_flags;
            e->last_seen_s = now_s;
            return e;
        }
        if (e->hash == 0) {                               // empty: insert here
            e->key = *k;
            e->hash = h;
            e->pkts = pkts;
            e->bytes = bytes;
            e->tcp_flags = tcp_flags;
            e->last_seen_s = now_s;
            t->rep_bytes[i] = 0;
            t->rep_pkts[i] = 0;
            t->count++;
            return e;
        }
    }
    t->dropped += pkts;
    return NULL;
}

FlowEntry* flowtable_update(FlowTable* t, const FlowKey* k, uint32_t wire_len,
                            uint8_t tcp_flags, uint32_t now_s) {
    return upsert(t, k, 1, wire_len, tcp_flags, now_s);
}

FlowEntry* flowtable_add(FlowTable* t, const FlowKey* k, uint32_t pkts, uint64_t bytes,
                         uint32_t now_s) {
    return upsert(t, k, pkts, bytes, 0, now_s);
}

void flowtable_clear(FlowTable* t) {
    memset(t->entries, 0, (size_t)t->capacity * sizeof(FlowEntry));
    memset(t->rep_bytes, 0, (size_t)t->capacity * sizeof(uint64_t));
    memset(t->rep_pkts, 0, (size_t)t->capacity * sizeof(uint32_t));
    t->count = 0;
    t->dropped = 0;
}

const FlowEntry* flowtable_find(const FlowTable* t, const FlowKey* k) {
    const uint32_t h = flowkey_hash(k);
    uint32_t i = h & t->mask;
    for (uint32_t probe = 0; probe < FLOWTABLE_MAX_PROBE; probe++, i = (i + 1) & t->mask) {
        const FlowEntry* e = &t->entries[i];
        if (e->hash == 0) return NULL;
        if (e->hash == h && key_eq(&e->key, k)) return e;
    }
    return NULL;
}

// Backward-shift deletion: after emptying slot `hole`, walk forward and pull
// back any entry whose home slot means it would no longer be reachable. This
// keeps every remaining key findable without tombstones.
static void delete_at(FlowTable* t, uint32_t hole) {
    uint32_t j = hole;
    for (;;) {
        j = (j + 1) & t->mask;
        FlowEntry* e = &t->entries[j];
        if (e->hash == 0) break;
        uint32_t home = e->hash & t->mask;
        // e may move into `hole` only if hole lies cyclically in [home, j),
        // i.e. hole is no farther from e's home slot than e is now.
        if (((hole - home) & t->mask) < ((j - home) & t->mask)) {
            t->entries[hole] = *e;
            t->rep_bytes[hole] = t->rep_bytes[j];
            t->rep_pkts[hole] = t->rep_pkts[j];
            hole = j;
        }
    }
    memset(&t->entries[hole], 0, sizeof(FlowEntry));
    t->rep_bytes[hole] = 0;
    t->rep_pkts[hole] = 0;
    t->count--;
}

uint32_t flowtable_expire(FlowTable* t, uint32_t now_s, uint32_t idle_s) {
    uint32_t removed = 0;
    for (uint32_t i = 0; i < t->capacity; i++) {
        FlowEntry* e = &t->entries[i];
        // Re-check the same slot after a delete: backward shift may have
        // pulled a later entry into it.
        while (e->hash != 0 && now_s - e->last_seen_s > idle_s) {
            delete_at(t, i);
            removed++;
        }
    }
    return removed;
}

void flowtable_collect_deltas(FlowTable* t, flow_delta_fn fn, void* ctx) {
    for (uint32_t i = 0; i < t->capacity; i++) {
        FlowEntry* e = &t->entries[i];
        if (e->hash == 0) continue;
        uint32_t dp = e->pkts - t->rep_pkts[i];
        uint64_t db = e->bytes - t->rep_bytes[i];
        t->rep_pkts[i] = e->pkts;
        t->rep_bytes[i] = e->bytes;
        if (fn) fn(e, dp, db, ctx);
    }
}

uint32_t flowtable_sweep(FlowTable* t, uint32_t start, uint32_t count, uint32_t now_s,
                         uint32_t idle_s, flow_delta_fn fn, void* ctx, uint32_t* removed) {
    uint32_t i = start & t->mask;
    uint32_t n_removed = 0;
    if (count > t->capacity) count = t->capacity;

    for (uint32_t n = 0; n < count; n++, i = (i + 1) & t->mask) {
        // Loop on the same slot: deleting it may pull a later entry into it,
        // and that entry needs its delta reported and its age checked too.
        for (;;) {
            FlowEntry* e = &t->entries[i];
            if (e->hash == 0) break;
            const uint32_t dp = e->pkts - t->rep_pkts[i];
            const uint64_t db = e->bytes - t->rep_bytes[i];
            if (dp || db) {
                t->rep_pkts[i] = e->pkts;
                t->rep_bytes[i] = e->bytes;
                if (fn) fn(e, dp, db, ctx);
            }
            if (now_s - e->last_seen_s <= idle_s) break;
            delete_at(t, i);
            n_removed++;
        }
    }
    if (removed) *removed = n_removed;
    return i;
}
