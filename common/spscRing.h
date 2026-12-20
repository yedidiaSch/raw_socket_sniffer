/**
 * @file spscRing.h
 * @brief Lock-free single-producer / single-consumer ring of fixed-size records.
 *
 * One thread pushes, one other thread pops. No locks and no lock-prefixed
 * instructions on x86: the only synchronization is a release store of the
 * index a side owns and an acquire load of the other side's index.
 *
 *  - head is written only by the producer, tail only by the consumer. They sit
 *    on separate cache lines so the two cores do not invalidate each other's
 *    line on every operation (false sharing).
 *  - Each side keeps a private copy of the other side's index and reloads the
 *    shared one only when the copy says "full" (producer) or "empty"
 *    (consumer). In steady state that avoids touching the other side's line.
 *  - Indices are 64-bit and never wrap in practice; slot = index & mask.
 */
#ifndef SPSC_RING_H
#define SPSC_RING_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    // Producer side.
    _Alignas(64) uint64_t head;       // next slot to write (shared, release)
    uint64_t tail_cache;              // producer's last view of tail
    // Consumer side.
    _Alignas(64) uint64_t tail;       // next slot to read (shared, release)
    uint64_t head_cache;              // consumer's last view of head
    // Read-only after init.
    _Alignas(64) uint8_t* buf;
    uint32_t rec_size;
    uint32_t capacity;                // power of two
    uint64_t mask;
} SpscRing;

/** capacity is rounded up to a power of two. Returns 0 on success. */
static inline int spsc_init(SpscRing* r, uint32_t capacity, uint32_t rec_size) {
    uint32_t c = 2;
    while (c < capacity) c <<= 1;
    memset(r, 0, sizeof(*r));
    r->buf = aligned_alloc(64, ((size_t)c * rec_size + 63) & ~(size_t)63);
    if (!r->buf) return -1;
    r->rec_size = rec_size;
    r->capacity = c;
    r->mask = c - 1;
    return 0;
}

static inline void spsc_free(SpscRing* r) {
    free(r->buf);
    r->buf = NULL;
}

/** Producer only. Returns 1 if pushed, 0 if the ring is full (never blocks). */
static inline int spsc_push(SpscRing* r, const void* rec) {
    const uint64_t h = r->head;                       // we own head
    if (h - r->tail_cache == r->capacity) {
        r->tail_cache = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
        if (h - r->tail_cache == r->capacity) return 0;
    }
    memcpy(r->buf + (h & r->mask) * r->rec_size, rec, r->rec_size);
    __atomic_store_n(&r->head, h + 1, __ATOMIC_RELEASE); // publish the record
    return 1;
}

/** Consumer only. Returns 1 if a record was copied to out, 0 if empty. */
static inline int spsc_pop(SpscRing* r, void* out) {
    const uint64_t t = r->tail;                       // we own tail
    if (t == r->head_cache) {
        r->head_cache = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
        if (t == r->head_cache) return 0;
    }
    memcpy(out, r->buf + (t & r->mask) * r->rec_size, r->rec_size);
    __atomic_store_n(&r->tail, t + 1, __ATOMIC_RELEASE); // free the slot
    return 1;
}

#endif // SPSC_RING_H
