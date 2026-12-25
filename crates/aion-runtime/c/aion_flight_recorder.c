// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_flight_recorder.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

static int aion_fr_is_pow2(size_t x) {
    return x != 0u && (x & (x - 1u)) == 0u;
}

int32_t aion_fr_init(AionFlightRing* ring, AionFlightAtomicU64* backing, size_t capacity) {
    if (ring == NULL) {
        return -1;
    }
    ring->buf = NULL;
    ring->capacity = 0u;
    ring->mask = 0u;
    atomic_init(&ring->begin_idx, (uint64_t)0u);
    atomic_init(&ring->write_idx, (uint64_t)0u);

    if (backing == NULL || !aion_fr_is_pow2(capacity)) {
        return -1;
    }

    for (size_t i = 0u; i < capacity; ++i) {
        atomic_init(&backing[i], (uint64_t)0u);
    }

    ring->buf = backing;
    ring->capacity = capacity;
    ring->mask = capacity - 1u;
    return 0;
}

void aion_fr_record(AionFlightRing* ring,
                    uint32_t node_hash,
                    uint16_t cycle_delta,
                    uint16_t status) {
    if (ring == NULL || ring->buf == NULL || ring->capacity == 0u) {
        return;
    }

    uint64_t idx = atomic_load_explicit(&ring->write_idx, memory_order_relaxed);
    size_t slot = (size_t)(idx & (uint64_t)ring->mask);
    uint64_t packed = aion_fr_pack(node_hash, cycle_delta, status);
    /* Advance begin_idx with seq_cst + release barrier before overwriting `buf[slot]`
     * so concurrent readers can detect an in-flight overwrite of the oldest retained slot. */
    atomic_store_explicit(&ring->begin_idx, idx + (uint64_t)1u, memory_order_seq_cst);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&ring->buf[slot], packed, memory_order_relaxed);
    atomic_store_explicit(&ring->write_idx, idx + (uint64_t)1u, memory_order_release);
}

size_t aion_fr_count(const AionFlightRing* ring) {
    if (ring == NULL || ring->buf == NULL || ring->capacity == 0u) {
        return 0u;
    }

    uint64_t total = atomic_load_explicit(&ring->write_idx, memory_order_acquire);
    uint64_t cap = (uint64_t)ring->capacity;
    return (size_t)(total < cap ? total : cap);
}

size_t aion_fr_read_latest(const AionFlightRing* ring,
                           AionFlightRecord* out,
                           size_t max_count) {
    if (ring == NULL || ring->buf == NULL || ring->capacity == 0u ||
        out == NULL || max_count == 0u) {
        return 0u;
    }

    uint64_t cap = (uint64_t)ring->capacity;
    for (int attempt = 0; attempt < 4; ++attempt) {
        uint64_t total = atomic_load_explicit(&ring->write_idx, memory_order_acquire);
        uint64_t avail = (total < cap) ? total : cap;
        uint64_t count = (avail < (uint64_t)max_count) ? avail : (uint64_t)max_count;
        uint64_t start = total - count;

        for (uint64_t i = 0u; i < count; ++i) {
            size_t slot = (size_t)((start + i) & (uint64_t)ring->mask);
            uint64_t packed = atomic_load_explicit(&ring->buf[slot], memory_order_relaxed);
            out[i] = aion_fr_unpack(packed);
        }

        /* Ensure the producer did not even start overwriting `start..total` mid-copy. */
        atomic_thread_fence(memory_order_seq_cst);
        uint64_t after_begin = atomic_load_explicit(&ring->begin_idx, memory_order_acquire);
        if ((after_begin - start) <= cap) {
            return (size_t)count;
        }
    }

    return 0u;
}
