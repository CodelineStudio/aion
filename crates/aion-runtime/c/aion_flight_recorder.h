// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_FLIGHT_RECORDER_H
#define AION_FLIGHT_RECORDER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <atomic>
#else
#include <stdatomic.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed 8-byte flight-recorder entry (zero padding, natural 4-byte alignment). */
typedef struct AionFlightRecord {
    uint32_t node_hash;
    uint16_t cycle_delta;
    uint16_t status;
} AionFlightRecord;

#ifdef __cplusplus
static_assert(sizeof(AionFlightRecord) == 8, "AionFlightRecord must be exactly 8 bytes");
using AionFlightAtomicU64 = std::atomic<uint64_t>;
#else
_Static_assert(sizeof(AionFlightRecord) == 8, "AionFlightRecord must be exactly 8 bytes");
typedef _Atomic(uint64_t) AionFlightAtomicU64;
#endif

#ifdef __cplusplus
static_assert(sizeof(AionFlightAtomicU64) == 8, "Atomic flight slot must be exactly 8 bytes");
#else
_Static_assert(sizeof(AionFlightAtomicU64) == 8, "Atomic flight slot must be exactly 8 bytes");
#endif

/* Lock-free single-producer ring buffer backed by caller-owned power-of-2 atomic slots.
 * Each slot stores one packed 8-byte record atomically (zero tearing, zero TSan data race). */
typedef struct AionFlightRing {
    AionFlightAtomicU64* buf;
    size_t capacity;
    size_t mask;
    AionFlightAtomicU64 begin_idx;
    AionFlightAtomicU64 write_idx;
} AionFlightRing;

static inline uint64_t aion_fr_pack(uint32_t node_hash, uint16_t cycle_delta, uint16_t status) {
    return (uint64_t)node_hash
        | ((uint64_t)cycle_delta << 32u)
        | ((uint64_t)status << 48u);
}

static inline AionFlightRecord aion_fr_unpack(uint64_t packed) {
    AionFlightRecord rec;
    rec.node_hash = (uint32_t)(packed & 0xffffffffu);
    rec.cycle_delta = (uint16_t)((packed >> 32u) & 0xffffu);
    rec.status = (uint16_t)((packed >> 48u) & 0xffffu);
    return rec;
}

/* Initialize a flight-recorder ring buffer over caller-owned `backing[capacity]`.
 * `capacity` must be a non-zero power of two. Zero heap allocations.
 * Returns 0 on success, -1 on invalid arguments. */
int32_t aion_fr_init(AionFlightRing* ring, AionFlightAtomicU64* backing, size_t capacity);

/* Append one 8-byte record to the ring buffer (lock-free single-producer hot path,
 * zero heap allocations). Overwrites the oldest slot once full. */
void aion_fr_record(AionFlightRing* ring,
                    uint32_t node_hash,
                    uint16_t cycle_delta,
                    uint16_t status);

/* Return the number of valid records currently retained (`<= capacity`). */
size_t aion_fr_count(const AionFlightRing* ring);

/* Copy up to `max_count` most recent records into `out` in chronological
 * (oldest-to-newest) order without tearing or data races. If a concurrent producer
 * laps the entire ring repeatedly during the read (more than 4 retries), returns 0. */
size_t aion_fr_read_latest(const AionFlightRing* ring,
                           AionFlightRecord* out,
                           size_t max_count);

#ifdef __cplusplus
}
#endif

#endif /* AION_FLIGHT_RECORDER_H */
