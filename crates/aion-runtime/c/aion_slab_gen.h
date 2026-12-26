// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_SLAB_GEN_H
#define AION_SLAB_GEN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generation value marking a permanently retired slot (never pushed back to free stack). */
#define AION_SLAB_GEN_RETIRED UINT32_MAX

/* Slot state values stored in `AionSlabHeader::in_use[index]`. */
#define AION_SLAB_SLOT_FREE ((uint8_t)0u)
#define AION_SLAB_SLOT_LIVE ((uint8_t)1u)
#define AION_SLAB_SLOT_RETIRED ((uint8_t)2u)

/* Packed 64-bit generational handle matching Rust `aion_runtime::slab::GenHandle`. */
typedef struct AionGenHandle {
    uint32_t index;
    uint32_t generation;
} AionGenHandle;

#ifdef __cplusplus
static_assert(sizeof(AionGenHandle) == 8, "AionGenHandle must be exactly 8 bytes");
#else
_Static_assert(sizeof(AionGenHandle) == 8, "AionGenHandle must be exactly 8 bytes");
#endif

static inline uint64_t aion_gen_handle_to_u64(AionGenHandle h) {
    return (uint64_t)h.index | ((uint64_t)h.generation << 32u);
}

static inline AionGenHandle aion_gen_handle_from_u64(uint64_t raw) {
    AionGenHandle h;
    h.index = (uint32_t)(raw & 0xffffffffu);
    h.generation = (uint32_t)(raw >> 32u);
    return h;
}

/* Fixed-capacity caller-owned generational slab header (zero heap allocations).
 * Caller owns `generations[capacity]`, `in_use[capacity]`, and `free_stack[capacity]`. */
typedef struct AionSlabHeader {
    uint32_t* generations;
    uint8_t* in_use;
    uint32_t* free_stack;
    uint32_t capacity;
    uint32_t len;
    uint32_t free_top;
} AionSlabHeader;

/* Initialize a generational slab over caller-owned arrays of length `capacity`.
 * `capacity` must be greater than zero. Zero heap allocations.
 * Returns 0 on success, -1 on invalid arguments. */
int32_t aion_slab_init(AionSlabHeader* slab,
                       uint32_t* generations,
                       uint8_t* in_use,
                       uint32_t* free_stack,
                       uint32_t capacity);

/* Allocate a slot and write its generational handle to `*out_handle`.
 * Returns 0 on success, -1 on invalid arguments or when no free non-retired slot remains. */
int32_t aion_slab_alloc(AionSlabHeader* slab, AionGenHandle* out_handle);

/* Validate and free handle `h`. Increments slot generation; if the slot would reach
 * `UINT32_MAX`, it is permanently retired and NOT pushed back onto the free stack.
 * Returns 0 on success, -1 on invalid, stale, retired, or double-free handles. */
int32_t aion_slab_free(AionSlabHeader* slab, AionGenHandle h);

/* Return 1 if `h` currently references a live non-retired slot in `slab`, else 0. */
int32_t aion_slab_is_valid(const AionSlabHeader* slab, AionGenHandle h);

#ifdef __cplusplus
}
#endif

#endif /* AION_SLAB_GEN_H */
