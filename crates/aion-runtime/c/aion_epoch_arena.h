// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_EPOCH_ARENA_H
#define AION_EPOCH_ARENA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AION_EPOCH_ARENA_ALIGN ((size_t)64)

typedef struct AionEpochArena {
    uint8_t* base;
    size_t capacity;
    size_t offset;
} AionEpochArena;

/* Initialize a 64-byte aligned bump arena with `capacity` usable bytes.
 * Returns 0 on success, -1 on invalid arguments, overflow, or allocation failure. */
int32_t aion_arena_init(AionEpochArena* arena, size_t capacity);

/* Allocate `size` bytes aligned to `align` (must be a non-zero power of two).
 * Returns a pointer into the arena, or NULL on invalid input, overflow, or OOM. */
void* aion_arena_alloc(AionEpochArena* arena, size_t size, size_t align);

/* O(1) bulk reset of the arena offset back to zero. */
void aion_arena_reset(AionEpochArena* arena);

/* Number of bytes currently consumed in the arena (including alignment padding). */
size_t aion_arena_used(const AionEpochArena* arena);

/* Total usable byte capacity of the arena. */
size_t aion_arena_capacity(const AionEpochArena* arena);

/* Free arena backing storage and reset the struct. Safe on NULL or empty arenas. */
void aion_arena_destroy(AionEpochArena* arena);

#ifdef __cplusplus
}
#endif

#endif /* AION_EPOCH_ARENA_H */
