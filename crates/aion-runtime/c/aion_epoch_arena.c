// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_epoch_arena.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

static int aion_is_pow2(size_t x) {
    return x != 0u && (x & (x - 1u)) == 0u;
}

static int aion_align_up(size_t val, size_t align, size_t* out) {
    size_t mask = align - 1u;
    if (val > SIZE_MAX - mask) {
        return -1;
    }
    *out = (val + mask) & ~mask;
    return 0;
}

int32_t aion_arena_init(AionEpochArena* arena, size_t capacity) {
    if (arena == NULL) {
        return -1;
    }
    arena->base = NULL;
    arena->capacity = 0u;
    arena->offset = 0u;

    if (capacity == 0u) {
        return 0;
    }

    size_t aligned_cap = 0u;
    if (aion_align_up(capacity, AION_EPOCH_ARENA_ALIGN, &aligned_cap) != 0) {
        return -1;
    }

    void* mem = aligned_alloc(AION_EPOCH_ARENA_ALIGN, aligned_cap);
    if (mem == NULL) {
        return -1;
    }

    arena->base = (uint8_t*)mem;
    arena->capacity = capacity;
    arena->offset = 0u;
    return 0;
}

void* aion_arena_alloc(AionEpochArena* arena, size_t size, size_t align) {
    if (arena == NULL || arena->base == NULL || !aion_is_pow2(align)) {
        return NULL;
    }
    if (arena->offset > arena->capacity) {
        return NULL;
    }

    uintptr_t cur_addr = (uintptr_t)arena->base + (uintptr_t)arena->offset;
    size_t cur_mod = (size_t)(cur_addr & (uintptr_t)(align - 1u));
    size_t pad = (cur_mod == 0u) ? 0u : (align - cur_mod);
    if (pad > arena->capacity - arena->offset) {
        return NULL;
    }

    size_t aligned_offset = arena->offset + pad;
    if (size > arena->capacity - aligned_offset) {
        return NULL;
    }

    void* ptr = arena->base + aligned_offset;
    arena->offset = aligned_offset + size;
    return ptr;
}

void aion_arena_reset(AionEpochArena* arena) {
    if (arena == NULL) {
        return;
    }
    arena->offset = 0u;
}

size_t aion_arena_used(const AionEpochArena* arena) {
    if (arena == NULL) {
        return 0u;
    }
    return arena->offset;
}

size_t aion_arena_capacity(const AionEpochArena* arena) {
    if (arena == NULL) {
        return 0u;
    }
    return arena->capacity;
}

void aion_arena_destroy(AionEpochArena* arena) {
    if (arena == NULL) {
        return;
    }
    free(arena->base);
    arena->base = NULL;
    arena->capacity = 0u;
    arena->offset = 0u;
}
