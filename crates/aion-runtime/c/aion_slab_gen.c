// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_slab_gen.h"

#include <stddef.h>
#include <stdint.h>

int32_t aion_slab_init(AionSlabHeader* slab,
                       uint32_t* generations,
                       uint8_t* in_use,
                       uint32_t* free_stack,
                       uint32_t capacity) {
    if (slab == NULL) {
        return -1;
    }

    slab->generations = NULL;
    slab->in_use = NULL;
    slab->free_stack = NULL;
    slab->capacity = 0u;
    slab->len = 0u;
    slab->free_top = 0u;

    if (generations == NULL || in_use == NULL || free_stack == NULL || capacity == 0u) {
        return -1;
    }

    for (uint32_t i = 0u; i < capacity; ++i) {
        generations[i] = 0u;
        in_use[i] = AION_SLAB_SLOT_FREE;
        /* Push indices in reverse order so initial allocations yield 0, 1, 2, ... */
        free_stack[i] = (capacity - 1u) - i;
    }

    slab->generations = generations;
    slab->in_use = in_use;
    slab->free_stack = free_stack;
    slab->capacity = capacity;
    slab->len = 0u;
    slab->free_top = capacity;
    return 0;
}

int32_t aion_slab_is_valid(const AionSlabHeader* slab, AionGenHandle h) {
    if (slab == NULL || slab->generations == NULL || slab->in_use == NULL) {
        return 0;
    }
    if (h.index >= slab->capacity || h.generation == AION_SLAB_GEN_RETIRED) {
        return 0;
    }
    if (slab->in_use[h.index] != AION_SLAB_SLOT_LIVE) {
        return 0;
    }
    if (slab->generations[h.index] != h.generation) {
        return 0;
    }
    return 1;
}

int32_t aion_slab_alloc(AionSlabHeader* slab, AionGenHandle* out_handle) {
    if (slab == NULL || out_handle == NULL ||
        slab->generations == NULL || slab->in_use == NULL || slab->free_stack == NULL) {
        return -1;
    }

    while (slab->free_top > 0u) {
        slab->free_top -= 1u;
        uint32_t idx = slab->free_stack[slab->free_top];
        if (idx >= slab->capacity) {
            return -1;
        }
        if (slab->in_use[idx] != AION_SLAB_SLOT_FREE ||
            slab->generations[idx] == AION_SLAB_GEN_RETIRED) {
            continue;
        }
        slab->in_use[idx] = AION_SLAB_SLOT_LIVE;
        slab->len += 1u;
        out_handle->index = idx;
        out_handle->generation = slab->generations[idx];
        return 0;
    }

    return -1;
}

int32_t aion_slab_free(AionSlabHeader* slab, AionGenHandle h) {
    if (aion_slab_is_valid(slab, h) == 0 || slab->free_stack == NULL) {
        return -1;
    }

    uint32_t idx = h.index;
    uint32_t gen = slab->generations[idx];
    slab->len -= 1u;

    /* Overflow-safe retirement guard: once generation reaches UINT32_MAX,
     * retire the slot permanently and never push it back onto free_stack. */
    if ((AION_SLAB_GEN_RETIRED - gen) <= 1u) {
        slab->generations[idx] = AION_SLAB_GEN_RETIRED;
        slab->in_use[idx] = AION_SLAB_SLOT_RETIRED;
    } else {
        slab->generations[idx] = gen + 1u;
        slab->in_use[idx] = AION_SLAB_SLOT_FREE;
        if (slab->free_top < slab->capacity) {
            slab->free_stack[slab->free_top] = idx;
            slab->free_top += 1u;
        }
    }

    return 0;
}
