// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_STENCIL_BAKER_H
#define AION_STENCIL_BAKER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AionBakedStencil {
    void* code_page;
    size_t page_size;
    uint64_t threshold;
    int32_t is_jit_x86_64;
} AionBakedStencil;

/* Bake a position-independent predicate stencil evaluating (x >= threshold).
 * On Linux x86-64, allocates an RW page via mmap, patches the 8-byte LE
 * threshold immediate, and transitions the page to RX via mprotect.
 * On other platforms, stores the threshold and runs the portable fallback.
 * Returns 0 on success, or -1 on invalid arguments or mapping failure. */
int32_t aion_stencil_bake_ge_threshold(AionBakedStencil* out, uint64_t threshold);

/* Execute a baked stencil for input `x`, returning 1 if x >= threshold else 0. */
uint64_t aion_stencil_exec(const AionBakedStencil* s, uint64_t x);

/* Release any mapped code page owned by `s` and zero all fields. */
void aion_stencil_free(AionBakedStencil* s);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif  /* AION_STENCIL_BAKER_H */
