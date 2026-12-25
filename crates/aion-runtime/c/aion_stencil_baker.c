// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#if defined(__linux__) && defined(__x86_64__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "aion_stencil_baker.h"

#include <string.h>

#if defined(__linux__) && defined(__x86_64__)
#include <sys/mman.h>
#include <unistd.h>

typedef uint64_t (*aion_stencil_fn)(uint64_t);
#endif

int32_t aion_stencil_bake_ge_threshold(AionBakedStencil* out, uint64_t threshold) {
    if (!out) {
        return -1;
    }

    out->code_page = NULL;
    out->page_size = 0u;
    out->threshold = UINT64_C(0);
    out->is_jit_x86_64 = 0;

#if defined(__linux__) && defined(__x86_64__)
    long raw_page_size = sysconf(_SC_PAGESIZE);
    if (raw_page_size < 64L) {
        return -1;
    }
    size_t page_size = (size_t)raw_page_size;

    void* page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        return -1;
    }

    /* 20-byte SysV AMD64 stencil for: uint64_t fn(uint64_t x) { return x >= threshold; }
     *   0..10: 48 B8 <imm64 LE>   movabs rax, threshold
     *  10..13: 48 39 C7           cmp    rdi, rax
     *  13..16: 0F 93 C0           setae  al
     *  16..19: 0F B6 C0           movzx  eax, al
     *      19: C3                 ret
     */
    uint8_t stencil[20] = {
        0x48u, 0xB8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x48u, 0x39u, 0xC7u,
        0x0Fu, 0x93u, 0xC0u,
        0x0Fu, 0xB6u, 0xC0u,
        0xC3u
    };

    uint8_t imm[8];
    for (size_t i = 0u; i < 8u; ++i) {
        imm[i] = (uint8_t)((threshold >> (i * 8u)) & UINT64_C(0xFF));
    }
    memcpy(stencil + 2u, imm, sizeof(imm));
    memcpy(page, stencil, sizeof(stencil));

    if (mprotect(page, page_size, PROT_READ | PROT_EXEC) != 0) {
        (void)munmap(page, page_size);
        return -1;
    }

    out->code_page = page;
    out->page_size = page_size;
    out->threshold = threshold;
    out->is_jit_x86_64 = 1;
    return 0;
#else
    out->threshold = threshold;
    return 0;
#endif
}

uint64_t aion_stencil_exec(const AionBakedStencil* s, uint64_t x) {
    if (!s) {
        return UINT64_C(0);
    }

#if defined(__linux__) && defined(__x86_64__)
    if (s->is_jit_x86_64 != 0 && s->code_page != NULL) {
        aion_stencil_fn fn = NULL;
        const void* code = s->code_page;
        memcpy(&fn, &code, sizeof(fn));
        return fn(x);
    }
#endif

    return (x >= s->threshold) ? UINT64_C(1) : UINT64_C(0);
}

void aion_stencil_free(AionBakedStencil* s) {
    if (!s) {
        return;
    }

#if defined(__linux__) && defined(__x86_64__)
    if (s->code_page != NULL && s->page_size > 0u) {
        (void)munmap(s->code_page, s->page_size);
    }
#endif

    s->code_page = NULL;
    s->page_size = 0u;
    s->threshold = UINT64_C(0);
    s->is_jit_x86_64 = 0;
}
