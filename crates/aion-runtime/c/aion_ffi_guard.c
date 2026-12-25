// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#if defined(__linux__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "aion_ffi_guard.h"

#include <string.h>

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>

static int32_t aion_query_page_size(size_t* out_page_size) {
    long raw_page_size = sysconf(_SC_PAGESIZE);
    if (raw_page_size <= 0L) {
        return -1;
    }
    *out_page_size = (size_t)raw_page_size;
    return 0;
}

static int32_t aion_round_up_page(size_t size, size_t page_size, size_t* out_rounded) {
    if (page_size == 0u) {
        return -1;
    }
    size_t rem = size % page_size;
    if (rem == 0u) {
        *out_rounded = size;
        return 0;
    }
    size_t pad = page_size - rem;
    if (size > SIZE_MAX - pad) {
        return -1;
    }
    *out_rounded = size + pad;
    return 0;
}

static int32_t aion_ffi_table_map_size(size_t count, size_t page_size, size_t* out_map_size) {
    if (count == 0u || count > SIZE_MAX / sizeof(AionFfiDispatchEntry)) {
        return -1;
    }
    size_t bytes = count * sizeof(AionFfiDispatchEntry);
    return aion_round_up_page(bytes, page_size, out_map_size);
}
#endif

int32_t aion_ffi_table_create_locked(
    AionFfiDispatchTable* out,
    const AionFfiDispatchEntry* entries,
    size_t count) {
    if (!out) {
        return -1;
    }

    out->entries = NULL;
    out->count = 0u;
    out->page_size = 0u;
    out->locked_read_only = 0;

    if (!entries || count == 0u) {
        return -1;
    }

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    size_t page_size = 0u;
    if (aion_query_page_size(&page_size) != 0) {
        return -1;
    }

    size_t map_size = 0u;
    if (aion_ffi_table_map_size(count, page_size, &map_size) != 0) {
        return -1;
    }

    size_t bytes = count * sizeof(AionFfiDispatchEntry);
    void* page = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        return -1;
    }

    memcpy(page, entries, bytes);

    if (mprotect(page, map_size, PROT_READ) != 0) {
        (void)munmap(page, map_size);
        return -1;
    }

    out->entries = (AionFfiDispatchEntry*)page;
    out->count = count;
    out->page_size = page_size;
    out->locked_read_only = 1;
    return 0;
#else
    (void)entries;
    (void)count;
    return -1;
#endif
}

void* aion_ffi_table_lookup(const AionFfiDispatchTable* tbl, const char* symbol) {
    if (!tbl || !symbol || tbl->entries == NULL || tbl->locked_read_only == 0) {
        return NULL;
    }

    for (size_t i = 0u; i < tbl->count; ++i) {
        const char* entry_sym = tbl->entries[i].symbol;
        if (entry_sym != NULL && strcmp(entry_sym, symbol) == 0) {
            return tbl->entries[i].fn_ptr;
        }
    }

    return NULL;
}

void aion_ffi_table_free(AionFfiDispatchTable* tbl) {
    if (!tbl) {
        return;
    }

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    if (tbl->entries != NULL && tbl->count > 0u && tbl->page_size > 0u) {
        size_t map_size = 0u;
        if (aion_ffi_table_map_size(tbl->count, tbl->page_size, &map_size) == 0) {
            (void)munmap((void*)tbl->entries, map_size);
        }
    }
#endif

    tbl->entries = NULL;
    tbl->count = 0u;
    tbl->page_size = 0u;
    tbl->locked_read_only = 0;
}

int32_t aion_guard_buffer_alloc(AionGuardBuffer* out, size_t user_size) {
    if (!out) {
        return -1;
    }

    out->mapping = NULL;
    out->total_size = 0u;
    out->user_ptr = NULL;
    out->user_size = 0u;
    out->page_size = 0u;

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    size_t page_size = 0u;
    if (aion_query_page_size(&page_size) != 0) {
        return -1;
    }

    size_t payload_size = page_size;
    if (user_size > 0u) {
        if (aion_round_up_page(user_size, page_size, &payload_size) != 0) {
            return -1;
        }
    }

    if (page_size > SIZE_MAX / 2u) {
        return -1;
    }
    size_t guards_size = page_size * 2u;
    if (payload_size > SIZE_MAX - guards_size) {
        return -1;
    }
    size_t total_size = guards_size + payload_size;

    void* base = mmap(NULL, total_size, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        return -1;
    }

    uint8_t* raw = (uint8_t*)base;
    uint8_t* payload = raw + page_size;
    if (mprotect((void*)payload, payload_size, PROT_READ | PROT_WRITE) != 0) {
        (void)munmap(base, total_size);
        return -1;
    }

    out->mapping = base;
    out->total_size = total_size;
    out->user_ptr = payload + (payload_size - user_size);
    out->user_size = user_size;
    out->page_size = page_size;
    return 0;
#else
    (void)user_size;
    return -1;
#endif
}

void aion_guard_buffer_free(AionGuardBuffer* buf) {
    if (!buf) {
        return;
    }

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    if (buf->mapping != NULL && buf->total_size > 0u) {
        (void)munmap(buf->mapping, buf->total_size);
    }
#endif

    buf->mapping = NULL;
    buf->total_size = 0u;
    buf->user_ptr = NULL;
    buf->user_size = 0u;
    buf->page_size = 0u;
}
