// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_FFI_GUARD_H
#define AION_FFI_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AionFfiDispatchEntry {
    const char* symbol;
    void* fn_ptr;
    uint32_t abi_version;
    uint32_t flags;
} AionFfiDispatchEntry;

typedef struct AionFfiDispatchTable {
    AionFfiDispatchEntry* entries;
    size_t count;
    size_t page_size;
    int32_t locked_read_only;
} AionFfiDispatchTable;

/* Allocate a page-aligned anonymous mapping, copy `count` entries into it, and
 * lock the mapping strictly to PROT_READ via mprotect.
 * Rejects NULL pointers, count == 0, and size arithmetic overflow.
 * Returns 0 on success, or -1 on error (with *out zeroed when non-NULL). */
int32_t aion_ffi_table_create_locked(
    AionFfiDispatchTable* out,
    const AionFfiDispatchEntry* entries,
    size_t count);

/* Look up `symbol` in a locked dispatch table and return its fn_ptr, or NULL
 * if the table is invalid, unlocked, or does not contain `symbol`. */
void* aion_ffi_table_lookup(const AionFfiDispatchTable* tbl, const char* symbol);

/* Unmap the dispatch table backing pages and zero all fields in `tbl`. */
void aion_ffi_table_free(AionFfiDispatchTable* tbl);

typedef struct AionGuardBuffer {
    void* mapping;
    size_t total_size;
    uint8_t* user_ptr;
    size_t user_size;
    size_t page_size;
} AionGuardBuffer;

/* Allocate [PROT_NONE guard page][RW payload pages][PROT_NONE guard page].
 * `user_ptr` is right-aligned against the trailing guard page so even a 1-byte
 * overflow immediately triggers SIGSEGV.
 * Returns 0 on success, or -1 on error (with *out zeroed when non-NULL). */
int32_t aion_guard_buffer_alloc(AionGuardBuffer* out, size_t user_size);

/* Unmap the guard buffer region (including guard pages) and zero `buf`. */
void aion_guard_buffer_free(AionGuardBuffer* buf);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif  /* AION_FFI_GUARD_H */
