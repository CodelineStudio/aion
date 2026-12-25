// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_STD_IO_H
#define AION_STD_IO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AION_ABI_V1_VERSION 0x00010000U

typedef struct AionSliceU8 {
    const uint8_t* ptr;
    size_t len;
} AionSliceU8;

typedef struct AionSliceMutU8 {
    uint8_t* ptr;
    size_t len;
} AionSliceMutU8;

/* Write msg.len bytes from msg.ptr to stdout (STDOUT_FILENO) and flush.
 * Returns 0 on success, -1 on error. Zero STL, zero exceptions. */
int32_t aion_write_stdout(AionSliceU8 msg);

#ifdef __cplusplus
}
#endif

#endif /* AION_STD_IO_H */
