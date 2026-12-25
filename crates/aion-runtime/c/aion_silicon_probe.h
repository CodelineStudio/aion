// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_SILICON_PROBE_H
#define AION_SILICON_PROBE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum AionPathKind {
    AION_PATH_SCALAR = 0,
    AION_PATH_AVX2 = 1,
    AION_PATH_AVX512 = 2,
    AION_PATH_CUDA_SM120 = 3
} AionPathKind;

typedef struct AionSiliconCaps {
    uint32_t logical_cores;
    uint32_t has_avx2;
    uint32_t has_fma;
    uint32_t has_bmi2;
    uint32_t has_avx512f;
    uint32_t has_avx512bw;
    uint32_t has_avx512dq;
    uint32_t has_avx512vl;
    uint32_t has_avx512vnni;
    uint32_t has_avx512bf16;
    uint32_t has_cuda;
    int32_t cuda_cc_major;
    int32_t cuda_cc_minor;
    uint64_t cuda_free_mb;
    uint64_t cuda_total_mb;
    AionPathKind selected_path;
} AionSiliconCaps;

// Probe CPUID + OS XSAVE zmm state + optional libcuda.so.1 dynamically (<= 2 ms typical).
int aion_probe_silicon(AionSiliconCaps* out);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // AION_SILICON_PROBE_H
