// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_HWLOC_PROBE_H
#define AION_HWLOC_PROBE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AionCacheTopology {
    uint32_t physical_cores;
    uint32_t l3_domains;
    uint64_t l1d_bytes;
    uint64_t l2_bytes;
    uint64_t l3_bytes;
    uint32_t hwloc_available;
} AionCacheTopology;

/* Probe physical core count, L3/CCD domain count, and cache sizes using
 * dynamic libhwloc.so.15 (via dlopen) with Linux sysfs cache size fallback.
 * Returns 0 on success (including graceful fallback with hwloc_available == 0),
 * or -1 if `out` is NULL. */
int32_t aion_probe_hwloc_topology(AionCacheTopology* out);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif  /* AION_HWLOC_PROBE_H */
