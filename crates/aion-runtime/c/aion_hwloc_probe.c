// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_hwloc_probe.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__linux__)
#include <dlfcn.h>

/* Verified from /usr/include/hwloc.h (HWLOC_API_VERSION 0x00020800, libhwloc.so.15).
 * We never dereference opaque hwloc_obj_t internals without <hwloc.h>.
 * Note: hwloc_get_nbobjs_by_type is `static __hwloc_inline` in <hwloc.h> and
 * is not exported by libhwloc.so.15; calling hwloc_get_type_depth followed by
 * hwloc_get_nbobjs_by_depth matches its exact implementation. */
#define AION_HWLOC_OBJ_CORE 2
#define AION_HWLOC_OBJ_L3CACHE 6

typedef int (*aion_hwloc_topology_init_fn)(void**);
typedef int (*aion_hwloc_topology_load_fn)(void*);
typedef void (*aion_hwloc_topology_destroy_fn)(void*);
typedef int (*aion_hwloc_get_type_depth_fn)(void*, int);
typedef unsigned (*aion_hwloc_get_nbobjs_by_depth_fn)(void*, int);

static void aion_trim_right(char* buf) {
    size_t len = strlen(buf);
    while (len > 0u &&
           (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' ||
            buf[len - 1u] == ' ' || buf[len - 1u] == '\t')) {
        buf[len - 1u] = '\0';
        --len;
    }
}

static int aion_read_sysfs_line(const char* path, char* buf, size_t buf_cap) {
    if (!path || !buf || buf_cap == 0u || buf_cap > 4096u) {
        return -1;
    }
    FILE* fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    if (!fgets(buf, (int)buf_cap, fp)) {
        (void)fclose(fp);
        return -1;
    }
    (void)fclose(fp);
    aion_trim_right(buf);
    return 0;
}

static uint64_t aion_parse_cache_size(const char* raw) {
    if (!raw) {
        return 0u;
    }
    const char* p = raw;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        ++p;
    }
    if (*p < '0' || *p > '9') {
        return 0u;
    }
    uint64_t value = 0u;
    while (*p >= '0' && *p <= '9') {
        uint64_t digit = (uint64_t)(*p - '0');
        if (value > (UINT64_MAX - digit) / UINT64_C(10)) {
            return 0u;
        }
        value = value * UINT64_C(10) + digit;
        ++p;
    }
    uint64_t mult = UINT64_C(1);
    if (*p == 'K' || *p == 'k') {
        mult = UINT64_C(1024);
        ++p;
    } else if (*p == 'M' || *p == 'm') {
        mult = UINT64_C(1024) * UINT64_C(1024);
        ++p;
    } else if (*p == 'G' || *p == 'g') {
        mult = UINT64_C(1024) * UINT64_C(1024) * UINT64_C(1024);
        ++p;
    }
    if (*p == 'B' || *p == 'b') {
        ++p;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        ++p;
    }
    if (*p != '\0') {
        return 0u;
    }
    if (value > UINT64_MAX / mult) {
        return 0u;
    }
    return value * mult;
}

static void aion_probe_sysfs_cache_sizes(AionCacheTopology* out) {
    char path[128];
    char level_buf[32];
    char type_buf[32];
    char size_buf[64];

    for (uint32_t idx = 0u; idx < 16u; ++idx) {
        int n = snprintf(path, sizeof(path),
                         "/sys/devices/system/cpu/cpu0/cache/index%u/level", idx);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        if (aion_read_sysfs_line(path, level_buf, sizeof(level_buf)) != 0) {
            continue;
        }
        n = snprintf(path, sizeof(path),
                     "/sys/devices/system/cpu/cpu0/cache/index%u/type", idx);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        if (aion_read_sysfs_line(path, type_buf, sizeof(type_buf)) != 0) {
            continue;
        }
        n = snprintf(path, sizeof(path),
                     "/sys/devices/system/cpu/cpu0/cache/index%u/size", idx);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        if (aion_read_sysfs_line(path, size_buf, sizeof(size_buf)) != 0) {
            continue;
        }
        uint64_t bytes = aion_parse_cache_size(size_buf);
        if (bytes == 0u) {
            continue;
        }
        if (strcmp(level_buf, "1") == 0 && strcmp(type_buf, "Data") == 0 &&
            out->l1d_bytes == 0u) {
            out->l1d_bytes = bytes;
        } else if (strcmp(level_buf, "2") == 0 &&
                   (strcmp(type_buf, "Unified") == 0 ||
                    strcmp(type_buf, "Data") == 0) &&
                   out->l2_bytes == 0u) {
            out->l2_bytes = bytes;
        } else if (strcmp(level_buf, "3") == 0 &&
                   (strcmp(type_buf, "Unified") == 0 ||
                    strcmp(type_buf, "Data") == 0) &&
                   out->l3_bytes == 0u) {
            out->l3_bytes = bytes;
        }
    }
}
#endif /* defined(__linux__) */

int32_t aion_probe_hwloc_topology(AionCacheTopology* out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

#if defined(__linux__)
    aion_probe_sysfs_cache_sizes(out);

    void* lib = dlopen("libhwloc.so.15", RTLD_LAZY | RTLD_LOCAL);
    if (lib) {
        aion_hwloc_topology_init_fn fn_init = NULL;
        aion_hwloc_topology_load_fn fn_load = NULL;
        aion_hwloc_topology_destroy_fn fn_destroy = NULL;
        aion_hwloc_get_type_depth_fn fn_get_type_depth = NULL;
        aion_hwloc_get_nbobjs_by_depth_fn fn_get_nbobjs_by_depth = NULL;

        void* sym_init = dlsym(lib, "hwloc_topology_init");
        void* sym_load = dlsym(lib, "hwloc_topology_load");
        void* sym_destroy = dlsym(lib, "hwloc_topology_destroy");
        void* sym_depth = dlsym(lib, "hwloc_get_type_depth");
        void* sym_nbobjs = dlsym(lib, "hwloc_get_nbobjs_by_depth");

        memcpy(&fn_init, &sym_init, sizeof(fn_init));
        memcpy(&fn_load, &sym_load, sizeof(fn_load));
        memcpy(&fn_destroy, &sym_destroy, sizeof(fn_destroy));
        memcpy(&fn_get_type_depth, &sym_depth, sizeof(fn_get_type_depth));
        memcpy(&fn_get_nbobjs_by_depth, &sym_nbobjs, sizeof(fn_get_nbobjs_by_depth));

        if (fn_init && fn_load && fn_destroy && fn_get_type_depth &&
            fn_get_nbobjs_by_depth) {
            void* topo = NULL;
            if (fn_init(&topo) == 0 && topo != NULL) {
                if (fn_load(topo) == 0) {
                    int core_depth = fn_get_type_depth(topo, AION_HWLOC_OBJ_CORE);
                    if (core_depth >= 0) {
                        out->physical_cores =
                            (uint32_t)fn_get_nbobjs_by_depth(topo, core_depth);
                    }
                    int l3_depth = fn_get_type_depth(topo, AION_HWLOC_OBJ_L3CACHE);
                    if (l3_depth >= 0) {
                        out->l3_domains =
                            (uint32_t)fn_get_nbobjs_by_depth(topo, l3_depth);
                    }
                    out->hwloc_available = 1u;
                }
                fn_destroy(topo);
            }
        }
        (void)dlclose(lib);
    }
#endif /* defined(__linux__) */

    return 0;
}
