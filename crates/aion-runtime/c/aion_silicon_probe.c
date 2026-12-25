// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_silicon_probe.h"

#include <string.h>

#if defined(__linux__) || defined(__unix__)
#include <dlfcn.h>
#include <unistd.h>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
static uint64_t aion_xgetbv0(void) {
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((uint64_t)edx << 32) | (uint64_t)eax;
}
#endif

typedef int (*cuInit_fn)(unsigned int);
typedef int (*cuDeviceGetCount_fn)(int*);
typedef int (*cuDeviceGet_fn)(int*, int);
typedef int (*cuDeviceGetAttribute_fn)(int*, int, int);
typedef int (*cuMemGetInfo_fn)(size_t*, size_t*);
typedef int (*cuCtxCreate_fn)(void**, unsigned int, int);
typedef int (*cuCtxDestroy_fn)(void*);

int aion_probe_silicon(AionSiliconCaps* out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

#if defined(__linux__) || defined(__unix__)
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    out->logical_cores = (ncpu > 0) ? (uint32_t)ncpu : 1u;
#else
    out->logical_cores = 1u;
#endif

#if defined(__x86_64__) || defined(_M_X64)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        int has_osxsave = (ecx & (1u << 27)) != 0;
        out->has_fma = (ecx & (1u << 12)) != 0;
        uint64_t xcr0 = has_osxsave ? aion_xgetbv0() : 0;
        int os_ymm = (xcr0 & 0x6u) == 0x6u;
        int os_zmm = (xcr0 & 0xE6u) == 0xE6u;

        if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
            out->has_bmi2 = (ebx & (1u << 8)) != 0;
            out->has_avx2 = os_ymm && ((ebx & (1u << 5)) != 0);
            if (os_zmm) {
                out->has_avx512f = (ebx & (1u << 16)) != 0;
                out->has_avx512dq = (ebx & (1u << 17)) != 0;
                out->has_avx512bw = (ebx & (1u << 30)) != 0;
                out->has_avx512vl = (ebx & (1u << 31)) != 0;
                out->has_avx512vnni = (ecx & (1u << 11)) != 0;
            }
        }
        if (os_zmm && __get_cpuid_count(7, 1, &eax, &ebx, &ecx, &edx)) {
            out->has_avx512bf16 = (eax & (1u << 5)) != 0;
        }
    }
#endif

#if defined(__linux__)
    void* lib = dlopen("libcuda.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (lib) {
        cuInit_fn p_init = (cuInit_fn)dlsym(lib, "cuInit");
        cuDeviceGetCount_fn p_count = (cuDeviceGetCount_fn)dlsym(lib, "cuDeviceGetCount");
        cuDeviceGet_fn p_get = (cuDeviceGet_fn)dlsym(lib, "cuDeviceGet");
        cuDeviceGetAttribute_fn p_attr = (cuDeviceGetAttribute_fn)dlsym(lib, "cuDeviceGetAttribute");
        if (p_init && p_count && p_get && p_attr && p_init(0) == 0) {
            int count = 0;
            int dev = 0;
            if (p_count(&count) == 0 && count > 0 && p_get(&dev, 0) == 0) {
                int maj = 0, min = 0;
                // CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR=75, MINOR=76
                if (p_attr(&maj, 75, dev) == 0 && p_attr(&min, 76, dev) == 0) {
                    out->has_cuda = 1u;
                    out->cuda_cc_major = maj;
                    out->cuda_cc_minor = min;
                }
            }
        }
        dlclose(lib);
    }
#endif

    if (out->has_cuda && out->cuda_cc_major >= 12) {
        out->selected_path = AION_PATH_CUDA_SM120;
    } else if (out->has_avx512f) {
        out->selected_path = AION_PATH_AVX512;
    } else if (out->has_avx2) {
        out->selected_path = AION_PATH_AVX2;
    } else {
        out->selected_path = AION_PATH_SCALAR;
    }
    return 0;
}
