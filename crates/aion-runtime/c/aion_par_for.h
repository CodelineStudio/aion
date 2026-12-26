// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef AION_PAR_FOR_H
#define AION_PAR_FOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum worker count (including caller thread) permitted by `aion_parallel_for`. */
#define AION_PAR_FOR_MAX_WORKERS ((size_t)64u)

/* Explicit opt-in chunk callback invoked with a disjoint half-open range `[start, end)`. */
typedef void (*AionParForFn)(size_t start, size_t end, size_t worker_id, void* ctx);

/* Execute `fn` over contiguous disjoint chunks partitioning `[0, count)`.
 *
 * Explicit opt-in only — zero implicit threading:
 * - When `num_threads <= 1` or `count < 2`, executes inline on the caller thread
 *   with `worker_id = 0` and zero thread spawn overhead.
 * - Otherwise clamps `workers = min(num_threads, count, 64)`, spawns `workers - 1`
 *   POSIX threads, executes the final chunk on the caller thread, and joins all
 *   spawned threads before returning.
 *
 * Returns 0 on success, -1 on invalid arguments or `pthread_create` / `pthread_join`
 * failure (any already-started threads are still joined before returning). */
int32_t aion_parallel_for(size_t count, size_t num_threads, AionParForFn fn, void* ctx);

#ifdef __cplusplus
}
#endif

#endif /* AION_PAR_FOR_H */
