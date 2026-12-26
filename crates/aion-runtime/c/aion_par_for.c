// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "aion_par_for.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
#include <pthread.h>

typedef struct AionParForTask {
    size_t start;
    size_t end;
    size_t worker_id;
    AionParForFn fn;
    void* ctx;
} AionParForTask;

static void* aion_par_for_trampoline(void* arg) {
    const AionParForTask* task = (const AionParForTask*)arg;
    if (task != NULL && task->fn != NULL) {
        task->fn(task->start, task->end, task->worker_id, task->ctx);
    }
    return NULL;
}
#endif

int32_t aion_parallel_for(size_t count, size_t num_threads, AionParForFn fn, void* ctx) {
    if (fn == NULL) {
        return -1;
    }
    if (count == 0u) {
        return 0;
    }
    if (num_threads <= 1u || count < 2u) {
        fn(0u, count, 0u, ctx);
        return 0;
    }

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    size_t workers = num_threads;
    if (workers > count) {
        workers = count;
    }
    if (workers > AION_PAR_FOR_MAX_WORKERS) {
        workers = AION_PAR_FOR_MAX_WORKERS;
    }

    AionParForTask tasks[AION_PAR_FOR_MAX_WORKERS];
    pthread_t threads[AION_PAR_FOR_MAX_WORKERS - 1u];

    size_t base_chunk = count / workers;
    size_t remainder = count % workers;
    size_t cursor = 0u;
    for (size_t i = 0u; i < workers; ++i) {
        size_t chunk = base_chunk + ((i < remainder) ? 1u : 0u);
        tasks[i].start = cursor;
        tasks[i].end = cursor + chunk;
        tasks[i].worker_id = i;
        tasks[i].fn = fn;
        tasks[i].ctx = ctx;
        cursor += chunk;
    }

    size_t spawn_count = workers - 1u;
    size_t spawned = 0u;
    int32_t rc = 0;

    for (size_t i = 0u; i < spawn_count; ++i) {
        if (pthread_create(&threads[i], NULL, aion_par_for_trampoline, &tasks[i]) != 0) {
            rc = -1;
            break;
        }
        spawned += 1u;
    }

    if (rc == 0) {
        const AionParForTask* caller_task = &tasks[spawn_count];
        caller_task->fn(caller_task->start, caller_task->end, caller_task->worker_id, caller_task->ctx);
    }

    for (size_t i = 0u; i < spawned; ++i) {
        if (pthread_join(threads[i], NULL) != 0) {
            rc = -1;
        }
    }

    return rc;
#else
    fn(0u, count, 0u, ctx);
    return 0;
#endif
}
