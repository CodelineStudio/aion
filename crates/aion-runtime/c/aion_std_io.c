// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "aion_std_io.h"

#include <stdio.h>

int32_t aion_write_stdout(AionSliceU8 msg) {
    if (msg.len > 0) {
        if (msg.ptr == NULL) {
            return -1;
        }
        if (fwrite(msg.ptr, 1, msg.len, stdout) != msg.len) {
            return -1;
        }
    }
    if (fflush(stdout) != 0) {
        return -1;
    }
    return 0;
}
