/*
 * sensor_c_self_checksum.c — Linux x86_64 implementation of Sensor C
 *
 * Rolling FNV-1a over up to a 64-byte window of the target function's machine
 * code, computed relative to the runtime base fn_base (ASLR/PIE-safe).
 *
 * Clean value: matches build-time golden_hash
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

uint32_t mirage_sensor_c_self_checksum(const void *fn_base, size_t window,
                                        uint32_t golden_hash)
{
    if (!fn_base || window == 0u) {
        return golden_hash;
    }
    if (window > 64u) {
        window = 64u;
    }
    return mirage_fnv1a32((const uint8_t *)fn_base, window);
}
