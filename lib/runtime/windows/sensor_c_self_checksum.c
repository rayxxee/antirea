/*
 * sensor_c_self_checksum.c — Windows x86_64 implementation of Sensor C
 *
 * Rolling FNV-1a over up to a 64-byte window of the target function's machine
 * code, computed relative to the runtime base fn_base (ASLR-safe).
 * Uses VirtualQuery to confirm readability before hashing.
 *
 * Clean value: matches build-time golden_hash
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

uint32_t mirage_sensor_c_self_checksum(const void *fn_base, size_t window,
                                        uint32_t golden_hash)
{
    if (!fn_base || window == 0u) {
        return golden_hash;
    }
    if (window > 64u) {
        window = 64u;
    }

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(fn_base, &mbi, sizeof(mbi)) == 0) {
        return golden_hash;
    }
    if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) != 0u ||
        (mbi.Protect & PAGE_NOACCESS) != 0u) {
        return golden_hash;
    }

    return mirage_fnv1a32((const uint8_t *)fn_base, window);
}
