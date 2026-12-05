/*
 * hash.c — shared FNV-1a and CRC32 hash primitives for libmirage_runtime
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

#define FNV1A32_OFFSET 0x811c9dc5u
#define FNV1A32_PRIME  0x01000193u

uint32_t mirage_fnv1a32(const uint8_t *data, size_t len)
{
    uint32_t hash = FNV1A32_OFFSET;
    if (!data && len > 0) {
        return hash;
    }
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint32_t)data[i];
        hash *= FNV1A32_PRIME;
    }
    return hash;
}

uint32_t mirage_crc32(const uint8_t *data, size_t len, uint32_t crc)
{
    crc = ~crc;
    if (!data && len > 0) {
        return ~crc;
    }
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int j = 0; j < 8; j++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}
