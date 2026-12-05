/*
 * crypto.c — RFC 7539 ChaCha20 and SplitMix64 XOR stream cipher
 *
 * Freestanding implementation: zero libc imports (safe for -ffreestanding).
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

static inline uint32_t rotl32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static inline uint32_t load_le32(const uint8_t *p)
{
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#define QUARTER_ROUND(x, a, b, c, d)          \
    do {                                      \
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16); \
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12); \
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);  \
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);  \
    } while (0)

static void chacha20_block(const uint32_t state[16], uint8_t keystream[64])
{
    uint32_t w[16];
    for (int i = 0; i < 16; i++) {
        w[i] = state[i];
    }
    for (int i = 0; i < 10; i++) {
        /* Column rounds */
        QUARTER_ROUND(w, 0, 4,  8, 12);
        QUARTER_ROUND(w, 1, 5,  9, 13);
        QUARTER_ROUND(w, 2, 6, 10, 14);
        QUARTER_ROUND(w, 3, 7, 11, 15);
        /* Diagonal rounds */
        QUARTER_ROUND(w, 0, 5, 10, 15);
        QUARTER_ROUND(w, 1, 6, 11, 12);
        QUARTER_ROUND(w, 2, 7,  8, 13);
        QUARTER_ROUND(w, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; i++) {
        store_le32(keystream + i * 4, w[i] + state[i]);
    }
}

void mirage_chacha20(const uint8_t key[32], const uint8_t nonce[12],
                      uint32_t counter,
                      const uint8_t *input, uint8_t *output, size_t len)
{
    if (!key || !nonce || !input || !output || len == 0) {
        return;
    }

    uint32_t state[16];
    /* "expand 32-byte k" */
    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;

    for (int i = 0; i < 8; i++) {
        state[4 + i] = load_le32(key + i * 4);
    }
    state[12] = counter;
    state[13] = load_le32(nonce + 0);
    state[14] = load_le32(nonce + 4);
    state[15] = load_le32(nonce + 8);

    uint8_t ks[64];
    size_t offset = 0;
    while (offset < len) {
        chacha20_block(state, ks);
        size_t chunk = len - offset;
        if (chunk > 64) {
            chunk = 64;
        }
        for (size_t i = 0; i < chunk; i++) {
            output[offset + i] = input[offset + i] ^ ks[i];
        }
        offset += chunk;
        state[12] += 1u;
    }

    /* Scrub keystream buffer */
    volatile uint8_t *vks = ks;
    for (size_t i = 0; i < sizeof(ks); i++) {
        vks[i] = 0;
    }
}

static inline uint64_t splitmix64_step(uint64_t *state)
{
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void mirage_xor_stream(uint64_t seed, const uint8_t *input, uint8_t *output,
                        size_t len)
{
    if (!input || !output || len == 0) {
        return;
    }

    uint64_t prng_state = seed;
    uint64_t word = 0;
    for (size_t i = 0; i < len; i++) {
        if ((i & 7u) == 0u) {
            word = splitmix64_step(&prng_state);
        }
        uint8_t ks_byte = (uint8_t)((word >> ((i & 7u) * 8u)) & 0xFFu);
        output[i] = input[i] ^ ks_byte;
    }
}
