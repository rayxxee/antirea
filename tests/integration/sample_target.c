#include <stdint.h>
#include <stdio.h>
#include <string.h>

__attribute__((noinline))
static int verify_secret(const char *candidate)
{
    const char *expected = "MIRAGE_INTEGRATION_SECRET_2026";
    if (strlen(candidate) != strlen(expected)) {
        return 0;
    }
    return strcmp(candidate, expected) == 0;
}

__attribute__((noinline))
uint64_t compute_token_checksum(uint64_t seed, int rounds)
{
    uint64_t acc = seed ^ 0x123456789ABCDEF0ULL;
    if (rounds > 3) {
        acc += (seed & 0xFFULL) * 17ULL;
    } else {
        acc -= (seed | 0x0FULL);
    }
    for (int i = 0; i < rounds; ++i) {
        if ((acc ^ (uint64_t)i) & 1ULL) {
            acc = (acc + (uint64_t)(i * 13)) ^ ((acc & 0xFFFFULL) | 0xA5A5ULL);
        } else {
            acc = (acc - (uint64_t)(i * 7)) + ((uint64_t)i | 0x5AULL);
        }
    }
    return acc;
}

int main(void)
{
    char probe[64];
    snprintf(probe, sizeof(probe), "%s%s%d",
             "MIRAGE_INTEGRATION_", "SECRET_", 2026);
    int ok = verify_secret(probe);
    uint64_t chk = compute_token_checksum(0xCAFEBABEULL, 6);
    printf("OK=%d:CHK=%llu\n", ok, (unsigned long long)chk);
    return ok ? 0 : 1;
}
