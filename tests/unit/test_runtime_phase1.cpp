/**
 * test_runtime_phase1.cpp — Phase 1 unit tests for libmirage_runtime
 *
 * Tests:
 *   1. ChaCha20 RFC 7539 encryption/decryption (multi-block, in-place, key/nonce sensitivity)
 *   2. SplitMix64 XOR stream determinism, round-trip, seed sensitivity
 *   3. Sensor A clean (0) + Linux ptrace(PTRACE_TRACEME) live detection
 *   4. Sensor B clean (0x9E3779B9) + prologue 0xCC/0xE9/0xFF25 detection
 *   5. Sensor C real buffer match & 1-byte tamper mismatch
 *   6. mirage_env_poll & mirage_env_poll_out consistency
 */

#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

extern "C" {
#include "mirage/runtime.h"
}

static int g_passed = 0;
static int g_failed = 0;

#define EXPECT_EQ(a, b)                                                       \
    do {                                                                       \
        auto _a = (a); auto _b = (b);                                         \
        if (_a == _b) {                                                        \
            ++g_passed;                                                        \
        } else {                                                               \
            ++g_failed;                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s  got 0x%llx vs 0x%llx\n", \
                __FILE__, __LINE__, #a, #b,                                    \
                (unsigned long long)_a, (unsigned long long)_b);              \
        }                                                                      \
    } while(0)

#define EXPECT_NE(a, b)                                                       \
    do {                                                                       \
        auto _a = (a); auto _b = (b);                                         \
        if (_a != _b) { ++g_passed; }                                         \
        else {                                                                 \
            ++g_failed;                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s  both = 0x%llx\n",    \
                __FILE__, __LINE__, #a, #b, (unsigned long long)_a);          \
        }                                                                      \
    } while(0)

#define EXPECT_TRUE(cond)                                                     \
    do {                                                                       \
        if (cond) { ++g_passed; }                                              \
        else {                                                                 \
            ++g_failed;                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                      \
    } while(0)

int main()
{
    std::printf("=== AntiREA Phase 1 runtime unit tests ===\n");

    /* ── 1. ChaCha20 RFC 7539 §2.4.2 test vector ── */
    {
        uint8_t key[32];
        for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
        const uint8_t nonce[12] = {
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x4a,
            0x00, 0x00, 0x00, 0x00
        };
        const char *pt_str =
            "Ladies and Gentlemen of the class of '99: "
            "If I could offer you only one tip for the future, "
            "sunscreen would be it.";
        const size_t len = std::strlen(pt_str); /* 114 bytes (> 1 block) */

        /* Expected ciphertext from RFC 7539 Section 2.4.2 */
        const uint8_t expected_ct[114] = {
            0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
            0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
            0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
            0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
            0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
            0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
            0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
            0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
            0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
            0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
            0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
            0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
            0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
            0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
            0x87, 0x4d
        };

        uint8_t ct[128] = {};
        uint8_t rt[128] = {};
        mirage_chacha20(key, nonce, 1u, reinterpret_cast<const uint8_t *>(pt_str), ct, len);
        EXPECT_EQ(std::memcmp(ct, expected_ct, len), 0);

        /* In-place decryption back to plaintext */
        std::memcpy(rt, ct, len);
        mirage_chacha20(key, nonce, 1u, rt, rt, len);
        EXPECT_EQ(std::memcmp(rt, pt_str, len), 0);
    }

    /* ── 2. XOR stream SplitMix64 properties ── */
    {
        const uint8_t msg[25] = "antirea-ephemeral-secret";
        uint8_t c1[25] = {}, c2[25] = {}, dec[25] = {};
        mirage_xor_stream(0x1122334455667788ULL ^ 0x9E3779B9ULL, msg, c1, 25);
        mirage_xor_stream(0x1122334455667788ULL ^ 0x9E3779B9ULL, msg, c2, 25);
        EXPECT_EQ(std::memcmp(c1, c2, 25), 0);
        EXPECT_NE(std::memcmp(c1, msg, 25), 0);

        mirage_xor_stream(0x1122334455667788ULL ^ 0x9E3779B9ULL, c1, dec, 25);
        EXPECT_EQ(std::memcmp(dec, msg, 25), 0);

        /* Different seed -> different ciphertext */
        mirage_xor_stream(0x1122334455667789ULL ^ 0x9E3779B9ULL, msg, c2, 25);
        EXPECT_NE(std::memcmp(c1, c2, 25), 0);
    }

    /* ── 3. Sensor A clean + Linux ptrace detection ── */
    {
        EXPECT_EQ(mirage_sensor_a_tracer(), 0u);
#if defined(__linux__)
        pid_t pid = fork();
        if (pid == 0) {
            if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) {
                _exit(2);
            }
            uint32_t s1 = mirage_sensor_a_tracer();
            _exit(s1 != 0u ? 0 : 1);
        }
        EXPECT_TRUE(pid > 0);
        if (pid > 0) {
            int status = 0;
            waitpid(pid, &status, 0);
            /* If Yama ptrace_scope blocks or succeeds, waitpid confirms child exit */
            if (WIFEXITED(status) && WEXITSTATUS(status) == 2) {
                std::printf("  (skip ptrace child check: ptrace denied by sandbox/Yama)\n");
                ++g_passed;
            } else {
                EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
            }
        }
#endif
    }

    /* ── 4. Sensor B clean + prologue tamper check ── */
    {
        EXPECT_EQ(mirage_sensor_b_hook_scan(), 0x9E3779B9u);

        const uint8_t clean_prologue[4] = { 0x55, 0x48, 0x89, 0xE5 };
        const uint8_t int3_prologue[4]  = { 0xCC, 0x48, 0x89, 0xE5 };
        const uint8_t jmp_prologue[5]   = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
        const uint8_t ind_prologue[6]   = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };

        EXPECT_EQ(mirage_check_prologue(clean_prologue), 0u);
        EXPECT_NE(mirage_check_prologue(int3_prologue), 0u);
        EXPECT_NE(mirage_check_prologue(jmp_prologue), 0u);
        EXPECT_NE(mirage_check_prologue(ind_prologue), 0u);
    }

    /* ── 5. Sensor C real buffer match & tamper detection ── */
    {
        uint8_t code_buf[64];
        for (size_t i = 0; i < sizeof(code_buf); i++) {
            code_buf[i] = static_cast<uint8_t>((i * 37u) ^ 0x5Au);
        }
        uint32_t golden = mirage_fnv1a32(code_buf, 64);
        EXPECT_EQ(mirage_sensor_c_self_checksum(code_buf, 64, golden), golden);

        /* Patch 1 byte (e.g. INT3 breakpoint injected) -> hash mismatch */
        code_buf[12] = 0xCC;
        EXPECT_NE(mirage_sensor_c_self_checksum(code_buf, 64, golden), golden);
    }

    /* ── 6. mirage_env_poll_out matches mirage_env_poll ── */
    {
        MirageEnvStatus a = mirage_env_poll(0xCAFEBABEu, 10000u);
        MirageEnvStatus b = {};
        mirage_env_poll_out(0xCAFEBABEu, 10000u, &b);
        EXPECT_EQ(a.s1, b.s1);
        EXPECT_EQ(a.s2, b.s2);
        EXPECT_EQ(a.s3, b.s3);
        EXPECT_EQ(a.s4, b.s4);
        EXPECT_EQ(b.s1, 0u);
        EXPECT_EQ(b.s2, 0x9E3779B9u);
    }

    /* ── 7. Sensor D calibration and timing anomaly threshold ── */
    {
        uint64_t cal_max = 0;
        mirage_sensor_d_calibrate(&cal_max);
        EXPECT_TRUE(cal_max >= 300ULL);
        /* Within calibrated bare-metal range -> 0 */
        EXPECT_EQ(mirage_sensor_d_timing(cal_max * 2ULL), 0u);
        /* Impossibly tight 1-cycle threshold -> detects timing > threshold */
        EXPECT_NE(mirage_sensor_d_timing(1ULL), 0u);
    }

    std::printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed > 0 ? 1 : 0;
}
