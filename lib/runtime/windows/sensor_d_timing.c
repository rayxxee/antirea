/*
 * sensor_d_timing.c — Windows x86_64 implementation of Sensor D
 *
 * Uses lfence-serialized rdtsc delta cross-checked with QueryPerformanceCounter
 * to catch QEMU/Unicorn DBT and emulators that spoof rdtsc alone.
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

static inline uint64_t rdtsc_serialized(void)
{
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__(
        "lfence\n\t"
        "rdtsc\n\t"
        "lfence\n\t"
        : "=a"(lo), "=d"(hi)
        :
        : "memory"
    );
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static uint64_t measure_once(void)
{
    volatile uint64_t sink = 0x9E3779B97F4A7C15ULL;
    uint64_t t0 = rdtsc_serialized();
    uint64_t v = sink;
    for (int i = 0; i < 8; i++) {
        v = (v * 0x5851F42D4C957F2DULL) ^ (v >> 29);
        v += 0x14057B7EF767814FULL;
    }
    sink = v;
    uint64_t t1 = rdtsc_serialized();
    return (t1 >= t0) ? (t1 - t0) : 0ULL;
}

static void sort_u64(uint64_t *arr, size_t n)
{
    for (size_t i = 1; i < n; i++) {
        uint64_t key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = key;
    }
}

static uint64_t isqrt_u64(uint64_t x)
{
    uint64_t r = 0;
    uint64_t bit = 1ULL << 62;
    while (bit > x) {
        bit >>= 2;
    }
    while (bit != 0ULL) {
        if (x >= r + bit) {
            x -= r + bit;
            r = (r >> 1) + bit;
        } else {
            r >>= 1;
        }
        bit >>= 2;
    }
    return r;
}

uint32_t mirage_sensor_d_timing(uint64_t calibration_cycles_max)
{
    if (calibration_cycles_max == 0ULL) {
        calibration_cycles_max = 1000ULL;
    }

    LARGE_INTEGER qpc0 = {0}, qpc1 = {0}, qpc_freq = {0};
    QueryPerformanceFrequency(&qpc_freq);
    QueryPerformanceCounter(&qpc0);

    uint64_t samples[8];
    (void)measure_once();
    for (size_t i = 0; i < 8u; i++) {
        samples[i] = measure_once();
    }

    QueryPerformanceCounter(&qpc1);
    sort_u64(samples, 8u);
    uint64_t median = samples[4];

    if (median == 0ULL || median > calibration_cycles_max) {
        return 1u;
    }

    /* Cross-check QPC: if the 8-sample window took > 50 ms, flag anomaly */
    if (qpc_freq.QuadPart > 0 && qpc1.QuadPart >= qpc0.QuadPart) {
        uint64_t qpc_delta = (uint64_t)(qpc1.QuadPart - qpc0.QuadPart);
        uint64_t max_ticks = (uint64_t)qpc_freq.QuadPart / 20ULL; /* 50 ms */
        if (max_ticks > 0 && qpc_delta > max_ticks) {
            return 2u;
        }
    }

    return 0u;
}

void mirage_sensor_d_calibrate(uint64_t *out_cycles_max)
{
    if (!out_cycles_max) {
        return;
    }
    enum { N = 64 };
    uint64_t samples[N];

    for (int w = 0; w < 4; w++) {
        (void)measure_once();
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < N; i++) {
        samples[i] = measure_once();
        sum += samples[i];
    }
    uint64_t mean = sum / N;
    uint64_t var_sum = 0;
    for (size_t i = 0; i < N; i++) {
        uint64_t diff = (samples[i] >= mean) ? (samples[i] - mean) : (mean - samples[i]);
        if (diff > 1000000ULL) {
            diff = 1000000ULL;
        }
        var_sum += diff * diff;
    }
    uint64_t stddev = isqrt_u64(var_sum / N);
    uint64_t bound = mean + 3ULL * stddev + 200ULL;
    if (bound < 300ULL) {
        bound = 300ULL;
    }
    *out_cycles_max = bound;
}
