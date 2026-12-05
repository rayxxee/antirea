/*
 * env_poll.c — combined sensor poll and shared runtime helpers
 */

#include "mirage/runtime.h"
#include <stdint.h>
#include <stddef.h>

void mirage_env_poll_out(uint32_t sensor_c_golden,
                         uint64_t sensor_d_cycles_max,
                         MirageEnvStatus *out)
{
    if (!out) {
        return;
    }
    out->s1 = mirage_sensor_a_tracer();
    out->s2 = mirage_sensor_b_hook_scan();
    out->s3 = mirage_sensor_c_self_checksum(NULL, 0, sensor_c_golden);
    out->s4 = mirage_sensor_d_timing(sensor_d_cycles_max);
}

MirageEnvStatus mirage_env_poll(uint32_t sensor_c_golden,
                                 uint64_t sensor_d_cycles_max)
{
    MirageEnvStatus st;
    mirage_env_poll_out(sensor_c_golden, sensor_d_cycles_max, &st);
    return st;
}

uint32_t mirage_check_prologue(const void *fn_addr)
{
    if (!fn_addr) {
        return 0u;
    }
    const volatile uint8_t *p = (const volatile uint8_t *)fn_addr;
    uint8_t b0 = p[0];
    uint8_t b1 = p[1];
    if (b0 == 0xCCu) {
        return 1u; /* INT3 software breakpoint */
    }
    if (b0 == 0xE9u) {
        return 2u; /* JMP rel32 inline hook trampoline */
    }
    if (b0 == 0xFFu && b1 == 0x25u) {
        return 3u; /* JMP [rip+disp32] indirect trampoline */
    }
    return 0u;
}

/* ── Sensor D stubs (implemented in Phase 5b) ─────────────────────────────── */
uint32_t mirage_sensor_d_timing(uint64_t calibration_cycles_max)
{
    (void)calibration_cycles_max;
    return 0u;
}

void mirage_sensor_d_calibrate(uint64_t *out_cycles_max)
{
    if (out_cycles_max) {
        *out_cycles_max = 1000u;
    }
}
