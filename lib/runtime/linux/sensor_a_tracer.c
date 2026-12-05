/*
 * sensor_a_tracer.c — Linux x86_64 implementation of Sensor A
 *
 * Detects tracer/debugger presence by reading TracerPid from
 * /proc/self/status via direct inline syscalls (openat, read, close).
 *
 * Clean value: 0 (no tracer present)
 */

#include "mirage/runtime.h"
#include "syscall_x64.h"

static int match_tracer_pid_line(const char *buf, size_t len, size_t pos)
{
    static const char key[] = "TracerPid:";
    const size_t klen = sizeof(key) - 1;
    if (pos + klen > len) {
        return 0;
    }
    for (size_t i = 0; i < klen; i++) {
        if (buf[pos + i] != key[i]) {
            return 0;
        }
    }
    return 1;
}

uint32_t mirage_sensor_a_tracer(void)
{
    long fd = mirage_open_ro("/proc/self/status", MIRAGE_O_RDONLY);
    if (fd < 0) {
        return 0u;
    }

    char buf[4096];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        long n = mirage_read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    mirage_close(fd);
    buf[total] = '\0';

    size_t pos = 0;
    while (pos < total) {
        if (match_tracer_pid_line(buf, total, pos)) {
            size_t p = pos + 10; /* strlen("TracerPid:") */
            while (p < total && (buf[p] == ' ' || buf[p] == '\t')) {
                p++;
            }
            uint32_t pid = 0;
            while (p < total && buf[p] >= '0' && buf[p] <= '9') {
                pid = pid * 10u + (uint32_t)(buf[p] - '0');
                p++;
            }
            return pid;
        }
        while (pos < total && buf[pos] != '\n') {
            pos++;
        }
        pos++;
    }

    return 0u;
}
