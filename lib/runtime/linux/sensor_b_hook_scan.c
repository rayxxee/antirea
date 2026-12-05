/*
 * sensor_b_hook_scan.c — Linux x86_64 implementation of Sensor B
 *
 * Detects hook/instrumentation artifacts by:
 *   1. Scanning thread names via /proc/self/task/<tid>/comm for known
 *      instrumentation strings ("frida", "gum-js-loop", "linjector")
 *   2. Scanning /proc/self/maps for known instrumentation shared objects
 *   3. Checking prologues of runtime functions for 0xCC/0xE9/0xFF25 hooks
 *
 * All /proc reads use direct inline syscalls (zero libc imports).
 * Clean value: 0x9E3779B9
 */

#include "mirage/runtime.h"
#include "syscall_x64.h"

struct mirage_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

static uint32_t scan_thread_comms(void)
{
    static const char *const bad_threads[] = {
        "frida", "gum-js-loop", "gmain", "linjector"
    };

    long dfd = mirage_open_ro("/proc/self/task",
                              MIRAGE_O_RDONLY | MIRAGE_O_DIRECTORY);
    if (dfd < 0) {
        return 0u;
    }

    char dbuf[2048];
    uint32_t flags = 0u;

    for (;;) {
        long nread = mirage_syscall3(MIRAGE_SYS_getdents64, dfd,
                                     (long)dbuf, (long)sizeof(dbuf));
        if (nread <= 0) {
            break;
        }
        long bpos = 0;
        while (bpos < nread) {
            const struct mirage_dirent64 *d =
                (const struct mirage_dirent64 *)(dbuf + bpos);
            if (d->d_reclen == 0) {
                break;
            }
            const char *name = d->d_name;
            if (!(name[0] == '.' && (name[1] == '\0' ||
                  (name[1] == '.' && name[2] == '\0')))) {
                /* Build "/proc/self/task/<tid>/comm" */
                char path[96];
                static const char prefix[] = "/proc/self/task/";
                static const char suffix[] = "/comm";
                size_t idx = 0;
                for (size_t k = 0; k < sizeof(prefix) - 1; k++) {
                    path[idx++] = prefix[k];
                }
                for (size_t k = 0; name[k] != '\0' && idx < 80; k++) {
                    path[idx++] = name[k];
                }
                for (size_t k = 0; k < sizeof(suffix); k++) {
                    path[idx++] = suffix[k];
                }

                long cfd = mirage_open_ro(path, MIRAGE_O_RDONLY);
                if (cfd >= 0) {
                    char comm[64];
                    long cn = mirage_read(cfd, comm, sizeof(comm) - 1);
                    mirage_close(cfd);
                    if (cn > 0) {
                        comm[cn] = '\0';
                        for (size_t t = 0; t < 4; t++) {
                            /* "gmain" alone can exist in GLib apps; only flag explicit frida/linjector */
                            if (t == 2) {
                                continue;
                            }
                            if (mirage_contains_ci(comm, (size_t)cn, bad_threads[t])) {
                                flags |= 0x01u;
                            }
                        }
                    }
                }
            }
            bpos += d->d_reclen;
        }
    }

    mirage_close(dfd);
    return flags;
}

static uint32_t scan_proc_maps(void)
{
    static const char *const bad_maps[] = {
        "frida-agent", "frida-gadget", "linjector"
    };

    long fd = mirage_open_ro("/proc/self/maps", MIRAGE_O_RDONLY);
    if (fd < 0) {
        return 0u;
    }

    char buf[4096];
    size_t carry = 0;
    const size_t overlap = 32;
    uint32_t flags = 0u;

    for (;;) {
        long n = mirage_read(fd, buf + carry, sizeof(buf) - 1 - carry);
        if (n <= 0) {
            break;
        }
        size_t total = carry + (size_t)n;
        buf[total] = '\0';

        for (size_t i = 0; i < 3; i++) {
            if (mirage_contains_ci(buf, total, bad_maps[i])) {
                flags |= 0x02u;
                break;
            }
        }
        if (flags) {
            break;
        }
        if (total > overlap) {
            for (size_t k = 0; k < overlap; k++) {
                buf[k] = buf[total - overlap + k];
            }
            carry = overlap;
        } else {
            carry = total;
        }
    }

    mirage_close(fd);
    return flags;
}

uint32_t mirage_sensor_b_hook_scan(void)
{
    uint32_t flags = 0u;
    flags |= scan_thread_comms();
    flags |= scan_proc_maps();

    if (mirage_check_prologue((const void *)mirage_sensor_a_tracer) != 0u ||
        mirage_check_prologue((const void *)mirage_env_poll_out) != 0u ||
        mirage_check_prologue((const void *)mirage_chacha20) != 0u) {
        flags |= 0x04u;
    }

    return 0x9E3779B9u ^ flags;
}
