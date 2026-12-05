/*
 * syscall_x64.h — freestanding Linux x86_64 inline-syscall primitives & string helpers
 *
 * Zero libc imports, zero PLT/GOT entries. Safe under -ffreestanding -fno-builtin.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>

#define MIRAGE_SYS_read       0L
#define MIRAGE_SYS_close      3L
#define MIRAGE_SYS_openat     257L
#define MIRAGE_SYS_getdents64 217L

#define MIRAGE_AT_FDCWD       (-100L)
#define MIRAGE_O_RDONLY       0L
#define MIRAGE_O_DIRECTORY    0200000L

static inline long mirage_syscall1(long n, long a1)
{
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long mirage_syscall3(long n, long a1, long a2, long a3)
{
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long mirage_syscall4(long n, long a1, long a2, long a3, long a4)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long mirage_open_ro(const char *path, long flags)
{
    return mirage_syscall4(MIRAGE_SYS_openat, MIRAGE_AT_FDCWD,
                           (long)path, flags, 0);
}

static inline long mirage_read(long fd, void *buf, size_t count)
{
    return mirage_syscall3(MIRAGE_SYS_read, fd, (long)buf, (long)count);
}

static inline long mirage_close(long fd)
{
    return mirage_syscall1(MIRAGE_SYS_close, fd);
}

static inline size_t mirage_cstr_len(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static inline char mirage_ascii_lower(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline int mirage_contains_ci(const char *hay, size_t hay_len,
                                     const char *needle)
{
    size_t nlen = mirage_cstr_len(needle);
    if (nlen == 0) {
        return 1;
    }
    if (hay_len < nlen) {
        return 0;
    }
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        size_t j = 0;
        while (j < nlen &&
               mirage_ascii_lower(hay[i + j]) == mirage_ascii_lower(needle[j])) {
            j++;
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}
