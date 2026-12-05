/*
 * peb_x64.h — Windows x86_64 PEB walk, PE export resolver, and direct syscall
 *
 * Self-contained: avoids ntdll.dll/kernel32.dll import wrappers (which Frida,
 * MinHook, or Detours can intercept) by reading GS:[0x60] directly and
 * executing syscall with dynamically extracted SSN.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>

static inline const uint8_t *mirage_win_get_peb(void)
{
    const uint8_t *peb = NULL;
    __asm__ __volatile__(
        "movq %%gs:0x60, %0"
        : "=r"(peb)
    );
    return peb;
}

static inline char mirage_win_lower(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline int mirage_win_wstr_contains_ci(const uint16_t *wstr,
                                              uint16_t byte_len,
                                              const char *needle)
{
    if (!wstr || !needle) {
        return 0;
    }
    size_t wlen = (size_t)(byte_len / 2u);
    size_t nlen = 0;
    while (needle[nlen] != '\0') {
        nlen++;
    }
    if (nlen == 0u) {
        return 1;
    }
    if (wlen < nlen) {
        return 0;
    }
    for (size_t i = 0; i <= wlen - nlen; i++) {
        size_t j = 0;
        while (j < nlen) {
            uint16_t wc = wstr[i + j];
            if (wc > 127u) {
                break;
            }
            if (mirage_win_lower((char)wc) != mirage_win_lower(needle[j])) {
                break;
            }
            j++;
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

static inline int mirage_win_wstr_eq_ci(const uint16_t *wstr,
                                        uint16_t byte_len,
                                        const char *ascii)
{
    if (!wstr || !ascii) {
        return 0;
    }
    size_t wlen = (size_t)(byte_len / 2u);
    size_t alen = 0;
    while (ascii[alen] != '\0') {
        alen++;
    }
    if (wlen != alen) {
        return 0;
    }
    for (size_t i = 0; i < alen; i++) {
        uint16_t wc = wstr[i];
        if (wc > 127u || mirage_win_lower((char)wc) != mirage_win_lower(ascii[i])) {
            return 0;
        }
    }
    return 1;
}

static inline int mirage_win_cstr_eq(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* Walk PEB->Ldr->InMemoryOrderModuleList to find module base by exact BaseDllName */
static inline const uint8_t *mirage_win_find_module(const char *base_name)
{
    const uint8_t *peb = mirage_win_get_peb();
    if (!peb) {
        return NULL;
    }
    const uint8_t *ldr = *(const uint8_t *const *)(peb + 0x18);
    if (!ldr) {
        return NULL;
    }
    const uint8_t *head = ldr + 0x20; /* InMemoryOrderModuleList */
    const uint8_t *curr = *(const uint8_t *const *)head;

    for (uint32_t guard = 0; curr && curr != head && guard < 1024u; guard++) {
        const uint8_t *dll_base = *(const uint8_t *const *)(curr + 0x20);
        uint16_t name_len = *(const uint16_t *)(curr + 0x48);
        const uint16_t *name_buf = *(const uint16_t *const *)(curr + 0x50);
        if (dll_base && name_buf &&
            mirage_win_wstr_eq_ci(name_buf, name_len, base_name)) {
            return dll_base;
        }
        curr = *(const uint8_t *const *)curr; /* Flink */
    }
    return NULL;
}

/* Resolve PE32+ export by name without calling GetProcAddress */
static inline const uint8_t *mirage_win_get_export(const uint8_t *mod_base,
                                                   const char *proc_name)
{
    if (!mod_base || !proc_name) {
        return NULL;
    }
    if (*(const uint16_t *)mod_base != 0x5A4Du) { /* MZ */
        return NULL;
    }
    uint32_t lfanew = *(const uint32_t *)(mod_base + 0x3C);
    const uint8_t *nt = mod_base + lfanew;
    if (*(const uint32_t *)nt != 0x00004550u) { /* PE\0\0 */
        return NULL;
    }
    if (*(const uint16_t *)(nt + 0x18) != 0x020Bu) { /* PE32+ */
        return NULL;
    }

    uint32_t exp_rva  = *(const uint32_t *)(nt + 0x88);
    uint32_t exp_size = *(const uint32_t *)(nt + 0x8C);
    if (exp_rva == 0u || exp_size == 0u) {
        return NULL;
    }

    const uint8_t *exp = mod_base + exp_rva;
    uint32_t num_names = *(const uint32_t *)(exp + 0x18);
    uint32_t funcs_rva = *(const uint32_t *)(exp + 0x1C);
    uint32_t names_rva = *(const uint32_t *)(exp + 0x20);
    uint32_t ords_rva  = *(const uint32_t *)(exp + 0x24);

    const uint32_t *funcs = (const uint32_t *)(mod_base + funcs_rva);
    const uint32_t *names = (const uint32_t *)(mod_base + names_rva);
    const uint16_t *ords  = (const uint16_t *)(mod_base + ords_rva);

    for (uint32_t i = 0; i < num_names; i++) {
        const char *fn_name = (const char *)(mod_base + names[i]);
        if (mirage_win_cstr_eq(fn_name, proc_name)) {
            uint16_t ord = ords[i];
            uint32_t fn_rva = funcs[ord];
            /* Skip forwarded exports */
            if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_size) {
                return NULL;
            }
            return mod_base + fn_rva;
        }
    }
    return NULL;
}

/* Extract syscall service number (SSN) from an ntdll Zw/Nt stub */
static inline int mirage_win_extract_ssn(const uint8_t *stub, uint32_t *out_ssn)
{
    if (!stub || !out_ssn) {
        return 0;
    }
    /* Standard Win10/11 stub: 4C 8B D1 B8 <ssn:u32> */
    if (stub[0] == 0x4Cu && stub[1] == 0x8Bu &&
        stub[2] == 0xD1u && stub[3] == 0xB8u) {
        *out_ssn = *(const uint32_t *)(stub + 4);
        return 1;
    }
    /* Halo's Gate fallback if target stub itself is hooked */
    if (stub[0] == 0xE9u || stub[0] == 0xCCu) {
        for (uint32_t idx = 1; idx <= 16u; idx++) {
            const uint8_t *down = stub + (size_t)idx * 32u;
            if (down[0] == 0x4Cu && down[1] == 0x8Bu &&
                down[2] == 0xD1u && down[3] == 0xB8u) {
                uint32_t n = *(const uint32_t *)(down + 4);
                if (n >= idx) {
                    *out_ssn = n - idx;
                    return 1;
                }
            }
            const uint8_t *up = stub - (size_t)idx * 32u;
            if (up[0] == 0x4Cu && up[1] == 0x8Bu &&
                up[2] == 0xD1u && up[3] == 0xB8u) {
                uint32_t n = *(const uint32_t *)(up + 4);
                *out_ssn = n + idx;
                return 1;
            }
        }
    }
    return 0;
}

/* Direct Win64 syscall with 5 arguments (32-byte shadow space + arg5 at [rsp+0x28]) */
static inline uint32_t mirage_win_syscall5(uint32_t ssn,
                                           uintptr_t a1, uintptr_t a2,
                                           uintptr_t a3, uintptr_t a4,
                                           uintptr_t a5)
{
    register uint32_t  _eax __asm__("eax") = ssn;
    register uintptr_t _r10 __asm__("r10") = a1;
    register uintptr_t _rdx __asm__("rdx") = a2;
    register uintptr_t _r8  __asm__("r8")  = a3;
    register uintptr_t _r9  __asm__("r9")  = a4;

    __asm__ __volatile__(
        "subq $0x38, %%rsp\n\t"
        "movq %[arg5], 0x28(%%rsp)\n\t"
        "syscall\n\t"
        "addq $0x38, %%rsp\n\t"
        : "+a"(_eax), "+r"(_r10), "+r"(_rdx), "+r"(_r8), "+r"(_r9)
        : [arg5] "r"(a5)
        : "rcx", "r11", "memory"
    );

    return _eax;
}
