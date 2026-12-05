/*
 * sensor_b_hook_scan.c — Windows x86_64 implementation of Sensor B
 *
 * Detects hook/instrumentation artifacts by:
 *   1. Walking PEB->Ldr->InMemoryOrderModuleList directly for instrumentation DLLs
 *   2. Resolving hot ntdll/kernel32 exports via PE export table and checking
 *      prologues for 0xCC (INT3), 0xE9 (JMP rel32), or 0xFF 0x25 trampolines.
 *
 * Clean value: 0x9E3779B9
 */

#include "mirage/runtime.h"
#include "peb_x64.h"

static uint32_t scan_peb_modules(void)
{
    static const char *const bad_dlls[] = {
        "frida-gadget", "frida-agent", "frida-helper", "minhook", "detours"
    };

    const uint8_t *peb = mirage_win_get_peb();
    if (!peb) {
        return 0u;
    }
    const uint8_t *ldr = *(const uint8_t *const *)(peb + 0x18);
    if (!ldr) {
        return 0u;
    }

    const uint8_t *head = ldr + 0x20;
    const uint8_t *curr = *(const uint8_t *const *)head;
    uint32_t flags = 0u;

    for (uint32_t guard = 0; curr && curr != head && guard < 1024u; guard++) {
        uint16_t name_len = *(const uint16_t *)(curr + 0x48);
        const uint16_t *name_buf = *(const uint16_t *const *)(curr + 0x50);
        if (name_buf && name_len > 0u) {
            for (size_t i = 0; i < 5u; i++) {
                if (mirage_win_wstr_contains_ci(name_buf, name_len, bad_dlls[i])) {
                    flags |= 0x01u;
                    break;
                }
            }
        }
        curr = *(const uint8_t *const *)curr;
    }

    return flags;
}

static uint32_t scan_hot_prologues(void)
{
    uint32_t flags = 0u;

    const uint8_t *ntdll = mirage_win_find_module("ntdll.dll");
    if (ntdll) {
        static const char *const ntdll_fns[] = {
            "NtQueryInformationProcess",
            "NtProtectVirtualMemory",
            "LdrLoadDll"
        };
        for (size_t i = 0; i < 3u; i++) {
            const uint8_t *fn = mirage_win_get_export(ntdll, ntdll_fns[i]);
            if (mirage_check_prologue(fn) != 0u) {
                flags |= 0x02u;
            }
        }
    }

    const uint8_t *kernel32 = mirage_win_find_module("kernel32.dll");
    if (kernel32) {
        static const char *const k32_fns[] = {
            "IsDebuggerPresent",
            "VirtualProtect"
        };
        for (size_t i = 0; i < 2u; i++) {
            const uint8_t *fn = mirage_win_get_export(kernel32, k32_fns[i]);
            if (mirage_check_prologue(fn) != 0u) {
                flags |= 0x04u;
            }
        }
    }

    if (mirage_check_prologue((const void *)mirage_sensor_a_tracer) != 0u ||
        mirage_check_prologue((const void *)mirage_env_poll_out) != 0u) {
        flags |= 0x08u;
    }

    return flags;
}

uint32_t mirage_sensor_b_hook_scan(void)
{
    uint32_t flags = 0u;
    flags |= scan_peb_modules();
    flags |= scan_hot_prologues();
    return 0x9E3779B9u ^ flags;
}
