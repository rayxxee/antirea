/*
 * sensor_a_tracer.c — Windows x86_64 implementation of Sensor A
 *
 * Detects debugger/tracer presence using:
 *   1. Raw PEB read: BeingDebugged byte at GS:[0x60]+0x02 and NtGlobalFlag (+0xBC)
 *   2. Direct syscall stub to NtQueryInformationProcess (SSN extracted from PEB
 *      ntdll export table, bypassing hookable ntdll.dll trampolines):
 *      - ProcessDebugPort (7)
 *      - ProcessDebugFlags (31 / 0x1F)
 *      - ProcessDebugObjectHandle (30 / 0x1E)
 *
 * Clean value: 0
 */

#include "mirage/runtime.h"
#include "peb_x64.h"

uint32_t mirage_sensor_a_tracer(void)
{
    uint32_t flags = 0u;

    const uint8_t *peb = mirage_win_get_peb();
    if (peb) {
        uint8_t being_debugged = *(const volatile uint8_t *)(peb + 0x02);
        if (being_debugged != 0u) {
            flags |= 0x01u;
        }
        uint32_t nt_global_flag = *(const volatile uint32_t *)(peb + 0xBC);
        /* FLG_HEAP_ENABLE_TAIL_CHECK | FREE_CHECK | VALIDATE_PARAMETERS */
        if ((nt_global_flag & 0x70u) != 0u) {
            flags |= 0x02u;
        }
    }

    const uint8_t *ntdll = mirage_win_find_module("ntdll.dll");
    const uint8_t *nt_qip = mirage_win_get_export(ntdll, "NtQueryInformationProcess");
    uint32_t ssn = 0u;
    if (mirage_win_extract_ssn(nt_qip, &ssn)) {
        const uintptr_t current_proc = (uintptr_t)(intptr_t)(-1);

        /* ProcessDebugPort (7): non-zero means debugger port active */
        uintptr_t debug_port = 0u;
        uint32_t ret_len = 0u;
        uint32_t st = mirage_win_syscall5(
            ssn, current_proc, 7u,
            (uintptr_t)&debug_port, sizeof(debug_port), (uintptr_t)&ret_len);
        if (st == 0u && debug_port != 0u) {
            flags |= 0x04u;
        }

        /* ProcessDebugFlags (0x1F): 0 means debugger attached (NoDebugInherit=0) */
        uint32_t debug_flags = 1u;
        ret_len = 0u;
        st = mirage_win_syscall5(
            ssn, current_proc, 0x1Fu,
            (uintptr_t)&debug_flags, sizeof(debug_flags), (uintptr_t)&ret_len);
        if (st == 0u && debug_flags == 0u) {
            flags |= 0x08u;
        }

        /* ProcessDebugObjectHandle (0x1E): STATUS_SUCCESS + handle means debugged */
        uintptr_t debug_obj = 0u;
        ret_len = 0u;
        st = mirage_win_syscall5(
            ssn, current_proc, 0x1Eu,
            (uintptr_t)&debug_obj, sizeof(debug_obj), (uintptr_t)&ret_len);
        if (st == 0u && debug_obj != 0u) {
            flags |= 0x10u;
        }
    }

    return flags;
}
