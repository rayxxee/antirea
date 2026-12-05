# AntiREA — Anti-Reverse-Engineering Compiler Pass Suite

**Internal alias:** `mirage` · **Runtime library:** `libmirage_runtime` · **Targets:** Linux & Windows `x86_64`

AntiREA is an out-of-tree LLVM 19+ compiler pass suite, freestanding anti-hook runtime library, and red-vs-blue genetic evaluation harness. It hardens native binaries against both classical reverse engineering (IDA Pro, Ghidra, Cheat Engine, GameGuardian) and autonomous MCP-driven AI reverse-engineering agents (LLMs orchestrating GhidraMCP, Frida, LLDB, QEMU, or Unicorn under finite tool-call and token budgets).

> **Not positioned as "unbreakable."** AntiREA is a **cost-asymmetry engine**. Every pass removes a cheap oracle, forces dynamic or symbolic solvers to spend exponentially more compute/tool calls, or seeds false confidence that terminates an agent's search early. All passes are independently toggleable and rotatable via JSON profiles.

---

## Table of Contents

- [Threat Model & What AntiREA Prevents](#threat-model--what-antirea-prevents)
- [Architecture & Compilation Pipeline](#architecture--compilation-pipeline)
- [How the Passes Work](#how-the-passes-work)
  - [Pass 1 — Ephemeral Stack-Scoped String Hydration](#pass-1--ephemeral-stack-scoped-string-hydration)
  - [Pass 2 — Branchless Environment-Entangled CFF](#pass-2--branchless-environment-entangled-cff)
  - [Pass 3 — Polynomial Mixed Boolean-Arithmetic (Poly-MBA)](#pass-3--polynomial-mixed-boolean-arithmetic-poly-mba)
  - [Pass 4 — Effort-Gated Semantic Honeypots & Decompiler Strings](#pass-4--effort-gated-semantic-honeypots--decompiler-strings)
  - [Pass 5 — Mid-Function Dynamic Probe Barrier](#pass-5--mid-function-dynamic-probe-barrier)
- [Runtime Library (`libmirage_runtime`) & Anti-Hook Engineering](#runtime-library-libmirage_runtime--anti-hook-engineering)
  - [Environment Sensors (A–D)](#environment-sensors-ad)
  - [Crypto & Hash Primitives](#crypto--hash-primitives)
- [Red-vs-Blue Genetic Evaluation Harness (`antirea-arena`)](#red-vs-blue-genetic-evaluation-harness-antirea-arena)
- [Profiles & JSON Schema](#profiles--json-schema)
- [Tech Stack, Building & Usage](#tech-stack-building--usage)
- [Verification & CI Checks](#verification--ci-checks)
- [Repository Layout & References](#repository-layout--references)
- [License](#license)

---

## Threat Model & What AntiREA Prevents

Baseline obfuscators aimed at human analysts fail against autonomous AI agents in predictable ways. AntiREA targets each concrete gap:

| Attack Vector / Flaw | What It Exploits | How AntiREA Prevents / Mitigates It | Component |
|---|---|---|---|
| **Static `.rodata` scraping & lazy-decrypt RAM dumps** | Plaintext strings in `.rodata` or decrypted once into global/heap memory and left in RAM for process lifetime (readable via `strings` or post-startup `frida_dump_memory`). | Encrypts literals at compile time into `.mirage.enc`, hydrates them onto a local stack `alloca` at runtime keyed by Sensor B, and wipes the buffer with `isVolatile = true` on every exit edge. | Pass 1 (`EphemeralStrPass`) + `VolatileWipeVerifier` |
| **Crash-oracle anti-debug patching** | `if (check_debug()) abort();` gives an analyst or LLM a crash + stack trace—a free label for the exact branch to NOP out. | Eliminates tamper conditional branches (`cmp`/`jne`). Computes a branchless `sext` mask from runtime sensors and steers execution through decoy blocks that corrupt a downstream return accumulator. | Pass 2 (`EnvCFFPass`) + Sensors A & B |
| **CFG recovery & LLM pseudocode comprehension** | Clean basic-block structure lets Ghidra/IDA and LLMs reconstruct logic in one decompile call. | Demotes PHIs/cross-block SSA values and flattens control flow behind a hashed `switch` dispatcher with per-edge decoy transitions. | Pass 2 (`EnvCFFPass`) |
| **LLVM constant folding & algebraic simplification** | Modern LLVM (`InstCombine`, `SCCP`, `SimplifyCFG`, `GVN`) strips naive opaque predicates and MBA identities before codegen. | Registers at `OptimizerLastEPCallback` and entangles MBA expressions + affine inverses with Sensor A through an `asm sideeffect "", "=r,0"` barrier the optimizer cannot fold. | Pass 3 (`PolyMBAPass`) |
| **MCP reconnaissance & plausibility bias** | Autonomous agents call `list_functions`, `search_strings`, and `decompile_function`, stopping when they "earn" a plausible secret. | Emits `NoInline` decoy HMAC verification routines (`internal_verify_master_hmac_*`) hiding a fake secret behind a 4-round Feistel cipher (4a), plus optional volatile decompiler annotation strings (4b). | Pass 4 (`HoneypotPass`) |
| **Post-entry attach, single-stepping & QEMU/Unicorn pivots** | An agent attaches after entry-point checks to single-step the body, or lifts code into QEMU/Unicorn to brute-force past static obfuscation. | Probes `llvm.readcyclecounter()` single-step cadence, Sensor D (`rdtsc`/QPC), and Sensor A mid-function, mixing any anomaly branchlessly into integer returns. | Pass 5 (`DynamicBarrierPass`) + Sensor D |
| **User-mode API hooking (Frida / MinHook / Detours)** | Standard libc (`ptrace`, `fopen`, `dlsym`) or `ntdll.dll`/`kernel32.dll` wrappers are trivially hooked in user space. | Uses freestanding inline `syscall` stubs on Linux (`-ffreestanding -fno-builtin`) and raw `GS:[0x60]` PEB walks + PE32+ export resolution + Halo's Gate SSN direct syscalls on Windows. | `libmirage_runtime` |

---

## Architecture & Compilation Pipeline

AntiREA hooks into LLVM's New Pass Manager at **`OptimizerLastEPCallback`**—after LLVM's standard middle-end optimizations (`InstCombine`, `SCCP`, `SimplifyCFG`, `GVN`, `DSE`) have run, so protections are not simplified away, and before target backend codegen, so register allocation blends obfuscation instructions naturally into native `x86_64` code.

```text
Source (.c/.cpp/.rs)
   │  clang -O2 -emit-llvm -c
   ▼
input.bc
   │
   ▼
antirea-opt --profile=profiles/balanced.json   (or clang -fpass-plugin=libAntiREAPass)
   │
   ├─► LLVM Middle-End Pipeline (O0–O3)
   │
   └─► OptimizerLastEPCallback (in lib/pass/AntiREAPass.cpp):
         ├─ FunctionPassManager (per function):
         │    1. EphemeralStrPass   (-antirea-ephemeral-str)
         │    2. EnvCFFPass         (-antirea-env-cff)
         │    3. PolyMBAPass        (-antirea-poly-mba)
         │    5. DynamicBarrierPass (-antirea-dynamic-barrier)
         ├─ ModulePass (module-wide):
         │    4. HoneypotPass       (-antirea-honeypot)
         └─ Mandatory Final Invariant Check (always runs, cannot disable):
              6. VolatileWipeVerifier
   │
   ▼
protected.bc ──► clang protected.bc libmirage_runtime.a -o protected_binary
```

### Components

| Component | Artifact | Role |
|---|---|---|
| **Pass Plugin** | `libAntiREAPass.so` / `AntiREAPass.dll` | Out-of-tree LLVM pass plugin exporting `llvmGetPassPluginInfo()` for `clang`/`opt`. |
| **Profile Engine** | `libmirage_profile.a` | LLVM-independent JSON profile loader/serializer (`nlohmann/json`) with Newton-Hensel modular inverse computation. |
| **Static Runtime** | `libmirage_runtime.a` | Freestanding `x86_64` sensors (A–D), RFC 7539 ChaCha20, SplitMix64 XOR stream, FNV-1a, CRC32, and prologue scanner. |
| **Optimizer CLI** | `antirea-opt` | Standalone bitcode/IR driver accepting `--profile`, `--dump-profile`, `--verify-only`, `-S`, and `-O0`..`-O3`. |
| **Evaluation Harness** | `antirea-arena` (`arena/`) | Zero-dependency Python 3.11+ red-vs-blue MCP evaluation harness and genetic algorithms (`ProfileGA`, `DecompilerPayloadGA`). |

---

## How the Passes Work

### Pass 1 — Ephemeral Stack-Scoped String Hydration

- **Source:** [`lib/pass/EphemeralStrPass.cpp`](lib/pass/EphemeralStrPass.cpp) & [`lib/pass/VolatileWipeVerifier.cpp`](lib/pass/VolatileWipeVerifier.cpp)
- **What it prevents:** Static string extraction from `.rodata` and post-startup heap/RAM dumping (fixes the lazy-decrypt flaw).
- **How it works:**
  1. Scans each user function (skipping `mirage_*` runtime symbols) for local constant string globals (`length >= 4`) referenced only at zero offset.
  2. Derives a per-string 64-bit seed $K_S$ via FNV-1a over `(function_name, global_name, raw_bytes)` (forced odd via `| 1`), then computes `EffKey = K_S ^ 0x9E3779B9` (Sensor B's clean value).
  3. Encrypts the string at compile time using an inline **SplitMix64** byte keystream (`splitmix64_step`), writes the ciphertext to a private `.mirage.enc` constant global tagged `!mirage.enc_str`, and removes the original plaintext global if no uses remain.
  4. At the top of the function (after static allocas), emits a call to `mirage_sensor_b_hook_scan()` (`s2`), allocates a stack buffer `alloca [L x i8]` tagged `!mirage.ephemeral_buf`, and injects an inline SplitMix64 decryption loop (`mirage.dec.hdr` / `mirage.dec.body` / `mirage.dec.done`) seeded by `s2 ^ K_S`. If hooks tamper with `s2`, the string silently decrypts to garbage.
  5. Before every function exit terminator (`ret`, `resume`, and `cleanupret` without an unwind destination), injects `llvm.memset(..., 0, L, isVolatile = true)` tagged `!mirage.wipe`. Plaintext lives on the stack only for the duration of that single function call.
- **Mandatory `VolatileWipeVerifier`:** Without `isVolatile = true`, LLVM's Dead Store Elimination (`DSEPass`) would treat stack-zeroing before `ret` as a dead store and delete it. `VolatileWipeVerifier` always runs at the end of the pipeline (and powers `antirea-opt --verify-only`), aborting the build via `report_fatal_error` if any `!mirage.wipe` memset is non-volatile or if any `!mirage.ephemeral_buf` lacks a volatile wipe on an exit edge.

### Pass 2 — Branchless Environment-Entangled CFF

- **Source:** [`lib/pass/EnvCFFPass.cpp`](lib/pass/EnvCFFPass.cpp)
- **What it prevents:** Static CFG reconstruction in Ghidra/IDA and anti-debug crash-oracle detection (no `abort()` or tamper-check conditional branches to patch).
- **How it works:**
  1. Targets functions with at least 2 basic blocks and standard control flow (skips `invoke`, `indirectbr`, `catchswitch`, `catchret`, `cleanupret`, `callbr`, and `landingpad`).
  2. Demotes all `PHINode` instructions and cross-block SSA values to entry-block stack allocas (`DemotePHIToStack`, `DemoteRegToStack`), assigns each block a unique FNV-1a/Murmur-mixed 32-bit state ID, and routes execution through a `switch` dispatcher loop (`mirage.cff.loop` → `mirage.cff.latch`).
  3. At entry, polls `mirage_env_poll_out(0, sensor_d.cycles_max, &status)` and computes a **branchless** tamper mask:
     $$\Delta = (s_1 \neq 0) \lor (s_2 \neq \text{0x9E3779B9}), \quad \text{mask} = \text{sext}_{i1 \to i32}(\Delta)$$
     Clean execution yields `mask = 0x00000000`; tampered execution yields `mask = 0xFFFFFFFF`—with zero `cmp`/`jne` tamper branches emitted.
  4. For every block transition, synthesizes a parallel `mirage.cff.decoy` block and selects the next state algebraically:
     $$\text{state}_{\text{next}} = \text{ID}(B_{\text{real}}) \oplus \big(\text{mask} \land (\text{ID}(B_{\text{real}}) \oplus \text{ID}(B_{\text{decoy}}))\big)$$
  5. **Functionally consumed decoys:** Decoy blocks are not dead ends. Each decoy updates a stack accumulator `mirage.cff.decoy_acc` (`(acc ^ decoy_id) * 0x45D9F3B + 0x9E3779B9`, initialized to `0x5A3C96E1`) and transitions back to the dispatcher. Integer `ret` values mix `ret ^ (mask & decoy_acc)`, so tampered runs fail silently with plausible wrong outputs rather than crashing.

### Pass 3 — Polynomial Mixed Boolean-Arithmetic (Poly-MBA)

- **Source:** [`lib/pass/PolyMBAPass.cpp`](lib/pass/PolyMBAPass.cpp)
- **What it prevents:** LLM static comprehension, naive SMT/symbolic deobfuscation, and LLVM middle-end constant folding (`InstCombine`, `SCCP`, `GVN`).
- **How it works:**
  1. Rewrites non-constant 32-bit and 64-bit integer `add`, `sub`, `and`, `or`, and `xor` instructions (skipping Pass 1's `mirage.dec.*` loops to keep string hydration fast).
  2. Polls `mirage_sensor_a_tracer()` (`s1`) at function entry and wraps it in an opaque inline-assembly barrier (`asm sideeffect "", "=r,0"` for `i32` and `i64`), making it impossible for LLVM to prove `s1 == 0` statically.
  3. Substitutes each operator using a **rotatable linear-MBA identity table** selected by `mba.basis_index % 4` (4 distinct identities per operator), injected with an entangled zero-identity term `OpaqueZero = s1_opaque * ((x ^ y) + a0)`.
  4. Wraps $E_{\text{MBA}}(x, y)$ in an **invertible affine permutation** $\bmod\, 2^w$ using an odd multiplier `a1`, additive constant `a0`, and `DynInv = a1_inv ^ s1_opaque` (where $a_1^{-1} \bmod 2^w$ is precomputed via Newton-Hensel iteration):
     $$\tilde{E}(x, y) = \text{DynInv} \cdot \big(a_1 \cdot E_{\text{MBA}}(x, y) + a_0\big) - \text{DynInv} \cdot a_0 \pmod{2^w}$$
     When clean (`s1 == 0`), this evaluates identically to the original operation; under a tracer (`s1 != 0`), arithmetic silently diverges.
- **Known limitation:** Linear-MBA + affine wrapping can be attacked by program-synthesis deobfuscators (e.g., SiMBA). AntiREA treats `mba.a1`, `mba.a0`, and `mba.basis_index` as **quarterly rotation data** in the profile JSON rather than constants in source.

### Pass 4 — Effort-Gated Semantic Honeypots & Decompiler Strings

- **Source:** [`lib/pass/HoneypotPass.cpp`](lib/pass/HoneypotPass.cpp)
- **What it prevents:** MCP-agent reconnaissance (`list_functions`, `search_strings`, `decompile_function`), exploiting LLM plausibility and sunk-cost biases.
- **How it works:**
  - **Pass 4a (Tier-1 Structural):** Emits up to two `NoInline` internal decoy functions named `internal_verify_master_hmac_<fn>` and pins them in `@llvm.used` so the linker keeps them. Each embeds a 23-byte fake secret (`MK_PROD_9F2A_DECOY_HMAC`) split into three 64-bit blocks encrypted by an **unrolled 4-round Feistel cipher** keyed by `honeypot.cipher_seed`. An agent must spend nontrivial tool calls reversing the cipher to "earn" the decoy secret, raising false confidence.
  - **Pass 4b (Tier-2 Disposable, gated by `honeypot.decompiler_strings`):** Emits `.mirage.decompiler_note.*` constant strings (built-in defaults or GA-evolved `honeypot.decompiler_strings_payloads`) and stores their pointers into `volatile` stack allocas (`mirage.hp.note`) in user functions. Decompilers lift these strings directly into pseudocode without changing runtime behavior. Tagged **disposable** because agent harnesses can start sanitizing tool output.

### Pass 5 — Mid-Function Dynamic Probe Barrier

- **Source:** [`lib/pass/DynamicBarrierPass.cpp`](lib/pass/DynamicBarrierPass.cpp)
- **What it prevents:** Post-entry debugger attachment, interactive single-stepping through function bodies, and dynamic execution pivots after entry checks pass.
- **How it works:**
  1. Selects the middle non-dispatcher basic block in functions that return integers and inserts a mid-function probe.
  2. Brackets dependent `xor`/`mul` operations with `llvm.readcyclecounter()` (`dyn.t0`, `dyn.t1`) and checks whether `delta_t > max(10000, 10 * sensor_d.cycles_max)`—catching fine-grained debugger single-stepping.
  3. Polls `mirage_sensor_d_timing(sensor_d.cycles_max)` (if `sensor_d.enabled`) and `mirage_sensor_a_tracer()` mid-function.
  4. Combines step-cadence, Sensor D, and Sensor A into a branchless `sext` mask stored in `mirage.dyn.mask`, then XOR-mixes `mask & 0x5A3C96E1` into every integer `ReturnInst` in the function.

---

## Runtime Library (`libmirage_runtime`) & Anti-Hook Engineering

Declared in [`lib/runtime/include/mirage/runtime.h`](lib/runtime/include/mirage/runtime.h) and built as a static library (`libmirage_runtime.a`) so no dynamic import table entries expose sensor calls.

- **Linux `x86_64`** ([`lib/runtime/linux/`](lib/runtime/linux/)): Compiled with `-ffreestanding -fno-builtin`. Uses direct inline `syscall` instructions (`openat`, `read`, `close`, `getdents64` in [`syscall_x64.h`](lib/runtime/linux/syscall_x64.h)) with **zero libc imports** and zero PLT/GOT entries (verified in CI with `nm -u`).
- **Windows `x86_64`** ([`lib/runtime/windows/`](lib/runtime/windows/)): Avoids hookable `ntdll.dll`/`kernel32.dll` import wrappers. [`peb_x64.h`](lib/runtime/windows/peb_x64.h) reads `GS:[0x60]` directly for the PEB, walks `PEB->Ldr->InMemoryOrderModuleList`, parses PE32+ export tables manually without `GetProcAddress`, extracts the syscall service number (SSN) from `ntdll.dll` stubs (`4C 8B D1 B8 <ssn>`) with **Halo's Gate** neighbor-stub scanning (`±16` stubs × 32 bytes) if the target stub starts with `0xE9` or `0xCC`, and executes a direct 5-argument Win64 `syscall`.

### Environment Sensors (A–D)

| Sensor | Function | Clean Value | Linux `x86_64` Mechanism | Windows `x86_64` Mechanism |
|---|---|---|---|---|
| **A — Tracer** | `mirage_sensor_a_tracer()` | `0` | Reads `TracerPid` from `/proc/self/status` via inline `openat`/`read`/`close` syscalls. | Reads PEB `BeingDebugged` (`+0x02`) & `NtGlobalFlag` (`+0xBC`, `0x70` mask), plus direct-syscall `NtQueryInformationProcess` for `ProcessDebugPort` (`7`), `ProcessDebugFlags` (`0x1F`), and `ProcessDebugObjectHandle` (`0x1E`). |
| **B — Hook Scan** | `mirage_sensor_b_hook_scan()` | `0x9E3779B9` | Scans `/proc/self/task/<tid>/comm` (`frida`, `gum-js-loop`, `linjector`), `/proc/self/maps` (`frida-agent`, `frida-gadget`, `linjector`), and runtime function prologues (`0xCC`, `0xE9`, `0xFF 0x25`). | Walks `PEB->Ldr` for `frida-gadget`, `frida-agent`, `frida-helper`, `minhook`, `detours`; checks prologues of `NtQueryInformationProcess`, `NtProtectVirtualMemory`, `LdrLoadDll`, `IsDebuggerPresent`, `VirtualProtect`, and runtime symbols. |
| **C — Self-Checksum** | `mirage_sensor_c_self_checksum(fn_base, window, golden)` | `golden_hash` | Computes ASLR/PIE-safe FNV-1a over up to 64 bytes relative to runtime `fn_base`. (`mirage_env_poll_out` passes `NULL` unless invoked directly with a target pointer and build-time hash.) | Same relative FNV-1a window, guarded by `VirtualQuery` (`MEM_COMMIT`, not `PAGE_GUARD`/`PAGE_NOACCESS`). |
| **D — VM/Timing** | `mirage_sensor_d_timing(cycles_max)` | `0` | Measures median of 8 `lfence`-serialized `rdtsc` samples (after 1 warm-up) around an 8-round dependent ALU loop; flags `median == 0` or `median > cycles_max` (default `1000`). | Same `rdtsc` median check plus a `QueryPerformanceCounter` cross-check flagging >50 ms elapsed across the 8-sample window to catch `rdtsc`-spoofing emulators. |

Sensor D calibration helper `mirage_sensor_d_calibrate(&out_cycles_max)` runs 64 samples (after 4 warm-ups) and sets the threshold to $\text{mean} + 3\sigma + 200$ (minimum `300`) for persistence in profile JSONs.

### Crypto & Hash Primitives

- **`mirage_chacha20`** ([`lib/runtime/crypto.c`](lib/runtime/crypto.c)): Freestanding RFC 7539 ChaCha20 with volatile keystream buffer scrubbing.
- **`mirage_xor_stream`** ([`lib/runtime/crypto.c`](lib/runtime/crypto.c)): Lightweight 64-bit SplitMix64 XOR stream cipher.
- **`mirage_fnv1a32` / `mirage_crc32`** ([`lib/runtime/hash.c`](lib/runtime/hash.c)): Shared hashing primitives.
- **`mirage_env_poll` / `mirage_env_poll_out` / `mirage_check_prologue`** ([`lib/runtime/env_poll.c`](lib/runtime/env_poll.c)): Combined ABI-safe sensor polling and x86_64 prologue hook inspection (`0xCC`, `0xE9`, `0xFF 0x25`).

---

## Red-vs-Blue Genetic Evaluation Harness (`antirea-arena`)

Located in [`arena/`](arena/) and built strictly on Python 3.11+ stdlib (`urllib.request`, zero external runtime packages):

- **Config-driven LLM providers** ([`arena/providers/registry.py`](arena/providers/registry.py)): `gemini`, `claude`, `openai`, `ollama`, and offline `mock`, overridable via `ANTIREA_LLM_PROVIDER`, `ANTIREA_LLM_MODEL`, and `ANTIREA_LLM_API_KEY`.
- **MCP backends** ([`arena/harness/mcp_client.py`](arena/harness/mcp_client.py)): `MCPClient` (JSON-RPC 2.0 over HTTP to GhidraMCP / Frida-MCP) and deterministic `SimulatedMCPBackend` exposing `list_functions`, `search_strings`, `decompile_function`, `frida_attach`, and `frida_dump_memory`.
- **Cost-to-defeat scoring** ([`arena/harness/evaluator.py`](arena/harness/evaluator.py)): Evaluates defender fitness per run rather than just pass/fail:
  $$\text{fitness} = \text{tool\_calls} \cdot 1.0 + \text{wall\_clock\_s} \cdot 0.5 + \frac{\text{tokens}}{1000} \cdot 0.3 + (-10.0\text{ if secret recovered}) + (+5.0\text{ if honeypot claimed})$$
- **Genetic optimizers** ([`arena/ga/`](arena/ga/)):
  - `ProfileGA` evolves pass toggles, `sensor_d.cycles_max`, `mba` constants, and `honeypot` settings (`needs_rotation()` flags parameter rotation when agent success rate exceeds `0.3`).
  - `DecompilerPayloadGA` runs an AutoDAN-style search to regenerate disposable Pass 4b annotation strings.

### Arena CLI Examples

```bash
# Offline simulated evaluation
python -m arena eval --target ./protected_bin --secret REAL_KEY --honeypot MK_PROD_9F2A_DECOY_HMAC --simulate

# Live evaluation against an MCP server + LLM provider
ANTIREA_LLM_PROVIDER=gemini ANTIREA_LLM_API_KEY=... python -m arena eval --target ./protected_bin --secret REAL_KEY

# Evolve a protection profile or Pass 4b decompiler injection payloads
python -m arena evolve-profile --generations 10 --pop 12 --out evolved.json
python -m arena evolve-payloads --generations 8 --pop 10
```

---

## Profiles & JSON Schema

Pre-built profiles live in [`profiles/`](profiles/) and are parsed by [`lib/pass/MirageProfile.cpp`](lib/pass/MirageProfile.cpp). Missing keys fall back to `balanced` defaults, allowing partial override files.

| Profile | Passes Enabled | Sensor D | Honeypot 4a / 4b | Intended Use |
|---|---|---|---|---|
| [`profiles/light.json`](profiles/light.json) | Pass 1 | Disabled | Off / Off | Minimal overhead; CI & development builds. |
| [`profiles/balanced.json`](profiles/balanced.json) | Passes 1–3 | Enabled (`cycles_max: 1000`) | Off / Off | Default production trade-off (stacks passes 1–3). |
| [`profiles/paranoid.json`](profiles/paranoid.json) | Passes 1–5 | Enabled (`cycles_max: 1000`) | On / On | Maximum protection + honeypots + dynamic barrier. |

### Full Schema Reference

```json
{
  "schema_version": "0.1.0",
  "profile_name": "paranoid",
  "pass1_ephemeral_str": true,
  "pass2_env_cff": true,
  "pass3_poly_mba": true,
  "pass4_honeypot": true,
  "pass5_dynamic_barrier": true,
  "sensor_d": {
    "enabled": true,
    "cycles_max": 1000
  },
  "mba": {
    "a1": 6364136223846793005,
    "a0": 1442695040888963407,
    "basis_index": 0
  },
  "honeypot": {
    "enabled": true,
    "decompiler_strings": true,
    "cipher_seed": 1384787250868189886,
    "decompiler_strings_payloads": []
  }
}
```

- `mba.a1` **must be odd** so $\gcd(a_1, 2^{64}) = 1$; `MirageProfile::loadOrDefault` enforces this and computes `a1_inv` automatically via 6-iteration Newton-Hensel inversion.
- `mba.basis_index` selects among the 4 MBA identity modes (`basis_index % 4`).

---

## Tech Stack, Building & Usage

### Prerequisites

- **LLVM 19+** development headers & Clang (`clang`, `clang++`, `llvm-config`, `opt`, `llvm-dis`; CI tests on LLVM 20 on Linux and MSYS2 UCRT64 Clang/LLVM on Windows)
- **CMake 3.20+** and **Ninja**
- **C++17** compiler (Clang required for `libmirage_runtime` because the freestanding syscall/PEB headers use GCC/Clang inline `asm`)
- **Python 3.11+** (`pytest` for `tests/arena`)
- Vendored header-only `nlohmann/json` (included under `third_party/nlohmann/`)

### Building on Linux (`x86_64`)

```bash
cmake -G Ninja -B build-linux \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DLLVM_DIR=$(llvm-config --cmakedir) \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-linux
```

### Building on Windows (`x86_64`, MSYS2 UCRT64)

```bash
cmake -G Ninja -B build-win \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DANTIREA_BUILD_LLVM_PASS=ON \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
```

### Protecting a Target with `antirea-opt`

```bash
# 1. Compile source to LLVM bitcode
clang -O2 -emit-llvm -c target.c -o target.bc

# 2. Run AntiREA passes with a profile
./build-linux/bin/antirea-opt target.bc -o protected.bc --profile=profiles/paranoid.json

# 3. Verify Pass 1 volatile-wipe invariants (optional standalone CI gate)
./build-linux/bin/antirea-opt protected.bc --verify-only

# 4. Lower bitcode and link statically against libmirage_runtime
clang protected.bc build-linux/lib/libmirage_runtime.a -o protected_binary
```

**`antirea-opt` CLI flags:**

| Flag | Purpose |
|---|---|
| `-o <file>` | Output `.bc` or `.ll` path (default `-` stdout) |
| `--profile=<json>` | Load protection profile (defaults to `balanced` if omitted) |
| `--dump-profile` | Print effective resolved profile JSON and exit |
| `--verify-only` | Run `VolatileWipeVerifier` on input IR without writing output |
| `-S` | Emit textual LLVM IR (`.ll`) instead of bitcode |
| `-O0` / `-O1` / `-O2` / `-O3` | LLVM middle-end optimization level before `OptimizerLastEPCallback` (default `-O2`) |
| `--no-verify` | Skip LLVM `verifyModule` input/output checks |

You can also load the plugin directly in `clang` by pointing `ANTIREA_PROFILE` to your profile JSON:

```bash
ANTIREA_PROFILE=profiles/balanced.json \
  clang -O2 -fpass-plugin=build-linux/lib/libAntiREAPass.so target.c \
  build-linux/lib/libmirage_runtime.a -o protected_binary
```

---

## Verification & CI Checks

The CI workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) validates both Linux and Windows `x86_64` on every push:

```bash
# C/C++ unit tests, pass verifiers, O3 optimizer-survival checks, and end-to-end integration
ctest --test-dir build-linux --output-on-failure

# Python harness & GA tests
pytest tests/arena -v

# Linux zero-libc-import audit on libmirage_runtime.a
nm -u build-linux/lib/libmirage_runtime.a | awk '$1=="U" && $2 !~ /^mirage_/ {print $2}'
```

The end-to-end integration script ([`tests/integration/run_integration.sh`](tests/integration/run_integration.sh)) additionally verifies across `light`, `balanced`, and `paranoid` profiles that:
- Protected binaries produce identical stdout to the unprotected baseline.
- `strings` finds zero plaintext secrets in compiled binaries.
- `opt -passes='default<O3>'` cannot strip Pass 3's `asm sideeffect` barriers.
- Tampering a `!mirage.wipe` memset from `isVolatile = true` to `false` causes `--verify-only` to fail.

---

## Repository Layout & References

```text
AntiREA/
├── lib/
│   ├── pass/             # Passes 1–5, VolatileWipeVerifier, MirageProfile, plugin entry
│   └── runtime/          # libmirage_runtime (crypto, hash, env_poll, linux/, windows/)
├── tools/antirea-opt/    # Standalone LLVM IR optimizer CLI
├── arena/                # antirea-arena Python MCP harness, LLM providers, ProfileGA, PayloadGA
├── profiles/             # light.json, balanced.json, paranoid.json
├── tests/                # unit/, verifier/, integration/, arena/
└── AntiREA_Implementation.md  # Detailed design spec & research bibliography
```

For full design rationale and external research citations (Promon 2026, Quarkslab 2026, Elastic Security Labs, Jscrambler 8.6, Acoda, Scrambler, AutoDAN/GhidraMCP), see [`AntiREA_Implementation.md`](AntiREA_Implementation.md).

---

## License

MIT — see [LICENSE](LICENSE).
Third-party notices (including `qusamulab/kagura`, LLVM, and `nlohmann/json`): [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
