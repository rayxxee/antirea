#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$1"
LIB_DIR="$2"
CLANG_BIN="$3"
LLVM_DIS_BIN="$4"
OPT_BIN="$5"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ANTIREA_OPT="$BIN_DIR/antirea-opt"
RUNTIME_LIB="$LIB_DIR/libmirage_runtime.a"

cat > "$TMP_DIR/mba_target.c" << 'EOF'
#include <stdint.h>
#include <stdio.h>
#include <limits.h>

__attribute__((noinline))
uint64_t mba_ops64(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = x - y;
    uint64_t c = x & y;
    uint64_t d = x | y;
    uint64_t e = x ^ y;
    return (a ^ b) + (c | d) - e;
}

__attribute__((noinline))
uint32_t mba_ops32(uint32_t x, uint32_t y) {
    uint32_t a = x + y;
    uint32_t b = x - y;
    uint32_t c = x & y;
    uint32_t d = x | y;
    uint32_t e = x ^ y;
    return (a + b) ^ (c - d) ^ e;
}

int main(void) {
    const uint64_t pairs[][2] = {
        {0ULL, 0ULL},
        {UINT64_MAX, 1ULL},
        {(uint64_t)INT64_MAX, (uint64_t)INT64_MIN},
        {0x123456789ABCDEF0ULL, 0x0FEDCBA987654321ULL},
        {0xFFFFFFFF00000001ULL, 0x00000001FFFFFFFFULL}
    };
    uint64_t acc64 = 0;
    uint32_t acc32 = 0;
    for (int i = 0; i < 5; ++i) {
        acc64 ^= mba_ops64(pairs[i][0], pairs[i][1]);
        acc32 ^= mba_ops32((uint32_t)pairs[i][0], (uint32_t)(pairs[i][1] >> 32));
    }
    printf("%llu:%u\n", (unsigned long long)acc64, acc32);
    return 0;
}
EOF

"$CLANG_BIN" -O2 "$TMP_DIR/mba_target.c" -o "$TMP_DIR/base_bin"
BASE_OUT="$("$TMP_DIR/base_bin")"
"$CLANG_BIN" -O2 -emit-llvm -c "$TMP_DIR/mba_target.c" -o "$TMP_DIR/mba_target.bc"

# Test all 4 config-driven MBA basis indices (0, 1, 2, 3)
for IDX in 0 1 2 3; do
    cat > "$TMP_DIR/mba_b${IDX}.json" << EOF
{
  "profile_name": "mba-basis-${IDX}",
  "pass1_ephemeral_str": false,
  "pass2_env_cff": false,
  "pass3_poly_mba": true,
  "pass4_honeypot": false,
  "pass5_dynamic_barrier": false,
  "mba": {
    "a1": 6364136223846793005,
    "a0": 1442695040888963407,
    "basis_index": ${IDX}
  }
}
EOF

    "$ANTIREA_OPT" "$TMP_DIR/mba_target.bc" -o "$TMP_DIR/mba_b${IDX}.bc" --profile="$TMP_DIR/mba_b${IDX}.json"
    "$CLANG_BIN" "$TMP_DIR/mba_b${IDX}.bc" "$RUNTIME_LIB" -o "$TMP_DIR/mba_b${IDX}_bin"
    OUT="$("$TMP_DIR/mba_b${IDX}_bin")"
    if [ "$OUT" != "$BASE_OUT" ]; then
        echo "FAIL: basis_index=${IDX} output '$OUT' != baseline '$BASE_OUT'"
        exit 1
    fi
done

# Automated O3 optimizer-survival regression check (§5):
# Run full default<O3> (InstCombine + SCCP + SimplifyCFG + GVN) AFTER Pass 3
"$OPT_BIN" -passes='default<O3>' "$TMP_DIR/mba_b0.bc" -o "$TMP_DIR/mba_b0.o3.bc"
"$LLVM_DIS_BIN" "$TMP_DIR/mba_b0.o3.bc" -o "$TMP_DIR/mba_b0.o3.ll"

grep -q "asm sideeffect" "$TMP_DIR/mba_b0.o3.ll"
grep -q "mirage_sensor_a_tracer" "$TMP_DIR/mba_b0.o3.ll"
# Must still contain non-trivial multiplied affine/opaque expressions (not folded away)
MUL_COUNT="$(grep -c "mul i64" "$TMP_DIR/mba_b0.o3.ll" || true)"
if [ "$MUL_COUNT" -lt 4 ]; then
    echo "FAIL: O3 stripped MBA multiplications (mul i64 count = $MUL_COUNT)"
    exit 1
fi

echo "Pass 3 Poly-MBA + O3 survival test PASSED (out=$BASE_OUT, mul64=$MUL_COUNT, 0 failed)"
