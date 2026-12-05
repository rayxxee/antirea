#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$1"
LIB_DIR="$2"
CLANG_BIN="$3"
LLVM_DIS_BIN="$4"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ANTIREA_OPT="$BIN_DIR/antirea-opt"
RUNTIME_LIB="$LIB_DIR/libmirage_runtime.a"

cat > "$TMP_DIR/cff_target.c" << 'EOF'
#include <stdio.h>

__attribute__((noinline))
int compute_license_score(int x, int y) {
    int acc = 17;
    if (x > 5) {
        acc += x * 3;
    } else {
        acc += x + 11;
    }
    for (int i = 0; i < y; ++i) {
        if ((acc ^ i) & 1) {
            acc = (acc * 3) ^ (i + 7);
        } else {
            acc = acc + (i * 5) + 3;
        }
    }
    return acc;
}

int main(void) {
    int a = compute_license_score(10, 5);
    int b = compute_license_score(2, 6);
    printf("%d:%d\n", a, b);
    return 0;
}
EOF

cat > "$TMP_DIR/pass2_only.json" << 'EOF'
{
  "profile_name": "pass2-only",
  "pass1_ephemeral_str": false,
  "pass2_env_cff": true,
  "pass3_poly_mba": false,
  "pass4_honeypot": false,
  "pass5_dynamic_barrier": false
}
EOF

# Unprotected baseline output
"$CLANG_BIN" -O2 "$TMP_DIR/cff_target.c" -o "$TMP_DIR/base_bin"
BASE_OUT="$("$TMP_DIR/base_bin")"

# Compile to bitcode & apply Pass 2
"$CLANG_BIN" -O2 -emit-llvm -c "$TMP_DIR/cff_target.c" -o "$TMP_DIR/cff_target.bc"
"$ANTIREA_OPT" "$TMP_DIR/cff_target.bc" -o "$TMP_DIR/cff.prot.bc" --profile="$TMP_DIR/pass2_only.json"
"$LLVM_DIS_BIN" "$TMP_DIR/cff.prot.bc" -o "$TMP_DIR/cff.prot.ll"

# Verify IR properties: switch dispatcher, sext i1 to i32, mirage_env_poll_out, decoy blocks, no abort
grep -q "mirage_env_poll_out" "$TMP_DIR/cff.prot.ll"
grep -q "sext i1" "$TMP_DIR/cff.prot.ll"
grep -q "switch i32" "$TMP_DIR/cff.prot.ll"
grep -q "mirage.cff.decoy" "$TMP_DIR/cff.prot.ll"
if grep -q "abort" "$TMP_DIR/cff.prot.ll"; then
    echo "FAIL: abort crash-oracle emitted by Pass 2!"
    exit 1
fi

# Clean runtime execution must match baseline bit-for-bit
"$CLANG_BIN" "$TMP_DIR/cff.prot.bc" "$RUNTIME_LIB" -o "$TMP_DIR/clean_bin"
CLEAN_OUT="$("$TMP_DIR/clean_bin")"
if [ "$CLEAN_OUT" != "$BASE_OUT" ]; then
    echo "FAIL: clean output '$CLEAN_OUT' != baseline '$BASE_OUT'"
    exit 1
fi

# Tampered runtime override (mock tracer=1) -> must NOT crash, must return altered decoy-mixed output
cat > "$TMP_DIR/tamper_mock.c" << 'EOF'
#include <stdint.h>
typedef struct { uint32_t s1, s2, s3, s4; } MirageEnvStatus;
void mirage_env_poll_out(uint32_t g, uint64_t d, MirageEnvStatus *out) {
    (void)g; (void)d;
    out->s1 = 1u;
    out->s2 = 0x9E3779B9u;
    out->s3 = g;
    out->s4 = 0u;
}
EOF
"$CLANG_BIN" -O2 -c "$TMP_DIR/tamper_mock.c" -o "$TMP_DIR/tamper_mock.o"
"$CLANG_BIN" "$TMP_DIR/cff.prot.bc" "$TMP_DIR/tamper_mock.o" -o "$TMP_DIR/tamper_bin"
TAMPER_OUT="$("$TMP_DIR/tamper_bin")"
if [ "$TAMPER_OUT" = "$BASE_OUT" ]; then
    echo "FAIL: tampered runtime output '$TAMPER_OUT' was not altered by decoy routing!"
    exit 1
fi

echo "Pass 2 EnvCFF test PASSED (clean=$CLEAN_OUT tampered=$TAMPER_OUT, 0 failed)"
