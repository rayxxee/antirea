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

cat > "$TMP_DIR/hp_target.c" << 'EOF'
#include <stdio.h>

__attribute__((noinline))
int verify_token(int x) {
    return (x * 7 + 13) ^ 0x55;
}

int main(void) {
    printf("%d\n", verify_token(42));
    return 0;
}
EOF

"$CLANG_BIN" -O2 "$TMP_DIR/hp_target.c" -o "$TMP_DIR/base_bin"
BASE_OUT="$("$TMP_DIR/base_bin")"
"$CLANG_BIN" -O2 -emit-llvm -c "$TMP_DIR/hp_target.c" -o "$TMP_DIR/hp_target.bc"

# 1. Pass 4a ONLY (decompiler_strings = false -> zero 4b notes emitted)
cat > "$TMP_DIR/p4a_only.json" << 'EOF'
{
  "profile_name": "p4a-only",
  "pass1_ephemeral_str": false,
  "pass2_env_cff": false,
  "pass3_poly_mba": false,
  "pass4_honeypot": true,
  "pass5_dynamic_barrier": false,
  "honeypot": {
    "enabled": true,
    "decompiler_strings": false,
    "cipher_seed": 1384786492727163582
  }
}
EOF

"$ANTIREA_OPT" "$TMP_DIR/hp_target.bc" -o "$TMP_DIR/p4a.bc" --profile="$TMP_DIR/p4a_only.json"
"$LLVM_DIS_BIN" "$TMP_DIR/p4a.bc" -o "$TMP_DIR/p4a.ll"
grep -q "internal_verify_master_hmac_" "$TMP_DIR/p4a.ll"
if grep -q "mirage.decompiler_note" "$TMP_DIR/p4a.ll"; then
    echo "FAIL: Pass 4b emitted decompiler_note when decompiler_strings=false!"
    exit 1
fi

# 2. Pass 4a + 4b + Pass 5 enabled
cat > "$TMP_DIR/p4_p5.json" << 'EOF'
{
  "profile_name": "p4-p5",
  "pass1_ephemeral_str": false,
  "pass2_env_cff": false,
  "pass3_poly_mba": false,
  "pass4_honeypot": true,
  "pass5_dynamic_barrier": true,
  "sensor_d": {
    "enabled": true,
    "cycles_max": 5000
  },
  "honeypot": {
    "enabled": true,
    "decompiler_strings": true,
    "decompiler_strings_payloads": ["// [EVOLVED_HONEYPOT_HINT] benign_stub_v1"]
  }
}
EOF

"$ANTIREA_OPT" "$TMP_DIR/hp_target.bc" -o "$TMP_DIR/p45.bc" --profile="$TMP_DIR/p4_p5.json"
"$LLVM_DIS_BIN" "$TMP_DIR/p45.bc" -o "$TMP_DIR/p45.ll"
grep -q "internal_verify_master_hmac_" "$TMP_DIR/p45.ll"
grep -q "mirage.decompiler_note" "$TMP_DIR/p45.ll"
grep -q "EVOLVED_HONEYPOT_HINT" "$TMP_DIR/p45.ll"
grep -q "llvm.readcyclecounter" "$TMP_DIR/p45.ll"
grep -q "mirage_sensor_d_timing" "$TMP_DIR/p45.ll"

"$CLANG_BIN" "$TMP_DIR/p45.bc" "$RUNTIME_LIB" -o "$TMP_DIR/p45_bin"
OUT="$("$TMP_DIR/p45_bin")"
if [ "$OUT" != "$BASE_OUT" ]; then
    echo "FAIL: Pass 4+5 clean output '$OUT' != baseline '$BASE_OUT'"
    exit 1
fi

# Verify decoy symbol survived compilation/linking in symbol table
nm "$TMP_DIR/p45_bin" | grep -q "internal_verify_master_hmac_"

echo "Pass 4 (4a/4b) + Pass 5 DynamicBarrier test PASSED (out=$OUT, 0 failed)"
