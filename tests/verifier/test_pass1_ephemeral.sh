#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$1"
LIB_DIR="$2"
CLANG_BIN="$3"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ANTIREA_OPT="$BIN_DIR/antirea-opt"
RUNTIME_LIB="$LIB_DIR/libmirage_runtime.a"

# 1. Create a C target with an unmistakable plaintext secret consumed inside its scope
cat > "$TMP_DIR/target.c" << 'EOF'
#include <stdio.h>
#include <string.h>

__attribute__((noinline))
static int check_secret(const char *probe) {
    const char *expected = "MIRAGE_SUPER_SECRET_KEY_987654";
    if (strlen(probe) != strlen(expected)) return 0;
    return strcmp(probe, expected) == 0;
}

__attribute__((noinline))
static int check_fallback(const char *probe) {
    const char *expected = "MIRAGE_FALLBACK_PUBLIC_TOKEN_0";
    return strcmp(probe, expected) == 0;
}

int main(void) {
    char p1[64];
    char p2[64];
    snprintf(p1, sizeof(p1), "%s%s%d", "MIRAGE_SUPER_", "SECRET_KEY_", 987654);
    snprintf(p2, sizeof(p2), "%s%s%d", "MIRAGE_FALLBACK_", "PUBLIC_TOKEN_", 0);

    if (!check_secret(p1)) return 10;
    if (!check_fallback(p2)) return 11;
    puts("PASS1_OK");
    return 0;
}
EOF

cat > "$TMP_DIR/pass1_only.json" << 'EOF'
{
  "profile_name": "pass1-only",
  "pass1_ephemeral_str": true,
  "pass2_env_cff": false,
  "pass3_poly_mba": false,
  "pass4_honeypot": false,
  "pass5_dynamic_barrier": false
}
EOF

"$CLANG_BIN" -O1 -emit-llvm -c "$TMP_DIR/target.c" -o "$TMP_DIR/target.bc"

"$ANTIREA_OPT" "$TMP_DIR/target.bc" -o "$TMP_DIR/target.prot.bc" --profile="$TMP_DIR/pass1_only.json"
"$ANTIREA_OPT" "$TMP_DIR/target.prot.bc" -S -o "$TMP_DIR/target.prot.ll"

"$ANTIREA_OPT" "$TMP_DIR/target.prot.bc" --verify-only
grep -q "mirage.wipe" "$TMP_DIR/target.prot.ll"
grep -q "mirage.ephemeral_buf" "$TMP_DIR/target.prot.ll"

"$CLANG_BIN" "$TMP_DIR/target.prot.bc" "$RUNTIME_LIB" -o "$TMP_DIR/target_bin"
OUT="$("$TMP_DIR/target_bin")"
if [ "$OUT" != "PASS1_OK" ]; then
    echo "FAIL: unexpected output '$OUT'"
    exit 1
fi

if strings "$TMP_DIR/target_bin" | grep -q "MIRAGE_SUPER_SECRET_KEY_987654"; then
    echo "FAIL: plaintext secret still found in compiled binary!"
    exit 1
fi
if strings "$TMP_DIR/target_bin" | grep -q "MIRAGE_FALLBACK_PUBLIC_TOKEN_0"; then
    echo "FAIL: fallback secret still found in compiled binary!"
    exit 1
fi

# 2. Negative test: --verify-only MUST FAIL when isVolatile is stripped
sed 's/i1 true)/i1 false)/g' "$TMP_DIR/target.prot.ll" > "$TMP_DIR/target.bad.ll"
if "$ANTIREA_OPT" "$TMP_DIR/target.bad.ll" --verify-only >/dev/null 2>&1; then
    echo "FAIL: --verify-only unexpectedly passed on non-volatile wipe!"
    exit 1
fi

echo "Pass 1 ephemeral string + VolatileWipeVerifier test PASSED (0 failed)"
