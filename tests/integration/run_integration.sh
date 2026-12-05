#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$1"
LIB_DIR="$2"
PROFILES_DIR="$3"
CLANG_BIN="$4"
LLVM_DIS_BIN="$5"
OPT_BIN="$6"
SRC_FILE="$7"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ANTIREA_OPT="$BIN_DIR/antirea-opt"
RUNTIME_LIB="$LIB_DIR/libmirage_runtime.a"

# 1. Unprotected baseline
"$CLANG_BIN" -O2 "$SRC_FILE" -o "$TMP_DIR/baseline_bin"
BASE_OUT="$("$TMP_DIR/baseline_bin")"

"$CLANG_BIN" -O2 -emit-llvm -c "$SRC_FILE" -o "$TMP_DIR/target.bc"

for PROF in light balanced paranoid; do
    PROF_JSON="$PROFILES_DIR/${PROF}.json"
    PROT_BC="$TMP_DIR/target.${PROF}.bc"
    PROT_LL="$TMP_DIR/target.${PROF}.ll"
    PROT_BIN="$TMP_DIR/target_${PROF}_bin"

    "$ANTIREA_OPT" "$TMP_DIR/target.bc" -o "$PROT_BC" --profile="$PROF_JSON"
    "$ANTIREA_OPT" "$PROT_BC" --verify-only
    "$LLVM_DIS_BIN" "$PROT_BC" -o "$PROT_LL"

    "$CLANG_BIN" "$PROT_BC" "$RUNTIME_LIB" -o "$PROT_BIN"
    OUT="$("$PROT_BIN")"
    if [ "$OUT" != "$BASE_OUT" ]; then
        echo "FAIL [${PROF}]: output '$OUT' != baseline '$BASE_OUT'"
        exit 1
    fi

    # Plaintext secret must not exist in .rodata for any profile (all enable Pass 1)
    if strings "$PROT_BIN" | grep -q "MIRAGE_INTEGRATION_SECRET_2026"; then
        echo "FAIL [${PROF}]: plaintext secret found in compiled binary!"
        exit 1
    fi

    if [ "$PROF" = "balanced" ] || [ "$PROF" = "paranoid" ]; then
        # O3 optimizer-survival check for Pass 3 Poly-MBA
        "$OPT_BIN" -passes='default<O3>' "$PROT_BC" -o "$TMP_DIR/target.${PROF}.o3.bc"
        "$LLVM_DIS_BIN" "$TMP_DIR/target.${PROF}.o3.bc" -o "$TMP_DIR/target.${PROF}.o3.ll"
        grep -q "asm sideeffect" "$TMP_DIR/target.${PROF}.o3.ll"
        grep -q "mirage.cff.decoy" "$PROT_LL"
    fi

    if [ "$PROF" = "paranoid" ]; then
        nm "$PROT_BIN" | grep -q "internal_verify_master_hmac_"
        grep -q "mirage.decompiler_note" "$PROT_LL"
        grep -q "llvm.readcyclecounter" "$PROT_LL"
    fi
done

# Negative verifier check on non-volatile wipe fixture
sed 's/i1 true)/i1 false)/g' "$TMP_DIR/target.light.ll" > "$TMP_DIR/target.bad.ll"
if "$ANTIREA_OPT" "$TMP_DIR/target.bad.ll" --verify-only >/dev/null 2>&1; then
    echo "FAIL: --verify-only passed on corrupted non-volatile wipe!"
    exit 1
fi

echo "Phase 7 end-to-end integration test PASSED (light/balanced/paranoid=$BASE_OUT, 0 failed)"
