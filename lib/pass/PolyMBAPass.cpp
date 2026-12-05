/**
 * PolyMBAPass.cpp — Pass 3 (-antirea-poly-mba)
 *
 * Polynomial Mixed Boolean-Arithmetic obfuscation (§3, §6.2):
 *   1. Replaces scalar integer binary ops (add, sub, and, or, xor) using
 *      config-driven linear-MBA identity tables indexed by Profile.mba.basis_index.
 *   2. Wraps with invertible affine permutation mod 2^w using a1, a0, a1^-1.
 *   3. Entangles runtime sensor s1 via an opaque inline-asm barrier
 *      (asm sideeffect "", "=r,0") into both the MBA term and dynamic inverse
 *      so InstCombine/SCCP/GVN/SimplifyCFG cannot fold the transform away.
 */

#include "AntiREAPass.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <cstdint>

using namespace llvm;

namespace {

static uint32_t modinv32(uint32_t a)
{
    uint32_t x = a;
    for (int i = 0; i < 5; ++i) {
        x = x * (2u - a * x);
    }
    return x;
}

/* Build config-selected linear-MBA expression E_mba(x, y) perturbed by
 * opaqueZero (= s1_opaque * ((x ^ y) + a0), always 0 when clean) before
 * final combination so InstCombine cannot pattern-match the identity. */
static Value *buildLinearMBA(IRBuilder<> &B, Instruction::BinaryOps Op,
                             Value *X, Value *Y, Value *OpaqueZero,
                             uint32_t BasisIdx)
{
    Type *Ty = X->getType();
    Value *Two = ConstantInt::get(Ty, 2);
    Value *One = ConstantInt::get(Ty, 1);
    uint32_t Mode = BasisIdx % 4u;

    Value *NotX = B.CreateNot(X);
    Value *NotY = B.CreateNot(Y);
    Value *AndXY = B.CreateAnd(X, Y);
    Value *OrXY  = B.CreateOr(X, Y);
    Value *XorXY = B.CreateXor(X, Y);

    switch (Op) {
    case Instruction::Add: {
        if (Mode == 0) {
            /* (x & y) + (x | y) */
            Value *T = B.CreateAdd(AndXY, OpaqueZero);
            return B.CreateAdd(T, OrXY);
        }
        if (Mode == 1) {
            /* (x ^ y) + 2*(x & y) */
            Value *T = B.CreateAdd(XorXY, OpaqueZero);
            return B.CreateAdd(T, B.CreateMul(Two, AndXY));
        }
        if (Mode == 2) {
            /* 2*(x | y) - (x ^ y) */
            Value *T = B.CreateAdd(B.CreateMul(Two, OrXY), OpaqueZero);
            return B.CreateSub(T, XorXY);
        }
        /* Mode 3: ~(x ^ y) + 2*(x | y) + 1 */
        Value *T = B.CreateAdd(B.CreateNot(XorXY), OpaqueZero);
        return B.CreateAdd(B.CreateAdd(T, B.CreateMul(Two, OrXY)), One);
    }
    case Instruction::Sub: {
        Value *XAndNotY = B.CreateAnd(X, NotY);
        Value *NotXAndY = B.CreateAnd(NotX, Y);
        if (Mode == 0) {
            /* (x ^ ~y) + 2*(x & ~y) + 1 */
            Value *T = B.CreateAdd(B.CreateXor(X, NotY), OpaqueZero);
            return B.CreateAdd(B.CreateAdd(T, B.CreateMul(Two, XAndNotY)), One);
        }
        if (Mode == 1) {
            /* (x & ~y) - (~x & y) */
            Value *T = B.CreateAdd(XAndNotY, OpaqueZero);
            return B.CreateSub(T, NotXAndY);
        }
        if (Mode == 2) {
            /* (x | ~y) - (~x | y) */
            Value *T = B.CreateAdd(B.CreateOr(X, NotY), OpaqueZero);
            return B.CreateSub(T, B.CreateOr(NotX, Y));
        }
        /* Mode 3: 2*(x & ~y) - (x ^ y) */
        Value *T = B.CreateAdd(B.CreateMul(Two, XAndNotY), OpaqueZero);
        return B.CreateSub(T, XorXY);
    }
    case Instruction::Xor: {
        if (Mode == 0) {
            /* (x | y) - (x & y) */
            Value *T = B.CreateAdd(OrXY, OpaqueZero);
            return B.CreateSub(T, AndXY);
        }
        if (Mode == 1) {
            /* (x & ~y) + (~x & y) */
            Value *T = B.CreateAdd(B.CreateAnd(X, NotY), OpaqueZero);
            return B.CreateAdd(T, B.CreateAnd(NotX, Y));
        }
        if (Mode == 2) {
            /* (x + y) - 2*(x & y) */
            Value *T = B.CreateAdd(B.CreateAdd(X, Y), OpaqueZero);
            return B.CreateSub(T, B.CreateMul(Two, AndXY));
        }
        /* Mode 3: 2*(x | y) - (x + y) */
        Value *T = B.CreateAdd(B.CreateMul(Two, OrXY), OpaqueZero);
        return B.CreateSub(T, B.CreateAdd(X, Y));
    }
    case Instruction::And: {
        if (Mode == 0) {
            /* (x + y) - (x | y) */
            Value *T = B.CreateAdd(B.CreateAdd(X, Y), OpaqueZero);
            return B.CreateSub(T, OrXY);
        }
        if (Mode == 1) {
            /* (~x | y) - ~x */
            Value *T = B.CreateAdd(B.CreateOr(NotX, Y), OpaqueZero);
            return B.CreateSub(T, NotX);
        }
        if (Mode == 2) {
            /* (x | ~y) + y + 1 */
            Value *T = B.CreateAdd(B.CreateOr(X, NotY), OpaqueZero);
            return B.CreateAdd(B.CreateAdd(T, Y), One);
        }
        /* Mode 3: (x | ~y) - ~y */
        Value *T = B.CreateAdd(B.CreateOr(X, NotY), OpaqueZero);
        return B.CreateSub(T, NotY);
    }
    case Instruction::Or: {
        if (Mode == 0) {
            /* (x + y) - (x & y) */
            Value *T = B.CreateAdd(B.CreateAdd(X, Y), OpaqueZero);
            return B.CreateSub(T, AndXY);
        }
        if (Mode == 1) {
            /* (x ^ y) + (x & y) */
            Value *T = B.CreateAdd(XorXY, OpaqueZero);
            return B.CreateAdd(T, AndXY);
        }
        if (Mode == 2) {
            /* (x & ~y) + y */
            Value *T = B.CreateAdd(B.CreateAnd(X, NotY), OpaqueZero);
            return B.CreateAdd(T, Y);
        }
        /* Mode 3: x + (~x & y) */
        Value *T = B.CreateAdd(X, OpaqueZero);
        return B.CreateAdd(T, B.CreateAnd(NotX, Y));
    }
    default:
        return nullptr;
    }
}

static bool isEligibleOp(const BinaryOperator &BO)
{
    Type *Ty = BO.getType();
    if (!Ty->isIntegerTy(32) && !Ty->isIntegerTy(64)) {
        return false;
    }
    if (isa<ConstantInt>(BO.getOperand(0)) && isa<ConstantInt>(BO.getOperand(1))) {
        return false;
    }
    switch (BO.getOpcode()) {
    case Instruction::Add:
    case Instruction::Sub:
    case Instruction::And:
    case Instruction::Or:
    case Instruction::Xor:
        return true;
    default:
        return false;
    }
}

} // namespace

namespace mirage {

PreservedAnalyses PolyMBAPass::run(Function &F, FunctionAnalysisManager &FAM)
{
    (void)FAM;
    if (F.isDeclaration() || F.getName().starts_with("mirage_")) {
        return PreservedAnalyses::all();
    }

    /* Collect candidate binary ops before mutating IR; skip Pass 1 decrypt
     * loops to preserve tight byte-hydration performance. */
    SmallVector<BinaryOperator *, 32> Candidates;
    for (BasicBlock &BB : F) {
        if (BB.getName().starts_with("mirage.dec.")) {
            continue;
        }
        for (Instruction &I : BB) {
            if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
                if (isEligibleOp(*BO)) {
                    Candidates.push_back(BO);
                }
            }
        }
    }

    if (Candidates.empty()) {
        return PreservedAnalyses::all();
    }

    Module *M = F.getParent();
    LLVMContext &Ctx = M->getContext();
    Type *I32Ty = Type::getInt32Ty(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);

    FunctionCallee SensorAFn = M->getOrInsertFunction(
        "mirage_sensor_a_tracer", FunctionType::get(I32Ty, false));

    /* Insert sensor poll + opaque asm barrier at top of EntryBB (after allocas) */
    BasicBlock &EntryBB = F.getEntryBlock();
    auto InsertIt = EntryBB.getFirstNonPHIIt();
    while (InsertIt != EntryBB.end() && isa<AllocaInst>(&*InsertIt)) {
        ++InsertIt;
    }
    IRBuilder<> EntryB(&EntryBB, InsertIt);
    Value *S1Raw = EntryB.CreateCall(SensorAFn, {}, "mba.s1.raw");

    InlineAsm *Asm32 = InlineAsm::get(
        FunctionType::get(I32Ty, {I32Ty}, false),
        "", "=r,0", /*hasSideEffects=*/true);
    Value *S1Opaque32 = EntryB.CreateCall(Asm32, {S1Raw}, "mba.s1.opaque32");
    Value *S1Ext64 = EntryB.CreateZExt(S1Opaque32, I64Ty, "mba.s1.64");
    InlineAsm *Asm64 = InlineAsm::get(
        FunctionType::get(I64Ty, {I64Ty}, false),
        "", "=r,0", /*hasSideEffects=*/true);
    Value *S1Opaque64 = EntryB.CreateCall(Asm64, {S1Ext64}, "mba.s1.opaque64");

    const uint64_t A1_64 = (Profile.mba.a1 | 1ULL);
    const uint64_t A0_64 = Profile.mba.a0;
    const uint64_t A1Inv_64 = Profile.mba.a1_inv;

    const uint32_t A1_32 = static_cast<uint32_t>(A1_64) | 1u;
    const uint32_t A0_32 = static_cast<uint32_t>(A0_64);
    const uint32_t A1Inv_32 = modinv32(A1_32);

    for (BinaryOperator *BO : Candidates) {
        IRBuilder<> B(BO);
        Type *Ty = BO->getType();
        const bool Is64 = Ty->isIntegerTy(64);

        Value *X = BO->getOperand(0);
        Value *Y = BO->getOperand(1);
        Value *S1Opq = Is64 ? S1Opaque64 : S1Opaque32;

        Value *A1    = ConstantInt::get(Ty, Is64 ? A1_64 : A1_32);
        Value *A0    = ConstantInt::get(Ty, Is64 ? A0_64 : A0_32);
        Value *A1Inv = ConstantInt::get(Ty, Is64 ? A1Inv_64 : A1Inv_32);

        /* Zero-identity term entangled with opaque s1 */
        Value *Noise      = B.CreateAdd(B.CreateXor(X, Y), A0);
        Value *OpaqueZero = B.CreateMul(S1Opq, Noise, "mba.opq_zero");

        /* Linear-MBA substitution */
        Value *EMba = buildLinearMBA(
            B, BO->getOpcode(), X, Y, OpaqueZero, Profile.mba.basis_index);

        /* Invertible affine permutation wrapping with opaque inverse */
        Value *DynInv = B.CreateXor(A1Inv, S1Opq, "mba.dyn_inv");
        Value *Inner  = B.CreateAdd(B.CreateMul(A1, EMba), A0);
        Value *Term1  = B.CreateMul(DynInv, Inner);
        Value *Term2  = B.CreateMul(DynInv, A0);
        Value *Final  = B.CreateSub(Term1, Term2, "mba.affine");

        BO->replaceAllUsesWith(Final);
        BO->eraseFromParent();
    }

    return PreservedAnalyses::none();
}

} /* namespace mirage */
