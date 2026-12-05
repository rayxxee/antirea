/**
 * DynamicBarrierPass.cpp — Pass 5 (-antirea-dynamic-barrier)
 *
 * Mid-function dynamic probe protection (§3, Pass 5):
 *   Closes the gap where an analyst attaches *after* entry-point checks and
 *   single-steps through the body. Measures instruction cadence via
 *   llvm.readcyclecounter(), polls Sensor D (mirage_sensor_d_timing) and
 *   Sensor A (mirage_sensor_a_tracer), and applies a branchless sext mask
 *   to perturb integer return values on dynamic stepping/emulation detection.
 */

#include "AntiREAPass.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"

#include <cstdint>

using namespace llvm;

namespace mirage {

PreservedAnalyses DynamicBarrierPass::run(Function &F,
                                          FunctionAnalysisManager &FAM)
{
    (void)FAM;
    if (F.isDeclaration() || F.getName().starts_with("mirage_") ||
        F.getName().starts_with("internal_verify_master_hmac")) {
        return PreservedAnalyses::all();
    }

    /* Find integer return instructions and a mid-function probe block */
    SmallVector<ReturnInst *, 8> IntRets;
    SmallVector<BasicBlock *, 16> ProbeCandidates;
    for (BasicBlock &BB : F) {
        if (!BB.getName().starts_with("mirage.dec.") &&
            !BB.getName().starts_with("mirage.cff.loop") &&
            !BB.getName().starts_with("mirage.cff.latch") &&
            !BB.getName().starts_with("mirage.cff.decoy")) {
            ProbeCandidates.push_back(&BB);
        }
        if (auto *RI = dyn_cast<ReturnInst>(BB.getTerminator())) {
            if (Value *RV = RI->getReturnValue()) {
                if (RV->getType()->isIntegerTy()) {
                    IntRets.push_back(RI);
                }
            }
        }
    }

    if (ProbeCandidates.empty() || IntRets.empty()) {
        return PreservedAnalyses::all();
    }

    Module *M = F.getParent();
    LLVMContext &Ctx = M->getContext();
    Type *I32Ty = Type::getInt32Ty(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);

#if LLVM_VERSION_MAJOR >= 20
    Function *ReadCycleFn = Intrinsic::getOrInsertDeclaration(
        M, Intrinsic::readcyclecounter);
#else
    Function *ReadCycleFn = Intrinsic::getDeclaration(
        M, Intrinsic::readcyclecounter);
#endif
    FunctionCallee SensorDFn = M->getOrInsertFunction(
        "mirage_sensor_d_timing", FunctionType::get(I32Ty, {I64Ty}, false));
    FunctionCallee SensorAFn = M->getOrInsertFunction(
        "mirage_sensor_a_tracer", FunctionType::get(I32Ty, false));

    /* Entry slot initialized to 0 (clean) */
    BasicBlock &EntryBB = F.getEntryBlock();
    IRBuilder<> EntryAlloca(&EntryBB, EntryBB.begin());
    AllocaInst *MaskSlot = EntryAlloca.CreateAlloca(I32Ty, nullptr, "mirage.dyn.mask");
    auto InitIt = EntryBB.getFirstNonPHIIt();
    while (InitIt != EntryBB.end() && isa<AllocaInst>(&*InitIt)) {
        ++InitIt;
    }
    IRBuilder<> EntryInit(&EntryBB, InitIt);
    EntryInit.CreateStore(ConstantInt::get(I32Ty, 0), MaskSlot);

    /* Choose mid-function probe block (middle of eligible blocks) */
    BasicBlock *ProbeBB = ProbeCandidates[ProbeCandidates.size() / 2];
    auto ProbeIt = ProbeBB->getFirstNonPHIIt();
    while (ProbeIt != ProbeBB->end() && isa<AllocaInst>(&*ProbeIt)) {
        ++ProbeIt;
    }
    IRBuilder<> PB(ProbeBB, ProbeIt);

    /* Single-step cadence probe: readcyclecounter before & after dependent ops */
    Value *T0 = PB.CreateCall(ReadCycleFn, {}, "dyn.t0");
    Value *SeedMix = PB.CreateXor(T0, ConstantInt::get(I64Ty, 0x9E3779B97F4A7C15ULL));
    Value *MulMix  = PB.CreateMul(SeedMix, ConstantInt::get(I64Ty, 0x5851F42D4C957F2DULL));
    Value *T1 = PB.CreateCall(ReadCycleFn, {}, "dyn.t1");
    Value *DeltaT = PB.CreateSub(T1, T0, "dyn.dt");
    /* Sink MulMix dependency into Sensor D threshold check subtly without affecting clean */
    (void)MulMix;

    uint64_t StepThreshold = Profile.sensor_d.cycles_max * 10ULL;
    if (StepThreshold < 10000ULL) {
        StepThreshold = 10000ULL;
    }
    Value *StepTrip = PB.CreateICmpUGT(
        DeltaT, ConstantInt::get(I64Ty, StepThreshold), "dyn.step_trip");

    Value *S4 = Profile.sensor_d.enabled
        ? static_cast<Value *>(PB.CreateCall(
              SensorDFn, {ConstantInt::get(I64Ty, Profile.sensor_d.cycles_max)}, "dyn.s4"))
        : static_cast<Value *>(ConstantInt::get(I32Ty, 0));
    Value *S1 = PB.CreateCall(SensorAFn, {}, "dyn.s1");

    Value *S4Bad = PB.CreateICmpNE(S4, ConstantInt::get(I32Ty, 0), "dyn.s4.bad");
    Value *S1Bad = PB.CreateICmpNE(S1, ConstantInt::get(I32Ty, 0), "dyn.s1.bad");
    Value *Trip  = PB.CreateOr(StepTrip, PB.CreateOr(S4Bad, S1Bad), "dyn.trip");
    Value *Mask  = PB.CreateSExt(Trip, I32Ty, "dyn.mask");

    Value *PrevMask = PB.CreateLoad(I32Ty, MaskSlot, "dyn.prev");
    PB.CreateStore(PB.CreateOr(PrevMask, Mask), MaskSlot);

    /* Mix dynamic barrier mask into integer return values (branchless) */
    for (ReturnInst *RI : IntRets) {
        IRBuilder<> RB(RI);
        Value *RetVal = RI->getReturnValue();
        Type *RetTy = RetVal->getType();
        Value *LoadedMask = RB.CreateLoad(I32Ty, MaskSlot, "dyn.ret_mask");
        Value *DecoyVal32 = RB.CreateAnd(LoadedMask, ConstantInt::get(I32Ty, 0x5A3C96E1u));
        Value *Taint = nullptr;
        if (RetTy->getIntegerBitWidth() == 32) {
            Taint = DecoyVal32;
        } else if (RetTy->getIntegerBitWidth() < 32) {
            Taint = RB.CreateTrunc(DecoyVal32, RetTy);
        } else {
            Taint = RB.CreateZExt(DecoyVal32, RetTy);
        }
        RI->setOperand(0, RB.CreateXor(RetVal, Taint, "dyn.ret.mixed"));
    }

    return PreservedAnalyses::none();
}

} /* namespace mirage */
