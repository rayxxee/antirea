/**
 * EnvCFFPass.cpp — Pass 2 (-antirea-env-cff)
 *
 * Branchless environment-entangled control-flow flattening (§3):
 *   1. Polls runtime sensors via mirage_env_poll_out()
 *   2. Computes branchless mask = sext( (s1 != 0) | (s2 != 0x9E3779B9) )
 *   3. Flattens basic blocks behind a state-variable switch dispatcher
 *   4. Routes each block transition through:
 *        state_next = ID(B_real) XOR (mask AND (ID(B_real) XOR ID(B_decoy)))
 *   5. Decoy blocks mutate a downstream-consumed accumulator (mixed into integer
 *      return values masked by `mask`) — zero crash oracles.
 */

#include "AntiREAPass.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Transforms/Utils/Local.h"

#include <cstdint>

using namespace llvm;

namespace {

static constexpr uint32_t kSensorBClean = 0x9E3779B9u;

static bool hasUnsupportedControlFlow(const Function &F)
{
    for (const BasicBlock &BB : F) {
        const Instruction *Term = BB.getTerminator();
        if (isa<InvokeInst>(Term) || isa<IndirectBrInst>(Term) ||
            isa<CatchSwitchInst>(Term) || isa<CatchReturnInst>(Term) ||
            isa<CleanupReturnInst>(Term) || isa<CallBrInst>(Term)) {
            return true;
        }
        for (const Instruction &I : BB) {
            if (isa<LandingPadInst>(&I)) {
                return true;
            }
        }
    }
    return false;
}

static uint32_t hashStateId(StringRef fnName, uint32_t idx, uint32_t salt)
{
    uint32_t h = 0x811C9DC5u ^ salt;
    for (unsigned char c : fnName) {
        h ^= c;
        h *= 0x01000193u;
    }
    h ^= idx;
    h *= 0x01000193u;
    h ^= (h >> 16);
    h *= 0x85EBCA6Bu;
    h ^= (h >> 13);
    return h == 0u ? (0x10001u + idx) : h;
}

} // namespace

namespace mirage {

PreservedAnalyses EnvCFFPass::run(Function &F, FunctionAnalysisManager &FAM)
{
    (void)FAM;
    if (F.isDeclaration() || F.getName().starts_with("mirage_")) {
        return PreservedAnalyses::all();
    }
    if (F.size() < 2 || hasUnsupportedControlFlow(F)) {
        return PreservedAnalyses::all();
    }

    Module *M = F.getParent();
    LLVMContext &Ctx = M->getContext();

    /* Split EntryBB right after leading static allocas so the original entry
     * body becomes the first flattenable state block. */
    BasicBlock &EntryBB = F.getEntryBlock();
    auto SplitIt = EntryBB.getFirstNonPHIIt();
    while (SplitIt != EntryBB.end() && isa<AllocaInst>(&*SplitIt)) {
        ++SplitIt;
    }
    BasicBlock *WorkEntryBB = EntryBB.splitBasicBlock(SplitIt, "mirage.cff.entry");

    /* Collect all original non-entry work blocks before adding dispatcher blocks */
    SmallVector<BasicBlock *, 16> WorkBlocks;
    for (BasicBlock &BB : F) {
        if (&BB != &EntryBB) {
            WorkBlocks.push_back(&BB);
        }
    }
    if (WorkBlocks.size() < 2) {
        return PreservedAnalyses::all();
    }

    /* Demote PHI nodes first, then cross-block SSA values to EntryBB allocas */
    SmallVector<PHINode *, 16> PHIs;
    for (BasicBlock *BB : WorkBlocks) {
        for (PHINode &PN : BB->phis()) {
            PHIs.push_back(&PN);
        }
    }
    for (PHINode *PN : PHIs) {
        DemotePHIToStack(PN);
    }

    SmallVector<Instruction *, 32> ToDemote;
    for (BasicBlock *BB : WorkBlocks) {
        for (Instruction &I : *BB) {
            if (!isa<AllocaInst>(&I) && I.isUsedOutsideOfBlock(BB)) {
                ToDemote.push_back(&I);
            }
        }
    }
    for (Instruction *I : ToDemote) {
        DemoteRegToStack(*I, /*VolatileLoads=*/false);
    }

    IntegerType *I32Ty = Type::getInt32Ty(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *PtrTy = PointerType::getUnqual(Ctx);
    StructType *StatusTy = StructType::get(Ctx, {I32Ty, I32Ty, I32Ty, I32Ty});

    FunctionCallee PollOutFn = M->getOrInsertFunction(
        "mirage_env_poll_out",
        FunctionType::get(VoidTy, {I32Ty, I64Ty, PtrTy}, false));

    /* Assign unique non-zero state IDs for all work blocks */
    DenseMap<BasicBlock *, uint32_t> RealID;
    DenseMap<uint32_t, bool> UsedIDs;
    UsedIDs[0] = true;

    auto allocUniqueId = [&](uint32_t seedIdx, uint32_t salt) -> uint32_t {
        uint32_t id = hashStateId(F.getName(), seedIdx, salt);
        while (UsedIDs.count(id)) {
            id = (id + 0x9E3779B9u) | 1u;
        }
        UsedIDs[id] = true;
        return id;
    };

    for (size_t i = 0; i < WorkBlocks.size(); ++i) {
        RealID[WorkBlocks[i]] = allocUniqueId(static_cast<uint32_t>(i), 0x1111u);
    }

    /* Setup dispatcher prologue in EntryBB */
    Instruction *EntryTerm = EntryBB.getTerminator();
    IRBuilder<> EntryAllocaBuilder(&EntryBB, EntryBB.begin());
    AllocaInst *StateVar  = EntryAllocaBuilder.CreateAlloca(I32Ty, nullptr, "mirage.cff.state");
    AllocaInst *DecoyAcc  = EntryAllocaBuilder.CreateAlloca(I32Ty, nullptr, "mirage.cff.decoy_acc");
    AllocaInst *StatusBuf = EntryAllocaBuilder.CreateAlloca(StatusTy, nullptr, "mirage.env.status");

    IRBuilder<> EntryEndBuilder(EntryTerm);
    EntryEndBuilder.CreateStore(ConstantInt::get(I32Ty, RealID[WorkEntryBB]), StateVar);
    EntryEndBuilder.CreateStore(ConstantInt::get(I32Ty, 0x5A3C96E1u), DecoyAcc);
    EntryEndBuilder.CreateCall(
        PollOutFn,
        {ConstantInt::get(I32Ty, 0),
         ConstantInt::get(I64Ty, Profile.sensor_d.cycles_max),
         StatusBuf});

    Value *S1Ptr = EntryEndBuilder.CreateStructGEP(StatusTy, StatusBuf, 0, "mirage.s1.ptr");
    Value *S2Ptr = EntryEndBuilder.CreateStructGEP(StatusTy, StatusBuf, 1, "mirage.s2.ptr");
    Value *S1 = EntryEndBuilder.CreateLoad(I32Ty, S1Ptr, "mirage.s1");
    Value *S2 = EntryEndBuilder.CreateLoad(I32Ty, S2Ptr, "mirage.s2");

    Value *S1Bad = EntryEndBuilder.CreateICmpNE(S1, ConstantInt::get(I32Ty, 0), "mirage.s1.bad");
    Value *S2Bad = EntryEndBuilder.CreateICmpNE(
        S2, ConstantInt::get(I32Ty, kSensorBClean), "mirage.s2.bad");
    Value *Delta = EntryEndBuilder.CreateOr(S1Bad, S2Bad, "mirage.delta");
    Value *Mask = EntryEndBuilder.CreateSExt(Delta, I32Ty, "mirage.mask");

    /* Create dispatcher loop blocks */
    BasicBlock *LoopEntryBB = BasicBlock::Create(Ctx, "mirage.cff.loop", &F, WorkEntryBB);
    BasicBlock *LoopEndBB   = BasicBlock::Create(Ctx, "mirage.cff.latch", &F);

    EntryTerm->eraseFromParent();
    IRBuilder<> EntryBr(&EntryBB);
    EntryBr.CreateBr(LoopEntryBB);

    IRBuilder<> LoopEndBuilder(LoopEndBB);
    LoopEndBuilder.CreateBr(LoopEntryBB);

    IRBuilder<> LoopEntryBuilder(LoopEntryBB);
    Value *LoadedState = LoopEntryBuilder.CreateLoad(I32Ty, StateVar, "cff.cur_state");
    SwitchInst *DispSwitch = LoopEntryBuilder.CreateSwitch(
        LoadedState, LoopEndBB, static_cast<unsigned>(WorkBlocks.size() * 2));

    for (BasicBlock *BB : WorkBlocks) {
        DispSwitch->addCase(ConstantInt::get(I32Ty, RealID[BB]), BB);
    }

    /* Rewrite block transitions and synthesize decoy blocks */
    for (size_t i = 0; i < WorkBlocks.size(); ++i) {
        BasicBlock *BB = WorkBlocks[i];
        Instruction *Term = BB->getTerminator();

        if (auto *RI = dyn_cast<ReturnInst>(Term)) {
            /* Functionally consume DecoyAcc on integer return paths:
             * ret ^ (mask & decoy_acc) -> exact when clean (mask == 0),
             * plausibly altered when tampered (mask == 0xFFFFFFFF). */
            if (Value *RetVal = RI->getReturnValue()) {
                if (RetVal->getType()->isIntegerTy()) {
                    IRBuilder<> RetB(RI);
                    Value *Acc = RetB.CreateLoad(I32Ty, DecoyAcc, "cff.ret.acc");
                    Value *MaskedAcc = RetB.CreateAnd(Mask, Acc, "cff.ret.taint32");
                    Type *RetTy = RetVal->getType();
                    Value *TaintVal = nullptr;
                    if (RetTy->getIntegerBitWidth() == 32) {
                        TaintVal = MaskedAcc;
                    } else if (RetTy->getIntegerBitWidth() < 32) {
                        TaintVal = RetB.CreateTrunc(MaskedAcc, RetTy);
                    } else {
                        Value *AccExt  = RetB.CreateZExt(Acc, RetTy);
                        Value *MaskExt = RetB.CreateSExt(Delta, RetTy);
                        TaintVal = RetB.CreateAnd(MaskExt, AccExt);
                    }
                    Value *Mixed = RetB.CreateXor(RetVal, TaintVal, "cff.ret.mixed");
                    RI->setOperand(0, Mixed);
                }
            }
            continue;
        }

        if (isa<UnreachableInst>(Term)) {
            continue;
        }

        Value *NextReal = nullptr;
        BasicBlock *DecoyResumeTarget = nullptr;

        if (auto *BI = dyn_cast<BranchInst>(Term)) {
            if (BI->isUnconditional()) {
                BasicBlock *Succ = BI->getSuccessor(0);
                NextReal = ConstantInt::get(I32Ty, RealID[Succ]);
                DecoyResumeTarget = Succ;
            } else {
                BasicBlock *T = BI->getSuccessor(0);
                BasicBlock *ElseB = BI->getSuccessor(1);
                IRBuilder<> B(Term);
                NextReal = B.CreateSelect(
                    BI->getCondition(),
                    ConstantInt::get(I32Ty, RealID[T]),
                    ConstantInt::get(I32Ty, RealID[ElseB]),
                    "cff.real_next");
                /* Decoy steers toward alternate branch to perturb execution cleanly */
                DecoyResumeTarget = ElseB;
            }
        } else if (auto *SI = dyn_cast<SwitchInst>(Term)) {
            IRBuilder<> B(Term);
            Value *AccId = ConstantInt::get(I32Ty, RealID[SI->getDefaultDest()]);
            Value *Cond = SI->getCondition();
            for (auto &Case : SI->cases()) {
                Value *Eq = B.CreateICmpEQ(Cond, Case.getCaseValue());
                AccId = B.CreateSelect(
                    Eq, ConstantInt::get(I32Ty, RealID[Case.getCaseSuccessor()]), AccId);
            }
            NextReal = AccId;
            DecoyResumeTarget = SI->getDefaultDest();
        } else {
            continue;
        }

        uint32_t DecoyId = allocUniqueId(static_cast<uint32_t>(i), 0xBEEFu);
        BasicBlock *DecoyBB = BasicBlock::Create(Ctx, "mirage.cff.decoy", &F);
        DispSwitch->addCase(ConstantInt::get(I32Ty, DecoyId), DecoyBB);

        /* Populate decoy block: mutate DecoyAcc & transition back to dispatcher */
        IRBuilder<> DB(DecoyBB);
        Value *OldAcc = DB.CreateLoad(I32Ty, DecoyAcc, "decoy.acc.in");
        Value *Mixed1 = DB.CreateXor(OldAcc, ConstantInt::get(I32Ty, DecoyId));
        Value *Mixed2 = DB.CreateMul(Mixed1, ConstantInt::get(I32Ty, 0x45D9F3Bu));
        Value *Mixed3 = DB.CreateAdd(Mixed2, ConstantInt::get(I32Ty, 0x9E3779B9u));
        DB.CreateStore(Mixed3, DecoyAcc);
        DB.CreateStore(ConstantInt::get(I32Ty, RealID[DecoyResumeTarget]), StateVar);
        DB.CreateBr(LoopEndBB);

        /* Rewrite original terminator into branchless XOR-mask state update */
        IRBuilder<> B(Term);
        Value *DecoyConst = ConstantInt::get(I32Ty, DecoyId);
        Value *XorIds = B.CreateXor(NextReal, DecoyConst, "cff.xor_ids");
        Value *Masked = B.CreateAnd(Mask, XorIds, "cff.masked");
        Value *StateNext = B.CreateXor(NextReal, Masked, "cff.state_next");
        B.CreateStore(StateNext, StateVar);
        B.CreateBr(LoopEndBB);
        Term->eraseFromParent();
    }

    return PreservedAnalyses::none();
}

} /* namespace mirage */
