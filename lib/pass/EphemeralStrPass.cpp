/**
 * EphemeralStrPass.cpp — Pass 1 (-antirea-ephemeral-str)
 *
 * Encrypts constant string literals in .rodata at compile time with a per-string
 * 64-bit seed mixed with Sensor B's clean value (0x9E3779B9). At runtime, each
 * string is hydrated into a function-local stack alloca via an inline
 * SplitMix64 decrypt loop and wiped with llvm.memset(..., isVolatile=true) on
 * every return and unwind edge.
 */

#include "AntiREAPass.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Alignment.h"

#include <cstdint>
#include <string>
#include <vector>

using namespace llvm;

namespace {

static constexpr uint64_t kSensorBClean = 0x9E3779B9ULL;

static uint64_t splitmix64_step(uint64_t &state)
{
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint64_t deriveStringSeed(StringRef fnName, StringRef gvName, StringRef raw)
{
    uint64_t h = 0xCBF29CE484222325ULL;
    auto mix = [&](StringRef s) {
        for (unsigned char c : s) {
            h ^= c;
            h *= 0x100000001B3ULL;
        }
        h ^= 0xFFULL;
        h *= 0x100000001B3ULL;
    };
    mix(fnName);
    mix(gvName);
    mix(raw);
    return h | 1ULL;
}

struct StringUseSite {
    Instruction *Inst = nullptr;
    unsigned OpIdx = 0;
};

static bool isZeroOffsetStringUse(Value *V, GlobalVariable *TargetGV)
{
    if (V == TargetGV) {
        return true;
    }
    if (auto *CE = dyn_cast<ConstantExpr>(V)) {
        if (CE->getOpcode() == Instruction::GetElementPtr) {
            auto *GEP = cast<GEPOperator>(CE);
            if (GEP->getPointerOperand() == TargetGV && GEP->hasAllZeroIndices()) {
                return true;
            }
        }
    }
    return false;
}

static bool referencesGV(Constant *C, GlobalVariable *GV)
{
    if (C == GV) {
        return true;
    }
    for (unsigned i = 0, e = C->getNumOperands(); i < e; ++i) {
        if (auto *SubC = dyn_cast<Constant>(C->getOperand(i))) {
            if (referencesGV(SubC, GV)) {
                return true;
            }
        }
    }
    return false;
}

static bool isEligibleStringGlobal(GlobalVariable *GV)
{
    if (!GV || !GV->isConstant() || !GV->hasInitializer()) {
        return false;
    }
    if (!GV->hasLocalLinkage()) {
        return false;
    }
    if (GV->getName().starts_with("llvm.") ||
        GV->getName().starts_with(".mirage.") ||
        GV->getSection().starts_with("llvm.")) {
        return false;
    }
    if (GV->getMetadata("mirage.enc_str") != nullptr) {
        return false;
    }
    auto *CDS = dyn_cast<ConstantDataSequential>(GV->getInitializer());
    if (!CDS || !CDS->isString() || CDS->getNumElements() < 4) {
        return false;
    }
    return true;
}

} // namespace

namespace mirage {

PreservedAnalyses EphemeralStrPass::run(Function &F,
                                        FunctionAnalysisManager &FAM)
{
    (void)FAM;
    if (F.isDeclaration() || F.getName().starts_with("mirage_")) {
        return PreservedAnalyses::all();
    }

    Module *M = F.getParent();
    LLVMContext &Ctx = M->getContext();

    struct Candidate {
        GlobalVariable *GV;
        SmallVector<StringUseSite, 4> Uses;
    };
    SmallVector<Candidate, 8> Candidates;

    auto findOrAddCandidate = [&](GlobalVariable *GV) -> Candidate & {
        for (auto &C : Candidates) {
            if (C.GV == GV) return C;
        }
        Candidates.push_back({GV, {}});
        return Candidates.back();
    };

    /* Collect all eligible string literals referenced in F */
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            for (unsigned i = 0, e = I.getNumOperands(); i < e; ++i) {
                Value *Op = I.getOperand(i);
                GlobalVariable *GV = dyn_cast<GlobalVariable>(Op);
                if (!GV) {
                    if (auto *CE = dyn_cast<ConstantExpr>(Op)) {
                        if (CE->getOpcode() == Instruction::GetElementPtr) {
                            auto *GEP = cast<GEPOperator>(CE);
                            if (GEP->hasAllZeroIndices()) {
                                GV = dyn_cast<GlobalVariable>(GEP->getPointerOperand());
                            }
                        }
                    }
                }
                if (isEligibleStringGlobal(GV)) {
                    findOrAddCandidate(GV).Uses.push_back({&I, i});
                }
            }
        }
    }

    if (Candidates.empty()) {
        return PreservedAnalyses::all();
    }

    /* Filter out any GV that has non-zero-offset ConstantExpr uses in F */
    SmallVector<Candidate, 8> Filtered;
    for (auto &Cand : Candidates) {
        bool hasUnsupportedUse = false;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                for (unsigned i = 0, e = I.getNumOperands(); i < e; ++i) {
                    Value *Op = I.getOperand(i);
                    if (auto *C = dyn_cast<Constant>(Op)) {
                        if (referencesGV(C, Cand.GV) &&
                            !isZeroOffsetStringUse(C, Cand.GV)) {
                            hasUnsupportedUse = true;
                            break;
                        }
                    }
                }
                if (hasUnsupportedUse) break;
            }
            if (hasUnsupportedUse) break;
        }
        if (!hasUnsupportedUse) {
            Filtered.push_back(std::move(Cand));
        }
    }

    if (Filtered.empty()) {
        return PreservedAnalyses::all();
    }

    Type *I8Ty  = Type::getInt8Ty(Ctx);
    Type *I32Ty = Type::getInt32Ty(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);
    Type *PtrTy = PointerType::getUnqual(Ctx);

    /* Ensure mirage_sensor_b_hook_scan declaration exists */
    FunctionCallee SensorBFn = M->getOrInsertFunction(
        "mirage_sensor_b_hook_scan", FunctionType::get(I32Ty, false));

    /* Find insertion point in entry block after existing allocas */
    BasicBlock &EntryBB = F.getEntryBlock();
    auto SplitIt = EntryBB.getFirstNonPHIIt();
    while (SplitIt != EntryBB.end() && isa<AllocaInst>(&*SplitIt)) {
        ++SplitIt;
    }

    /* Split entry block so hydration loop runs cleanly at function start */
    BasicBlock *PostEntryBB = EntryBB.splitBasicBlock(SplitIt, "mirage.post_entry");
    Instruction *EntryTerm = EntryBB.getTerminator();

    IRBuilder<> EntryEndBuilder(EntryTerm);
    Value *S2Val32 = EntryEndBuilder.CreateCall(SensorBFn, {}, "mirage.s2");
    Value *S2Val64 = EntryEndBuilder.CreateZExt(S2Val32, I64Ty, "mirage.s2.64");

    /* Collect all function exit terminators (before adding loop blocks) */
    SmallVector<Instruction *, 8> ExitTerms;
    for (BasicBlock &BB : F) {
        Instruction *Term = BB.getTerminator();
        if (isa<ReturnInst>(Term) || isa<ResumeInst>(Term)) {
            ExitTerms.push_back(Term);
        } else if (auto *CRI = dyn_cast<CleanupReturnInst>(Term)) {
            if (!CRI->hasUnwindDest()) {
                ExitTerms.push_back(Term);
            }
        }
    }

    BasicBlock *CurrentTailPred = &EntryBB;
    EntryTerm->eraseFromParent();
    IRBuilder<> AllocaBuilder(&EntryBB, EntryBB.begin());

    for (auto &Cand : Filtered) {
        GlobalVariable *GV = Cand.GV;
        auto *CDS = cast<ConstantDataSequential>(GV->getInitializer());
        StringRef Raw = CDS->getRawDataValues();
        const uint64_t Len = Raw.size();

        uint64_t KS = deriveStringSeed(F.getName(), GV->getName(), Raw);
        uint64_t EffKey = KS ^ kSensorBClean;

        std::vector<uint8_t> EncBytes(Len);
        uint64_t prngState = EffKey;
        uint64_t word = 0;
        for (uint64_t i = 0; i < Len; ++i) {
            if ((i & 7ULL) == 0ULL) {
                word = splitmix64_step(prngState);
            }
            uint8_t ksByte = static_cast<uint8_t>((word >> ((i & 7ULL) * 8ULL)) & 0xFFULL);
            EncBytes[i] = static_cast<uint8_t>(Raw[i]) ^ ksByte;
        }

        Constant *EncInit = ConstantDataArray::get(Ctx, EncBytes);
        auto *EncGV = new GlobalVariable(
            *M, EncInit->getType(), /*isConstant=*/true,
            GlobalValue::PrivateLinkage, EncInit, ".mirage.enc");
        EncGV->setAlignment(Align(1));
        EncGV->setMetadata("mirage.enc_str", MDNode::get(Ctx, {}));

        ArrayType *ArrTy = ArrayType::get(I8Ty, Len);
        AllocaInst *StackBuf = AllocaBuilder.CreateAlloca(ArrTy, nullptr, "mirage.ephem");
        StackBuf->setAlignment(Align(1));
        StackBuf->setMetadata("mirage.ephemeral_buf", MDNode::get(Ctx, {}));

        /* Build inline SplitMix64 decrypt loop chained from CurrentTailPred */
        BasicBlock *HdrBB  = BasicBlock::Create(Ctx, "mirage.dec.hdr", &F, PostEntryBB);
        BasicBlock *BodyBB = BasicBlock::Create(Ctx, "mirage.dec.body", &F, PostEntryBB);
        BasicBlock *DoneBB = BasicBlock::Create(Ctx, "mirage.dec.done", &F, PostEntryBB);

        IRBuilder<> PredBuilder(CurrentTailPred);
        Value *InitSeed = PredBuilder.CreateXor(
            S2Val64, ConstantInt::get(I64Ty, KS), "mirage.seed");
        PredBuilder.CreateBr(HdrBB);

        IRBuilder<> HdrBuilder(HdrBB);
        PHINode *IdxPhi   = HdrBuilder.CreatePHI(I64Ty, 2, "dec.idx");
        PHINode *StatePhi = HdrBuilder.CreatePHI(I64Ty, 2, "dec.state");
        PHINode *WordPhi  = HdrBuilder.CreatePHI(I64Ty, 2, "dec.word");

        IdxPhi->addIncoming(ConstantInt::get(I64Ty, 0), CurrentTailPred);
        StatePhi->addIncoming(InitSeed, CurrentTailPred);
        WordPhi->addIncoming(ConstantInt::get(I64Ty, 0), CurrentTailPred);

        Value *Cond = HdrBuilder.CreateICmpULT(
            IdxPhi, ConstantInt::get(I64Ty, Len), "dec.cond");
        HdrBuilder.CreateCondBr(Cond, BodyBB, DoneBB);

        IRBuilder<> BodyBuilder(BodyBB);
        Value *Rem = BodyBuilder.CreateAnd(IdxPhi, ConstantInt::get(I64Ty, 7), "dec.rem");
        Value *IsWordStart = BodyBuilder.CreateICmpEQ(
            Rem, ConstantInt::get(I64Ty, 0), "dec.word_start");

        Value *SAdd = BodyBuilder.CreateAdd(
            StatePhi, ConstantInt::get(I64Ty, 0x9E3779B97F4A7C15ULL));
        Value *S1 = BodyBuilder.CreateLShr(SAdd, 30);
        Value *Z1 = BodyBuilder.CreateXor(SAdd, S1);
        Value *Z2 = BodyBuilder.CreateMul(Z1, ConstantInt::get(I64Ty, 0xBF58476D1CE4E5B9ULL));
        Value *S2 = BodyBuilder.CreateLShr(Z2, 27);
        Value *Z3 = BodyBuilder.CreateXor(Z2, S2);
        Value *Z4 = BodyBuilder.CreateMul(Z3, ConstantInt::get(I64Ty, 0x94D049BB133111EBULL));
        Value *S3 = BodyBuilder.CreateLShr(Z4, 31);
        Value *Z5 = BodyBuilder.CreateXor(Z4, S3);

        Value *StateNext = BodyBuilder.CreateSelect(IsWordStart, SAdd, StatePhi);
        Value *WordNext  = BodyBuilder.CreateSelect(IsWordStart, Z5, WordPhi);

        Value *ShiftBits = BodyBuilder.CreateShl(Rem, ConstantInt::get(I64Ty, 3));
        Value *Shifted   = BodyBuilder.CreateLShr(WordNext, ShiftBits);
        Value *KsByte    = BodyBuilder.CreateTrunc(Shifted, I8Ty);

        Value *EncPtr = BodyBuilder.CreateInBoundsGEP(
            ArrTy, EncGV, {ConstantInt::get(I64Ty, 0), IdxPhi});
        Value *EncByte = BodyBuilder.CreateLoad(I8Ty, EncPtr);
        Value *DecByte = BodyBuilder.CreateXor(EncByte, KsByte);

        Value *DstPtr = BodyBuilder.CreateInBoundsGEP(
            ArrTy, StackBuf, {ConstantInt::get(I64Ty, 0), IdxPhi});
        BodyBuilder.CreateStore(DecByte, DstPtr);

        Value *IdxNext = BodyBuilder.CreateAdd(IdxPhi, ConstantInt::get(I64Ty, 1));
        IdxPhi->addIncoming(IdxNext, BodyBB);
        StatePhi->addIncoming(StateNext, BodyBB);
        WordPhi->addIncoming(WordNext, BodyBB);
        BodyBuilder.CreateBr(HdrBB);

        CurrentTailPred = DoneBB;

        /* Replace all collected uses in F with StackBuf */
        for (const auto &U : Cand.Uses) {
            U.Inst->setOperand(U.OpIdx, StackBuf);
        }

        /* Remove original plaintext global if no remaining uses exist */
        GV->removeDeadConstantUsers();
        if (GV->use_empty()) {
            GV->eraseFromParent();
        }

        /* Inject volatile wipe on EVERY return and unwind exit edge */
        for (Instruction *Term : ExitTerms) {
            IRBuilder<> WipeBuilder(Term);
            CallInst *MS = WipeBuilder.CreateMemSet(
                StackBuf, WipeBuilder.getInt8(0), Len, MaybeAlign(1),
                /*isVolatile=*/true);
            MS->setMetadata("mirage.wipe", MDNode::get(Ctx, {}));
        }
    }

    /* Connect final decryption block into PostEntryBB */
    IRBuilder<> FinalBrBuilder(CurrentTailPred);
    FinalBrBuilder.CreateBr(PostEntryBB);

    (void)PtrTy;
    return PreservedAnalyses::none();
}

} /* namespace mirage */
