/**
 * AntiREAPass.h — out-of-tree LLVM pass plugin public interface
 *
 * Five independently-toggleable passes, run in order at OptimizerLastEPCallback
 * so they execute after LLVM's own optimizer (InstCombine, SCCP, SimplifyCFG,
 * GVN) but before backend codegen.
 */

#pragma once

#include "MirageProfile.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/raw_ostream.h"

namespace mirage {

/* ── Pass 1 ─────────────────────────────────────────────────────────────── */
struct EphemeralStrPass : llvm::PassInfoMixin<EphemeralStrPass> {
    MirageProfile Profile;
    explicit EphemeralStrPass(MirageProfile P = MirageProfile::loadOrDefault(nullptr))
        : Profile(std::move(P)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &FAM);
    static bool isRequired() { return true; }
};

/* ── Pass 2 ─────────────────────────────────────────────────────────────── */
struct EnvCFFPass : llvm::PassInfoMixin<EnvCFFPass> {
    MirageProfile Profile;
    explicit EnvCFFPass(MirageProfile P = MirageProfile::loadOrDefault(nullptr))
        : Profile(std::move(P)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &FAM);
    static bool isRequired() { return true; }
};

/* ── Pass 3 ─────────────────────────────────────────────────────────────── */
struct PolyMBAPass : llvm::PassInfoMixin<PolyMBAPass> {
    MirageProfile Profile;
    explicit PolyMBAPass(MirageProfile P = MirageProfile::loadOrDefault(nullptr))
        : Profile(std::move(P)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &FAM);
    static bool isRequired() { return false; }
};

/* ── Pass 4 ─────────────────────────────────────────────────────────────── */
struct HoneypotPass : llvm::PassInfoMixin<HoneypotPass> {
    MirageProfile Profile;
    explicit HoneypotPass(MirageProfile P = MirageProfile::loadOrDefault(nullptr))
        : Profile(std::move(P)) {}

    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &MAM);
    static bool isRequired() { return false; }
};

/* ── Pass 5 ─────────────────────────────────────────────────────────────── */
struct DynamicBarrierPass : llvm::PassInfoMixin<DynamicBarrierPass> {
    MirageProfile Profile;
    explicit DynamicBarrierPass(MirageProfile P = MirageProfile::loadOrDefault(nullptr))
        : Profile(std::move(P)) {}

    llvm::PreservedAnalyses run(llvm::Function &F,
                                llvm::FunctionAnalysisManager &FAM);
    static bool isRequired() { return false; }
};

/* ── Verifier sub-pass ───────────────────────────────────────────────────── */
struct VolatileWipeVerifier : llvm::PassInfoMixin<VolatileWipeVerifier> {
    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &MAM);
    static bool isRequired() { return true; }
};

/**
 * Standalone verification helper used by VolatileWipeVerifier and --verify-only.
 * Returns true if all !mirage.wipe memsets and !mirage.ephemeral_buf allocas
 * have valid volatile wipes on every exit edge.
 */
bool verifyVolatileWipes(llvm::Module &M, llvm::raw_ostream &OS);

/* ── Registration helper ─────────────────────────────────────────────────── */
void registerAntiREAPasses(llvm::PassBuilder &PB);

} /* namespace mirage */
