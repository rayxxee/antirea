/**
 * VolatileWipeVerifier.cpp — Pass invariant enforcement for Pass 1
 *
 * Ensures that:
 *   1. Every llvm.memset tagged with !mirage.wipe has isVolatile = true.
 *   2. Every stack buffer alloca tagged with !mirage.ephemeral_buf is wiped
 *      by a volatile !mirage.wipe memset before every return/unwind exit edge.
 */

#include "AntiREAPass.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/ErrorHandling.h"

using namespace llvm;

namespace mirage {

bool verifyVolatileWipes(Module &M, raw_ostream &OS)
{
    bool ok = true;

    for (Function &F : M) {
        if (F.isDeclaration()) {
            continue;
        }

        SmallVector<AllocaInst *, 8> EphemeralAllocas;
        SmallVector<Instruction *, 8> ExitTerms;

        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (auto *MSI = dyn_cast<MemSetInst>(&I)) {
                    if (MSI->getMetadata("mirage.wipe") != nullptr &&
                        !MSI->isVolatile()) {
                        OS << "[antirea-verifier] ERROR in '" << F.getName()
                           << "': !mirage.wipe memset lacks isVolatile=true\n";
                        ok = false;
                    }
                }
                if (auto *AI = dyn_cast<AllocaInst>(&I)) {
                    if (AI->getMetadata("mirage.ephemeral_buf") != nullptr) {
                        EphemeralAllocas.push_back(AI);
                    }
                }
            }

            Instruction *Term = BB.getTerminator();
            if (isa<ReturnInst>(Term) || isa<ResumeInst>(Term)) {
                ExitTerms.push_back(Term);
            } else if (auto *CRI = dyn_cast<CleanupReturnInst>(Term)) {
                if (!CRI->hasUnwindDest()) {
                    ExitTerms.push_back(Term);
                }
            }
        }

        for (AllocaInst *AI : EphemeralAllocas) {
            for (Instruction *Term : ExitTerms) {
                bool wipedOnEdge = false;
                BasicBlock *BB = Term->getParent();
                for (auto It = Term->getIterator(); It != BB->begin();) {
                    --It;
                    if (auto *MSI = dyn_cast<MemSetInst>(&*It)) {
                        if (MSI->getRawDest()->stripPointerCasts() == AI &&
                            MSI->getMetadata("mirage.wipe") != nullptr &&
                            MSI->isVolatile()) {
                            wipedOnEdge = true;
                            break;
                        }
                    }
                }
                if (!wipedOnEdge) {
                    OS << "[antirea-verifier] ERROR in '" << F.getName()
                       << "': ephemeral buffer '" << AI->getName()
                       << "' missing volatile wipe before exit terminator\n";
                    ok = false;
                }
            }
        }
    }

    return ok;
}

PreservedAnalyses VolatileWipeVerifier::run(Module &M,
                                            ModuleAnalysisManager &MAM)
{
    (void)MAM;
    if (!verifyVolatileWipes(M, llvm::errs())) {
        llvm::report_fatal_error(
            "VolatileWipeVerifier failed: missing or non-volatile ephemeral buffer wipe");
    }
    return PreservedAnalyses::all();
}

} /* namespace mirage */
