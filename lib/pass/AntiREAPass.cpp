/**
 * AntiREAPass.cpp — out-of-tree LLVM pass plugin implementation
 *
 * Phase 0: Plugin registration skeleton + pass stubs.
 *          All passes are no-ops that return PreservedAnalyses::all().
 *          Implementations added phase-by-phase per §4 build plan.
 *
 * Plugin entry point: llvmGetPassPluginInfo() registered with
 *   OptimizerLastEPCallback — runs after all LLVM optimization passes so
 *   protections are not stripped by InstCombine/SCCP/SimplifyCFG/GVN.
 */

#include "AntiREAPass.h"
#include "MirageProfile.h"

#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>

using namespace llvm;
using namespace mirage;

/* ── All 5 passes & verifier implemented in separate translation units ───── */
/* EphemeralStrPass.cpp, EnvCFFPass.cpp, PolyMBAPass.cpp,
 * HoneypotPass.cpp, DynamicBarrierPass.cpp, VolatileWipeVerifier.cpp */

/* ── Pass registration ───────────────────────────────────────────────────── */
void mirage::registerAntiREAPasses(PassBuilder &PB)
{
    /* Load the profile from the environment variable set by antirea-opt.
     * This is the mechanism by which --profile JSON reaches the pass. */
    const char *profile_env = std::getenv("ANTIREA_PROFILE");
    MirageProfile profile = MirageProfile::loadOrDefault(profile_env);

    PB.registerOptimizerLastEPCallback(
#if LLVM_VERSION_MAJOR >= 20
        [profile](ModulePassManager &MPM, OptimizationLevel OL,
                  ThinOrFullLTOPhase Phase) {
            (void)OL;
            (void)Phase;
#else
        [profile](ModulePassManager &MPM, OptimizationLevel OL) {
            (void)OL;
#endif
            FunctionPassManager FPM;

            if (profile.pass1_ephemeral_str)
                FPM.addPass(EphemeralStrPass(profile));

            if (profile.pass2_env_cff)
                FPM.addPass(EnvCFFPass(profile));

            if (profile.pass3_poly_mba)
                FPM.addPass(PolyMBAPass(profile));

            if (profile.pass5_dynamic_barrier)
                FPM.addPass(DynamicBarrierPass(profile));

            MPM.addPass(createModuleToFunctionPassAdaptor(std::move(FPM)));

            if (profile.pass4_honeypot)
                MPM.addPass(HoneypotPass(profile));

            /* Verifier always runs last — cannot be disabled. */
            MPM.addPass(VolatileWipeVerifier());
        }
    );
}
