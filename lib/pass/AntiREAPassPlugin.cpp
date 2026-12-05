/**
 * AntiREAPassPlugin.cpp — LLVM opt/clang plugin entry point
 *
 * Kept separate from AntiREAPassCore so executables like antirea-opt can link
 * AntiREAPassCore as a static library while clang/opt loads AntiREAPass as a
 * shared MODULE plugin without duplicate symbol issues.
 */

#include "AntiREAPass.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo()
{
    return {
        LLVM_PLUGIN_API_VERSION,
        "AntiREA",
        LLVM_VERSION_STRING,
        [](llvm::PassBuilder &PB) {
            mirage::registerAntiREAPasses(PB);
        }
    };
}
