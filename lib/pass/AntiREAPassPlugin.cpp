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
#if defined(__has_include) && __has_include("llvm/Plugins/PassPlugin.h")
#include "llvm/Plugins/PassPlugin.h"
#else
#include "llvm/Passes/PassPlugin.h"
#endif

#ifdef _WIN32
#define ANTIREA_PLUGIN_EXPORT __declspec(dllexport)
#else
#define ANTIREA_PLUGIN_EXPORT LLVM_ATTRIBUTE_WEAK
#endif

extern "C" ANTIREA_PLUGIN_EXPORT ::llvm::PassPluginLibraryInfo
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
