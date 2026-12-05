/**
 * AntiREAOptCLI.cpp — antirea-opt CLI implementation
 *
 * Orchestrates:
 *   1. Arg parsing (LLVM CommandLine + --profile / --dump-profile / -S)
 *   2. Load input .bc or .ll -> LLVMContext + Module
 *   3. Set ANTIREA_PROFILE env var so the pass pipeline sees the profile
 *   4. Build PassManager with AntiREA passes registered
 *   5. Run pipeline
 *   6. Write output .bc (or .ll if -S)
 */

#include "AntiREAOptCLI.h"
#include "../../lib/pass/AntiREAPass.h"
#include "../../lib/pass/MirageProfile.h"

#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/WithColor.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <memory>
#include <string>

using namespace llvm;

namespace {
enum class CliOptLevel { O0, O1, O2, O3 };

static OptimizationLevel toLLVMOptLevel(CliOptLevel lvl)
{
    switch (lvl) {
    case CliOptLevel::O0: return OptimizationLevel::O0;
    case CliOptLevel::O1: return OptimizationLevel::O1;
    case CliOptLevel::O2: return OptimizationLevel::O2;
    case CliOptLevel::O3: return OptimizationLevel::O3;
    }
    return OptimizationLevel::O2;
}
} // namespace

/* ── CLI option declarations ─────────────────────────────────────────────── */
static cl::opt<std::string> InputFile(
    cl::Positional, cl::desc("<input.bc|input.ll>"), cl::Optional, cl::init(""));

static cl::opt<std::string> OutputFile(
    "o", cl::desc("Output bitcode/IR file"), cl::value_desc("output.bc"),
    cl::init("-"));

static cl::opt<std::string> ProfilePath(
    "profile", cl::desc("Path to protection profile JSON"),
    cl::value_desc("profile.json"), cl::init(""));

static cl::opt<bool> DumpProfile(
    "dump-profile", cl::desc("Print effective profile as JSON and exit"),
    cl::init(false));

static cl::opt<bool> VerifyOnly(
    "verify-only",
    cl::desc("Run volatile-wipe verifier only, no output (for CI checks)"),
    cl::init(false));

static cl::opt<bool> EmitAssembly(
    "S", cl::desc("Write output as LLVM assembly (.ll) instead of bitcode"),
    cl::init(false));

static cl::opt<CliOptLevel> OptLevel(
    cl::desc("Optimization level:"),
    cl::values(
        clEnumValN(CliOptLevel::O0, "O0", "No optimization"),
        clEnumValN(CliOptLevel::O1, "O1", "Some optimization"),
        clEnumValN(CliOptLevel::O2, "O2", "More optimization"),
        clEnumValN(CliOptLevel::O3, "O3", "Maximum optimization")
    ),
    cl::init(CliOptLevel::O2));

static cl::opt<bool> NoVerifyIR(
    "no-verify", cl::desc("Skip IR verification passes"), cl::init(false));

namespace mirage {

int antireaOptMain(int argc, char **argv)
{
    InitLLVM X(argc, argv);
    cl::ParseCommandLineOptions(argc, argv,
        "antirea-opt — AntiREA LLVM IR optimizer\n"
        "  antirea-opt input.bc -o output.bc --profile=paranoid.json\n"
    );

    /* ── Load and resolve profile ── */
    const char *profile_path = ProfilePath.empty() ? nullptr : ProfilePath.c_str();
    mirage::MirageProfile profile = mirage::MirageProfile::loadOrDefault(profile_path);

    if (DumpProfile) {
        llvm::outs() << profile.toJSON() << "\n";
        return 0;
    }

    if (InputFile.empty()) {
        WithColor::error() << "missing <input.bc|input.ll> positional argument\n";
        return 1;
    }

    /* Propagate profile path to pass plugin via environment */
    if (!ProfilePath.empty()) {
#if defined(_WIN32)
        _putenv_s("ANTIREA_PROFILE", ProfilePath.c_str());
#else
        setenv("ANTIREA_PROFILE", ProfilePath.c_str(), 1);
#endif
    }

    /* ── Read input bitcode or textual IR ── */
    LLVMContext Ctx;
    SMDiagnostic Err;
    std::unique_ptr<Module> M = parseIRFile(InputFile, Err, Ctx);
    if (!M) {
        Err.print(argv[0], llvm::errs());
        return 1;
    }

    /* ── Verify input IR ── */
    if (!NoVerifyIR) {
        if (verifyModule(*M, &llvm::errs())) {
            WithColor::error() << "input IR verification failed\n";
            return 1;
        }
    }

    /* ── Build pass pipeline ── */
    PassBuilder PB;

    LoopAnalysisManager LAM;
    FunctionAnalysisManager FAM;
    CGSCCAnalysisManager CGAM;
    ModuleAnalysisManager MAM;

    PB.registerModuleAnalyses(MAM);
    PB.registerCGSCCAnalyses(CGAM);
    PB.registerFunctionAnalyses(FAM);
    PB.registerLoopAnalyses(LAM);
    PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

    /* Register AntiREA passes at OptimizerLastEPCallback */
    mirage::registerAntiREAPasses(PB);

    if (VerifyOnly) {
        if (!mirage::verifyVolatileWipes(*M, llvm::errs())) {
            WithColor::error() << "volatile wipe verification failed\n";
            return 1;
        }
        llvm::outs() << "antirea-opt: --verify-only passed\n";
        return 0;
    }

    OptimizationLevel Lvl = toLLVMOptLevel(OptLevel);
    ModulePassManager MPM;
    if (Lvl == OptimizationLevel::O0) {
        MPM = PB.buildO0DefaultPipeline(OptimizationLevel::O0);
    } else {
        MPM = PB.buildPerModuleDefaultPipeline(Lvl);
    }

    MPM.run(*M, MAM);

    /* ── Verify output IR ── */
    if (!NoVerifyIR) {
        if (verifyModule(*M, &llvm::errs())) {
            WithColor::error() << "output IR verification failed (pass bug)\n";
            return 1;
        }
    }

    /* ── Write output bitcode or IR ── */
    std::error_code EC;
    std::unique_ptr<ToolOutputFile> Out =
        std::make_unique<ToolOutputFile>(OutputFile, EC, sys::fs::OF_None);
    if (EC) {
        WithColor::error() << "cannot open output '" << OutputFile << "': "
                           << EC.message() << "\n";
        return 1;
    }

    if (EmitAssembly) {
        M->print(Out->os(), nullptr);
    } else {
        WriteBitcodeToFile(*M, Out->os());
    }
    Out->keep();

    llvm::outs() << "antirea-opt: wrote protected "
                 << (EmitAssembly ? "IR" : "bitcode")
                 << " to " << OutputFile << "\n";
    return 0;
}

} /* namespace mirage */
