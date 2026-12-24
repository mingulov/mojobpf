// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Internal tool: lower a program, or read, verify and write a module.

#include "mojobpf/General.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/DiagnosticInfo.h"
#include "llvm/IR/DiagnosticPrinter.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_ostream.h"
#include <filesystem>
#include <cstdlib>

namespace {
enum class EmitKind { Text, Bitcode };

llvm::cl::OptionCategory Options("MojoBPF lowering options");
llvm::cl::opt<std::string> Mode("mode", llvm::cl::desc("roundtrip or general"),
                              llvm::cl::init("roundtrip"), llvm::cl::cat(Options));
llvm::cl::opt<std::string> Input("input", llvm::cl::desc("Input LLVM IR or bitcode path"),
                               llvm::cl::Required, llvm::cl::cat(Options));
llvm::cl::opt<std::string> Output("output", llvm::cl::desc("Output file path"),
                                llvm::cl::cat(Options));
llvm::cl::opt<std::string> SpecPath("spec", llvm::cl::desc("Lowering specification JSON"), llvm::cl::cat(Options));
llvm::cl::opt<std::string> Report("report", llvm::cl::desc("Owned report JSON path"), llvm::cl::cat(Options));
llvm::cl::opt<EmitKind> Emit(
    "emit", llvm::cl::desc("Output format"), llvm::cl::init(EmitKind::Text),
    llvm::cl::values(clEnumValN(EmitKind::Text, "llvm", "Textual LLVM IR"),
                     clEnumValN(EmitKind::Bitcode, "bitcode", "LLVM bitcode")),
    llvm::cl::cat(Options));
bool aliases(const std::string &Left, const std::string &Right) {
  if (Left.empty() || Right.empty()) return false;
  std::error_code E;
  if (std::filesystem::equivalent(Left, Right, E) && !E) return true;
  auto L = std::filesystem::weakly_canonical(Left, E);
  if (E) return Left == Right;
  auto R = std::filesystem::weakly_canonical(Right, E);
  return !E && L == R;
}
void printDiagnostics(const llvm::json::Array &Diagnostics) {
  for (const auto &D : Diagnostics) {
    const auto *O = D.getAsObject();
    llvm::errs() << *O->getString("code") << " (" << *O->getString("stage") << "/error): "
                 << *O->getString("explanation") << "; location: " << *O->getString("location")
                 << "; remedy: " << *O->getString("remedy") << '\n';
  }
}
bool writeReport(const llvm::json::Object &Data) {
  std::error_code Error;
  llvm::ToolOutputFile File(Report, Error, llvm::sys::fs::OF_None);
  if (Error) {
    llvm::errs() << "mojobpf-lower: cannot open report: " << Error.message() << '\n';
    return false;
  }
  File.os() << llvm::formatv("{0:2}\n", llvm::json::Value(llvm::json::Object(Data)));
  File.os().close();
  if (File.os().has_error()) {
    llvm::errs() << "mojobpf-lower: cannot write report: " << File.os().error().message() << '\n';
    File.os().clear_error();
    return false;
  }
  File.keep();
  return true;
}
} // namespace

int main(int argc, char **argv) {
  llvm::InitLLVM Init(argc, argv);
  llvm::cl::HideUnrelatedOptions(Options);
  // mojobpf doctor compares this line with LOWERER_INTERFACE in toolchain.py.
  // Raise both when an older Python package can no longer use this program.
  llvm::cl::AddExtraVersionPrinter(
      [](llvm::raw_ostream &OS) { OS << "  MojoBPF lowering interface 2\n"; });
  if (!llvm::cl::ParseCommandLineOptions(
          argc, argv, "MojoBPF internal LLVM reader and candidate target admission\n",
          &llvm::errs()))
    return 2;
  bool RoundTrip = Mode == "roundtrip";
  // General is the lowering of programs; reading, verifying and writing
  // modules is all that a round trip does.
  bool General = Mode == "general";
  if ((!RoundTrip && !General) || Input.empty() || Input == "-" || Output.empty() || Output == "-" ||
      SpecPath == "-" || Report == "-" || (RoundTrip && (!SpecPath.empty() || !Report.empty())) ||
      (General && (SpecPath.empty() || Report.empty()))) {
    llvm::errs() << "mojobpf-lower: invalid mode/options; input, output, spec and report require appropriate file paths\n";
    return 2;
  }
  if (aliases(Output, Input) || aliases(Output, SpecPath) || aliases(Report, Input) ||
      aliases(Report, SpecPath) || aliases(Output, Report)) {
    llvm::errs() << "mojobpf-lower: output/report aliases input/spec or each other\n";
    return 2;
  }

  // Capture both inputs before opening any owned output. Parsing never
  // reopens user paths, including after symlink or hard-link alias checks.
  auto InputBytes = llvm::MemoryBuffer::getFile(Input);
  mojobpf::GeneralSpec Spec;
  std::string SpecDigest;
  if (!RoundTrip) {
    auto SpecBytes = llvm::MemoryBuffer::getFile(SpecPath);
    if (!SpecBytes) {
      llvm::errs() << "mojobpf-lower: cannot read spec: " << SpecBytes.getError().message() << '\n';
      return 2;
    }
    SpecDigest = llvm::toHex(llvm::SHA256::hash(llvm::arrayRefFromStringRef((*SpecBytes)->getBuffer())), true);
    auto Parsed = mojobpf::readGeneralSpec((*SpecBytes)->getBuffer());
    if (!Parsed) {
      printDiagnostics(mojobpf::takeDiagnostics(Parsed.takeError()));
      return 2;
    }
    Spec = std::move(*Parsed);
  }
  llvm::json::Object ReportData;
  if (!RoundTrip) {
    llvm::json::Value InputDigest = nullptr;
    if (InputBytes)
      InputDigest = llvm::toHex(llvm::SHA256::hash(llvm::arrayRefFromStringRef((*InputBytes)->getBuffer())), true);
    ReportData = llvm::json::Object{{"schema_version", 1}, {"mode", Mode.getValue()},
                  {"input_digest", std::move(InputDigest)}, {"spec_digest", SpecDigest},
                  {"diagnostics", llvm::json::Array{}}, {"runtime_qualified", false}, {"ok", false}};
  }
  auto Reject = [&](llvm::Error E) {
    auto Diagnostics = mojobpf::takeDiagnostics(std::move(E));
    printDiagnostics(Diagnostics);
    if (!RoundTrip) {
      ReportData["diagnostics"] = std::move(Diagnostics);
      writeReport(ReportData);
    }
    return 4;
  };

  llvm::LLVMContext Context;
  llvm::SMDiagnostic Diagnostic;
  if (!InputBytes)
    return Reject(mojobpf::compilerError("MBPF106", "adapter.parse", "input parse failed: cannot read input", Input));
  bool DebugInfoDiscarded = false;
  Context.setDiagnosticHandlerCallBack([](const llvm::DiagnosticInfo *Info, void *Opaque) {
    if (Info->getKind() == llvm::DK_DebugMetadataVersion || Info->getKind() == llvm::DK_DebugMetadataInvalid)
      *static_cast<bool *>(Opaque) = true;
    llvm::DiagnosticPrinterRawOStream Printer(llvm::errs());
    Info->print(Printer);
    llvm::errs() << '\n';
  }, &DebugInfoDiscarded);
  std::unique_ptr<llvm::Module> Module;
  llvm::AsmParserContext InputLines;
  {
    // LLVM's debug-info upgrade verifies version-3 modules during parsing and
    // fatally diagnoses an invalid CFG. Terminate with a failure report;
    // never recover or reuse a partially parsed module.
    llvm::function_ref<int(llvm::Error)> ReaderReject(Reject);
    llvm::ScopedFatalErrorHandler Fatal([](void *Opaque, const char *Reason, bool) {
      auto &RejectReader = *static_cast<llvm::function_ref<int(llvm::Error)> *>(Opaque);
      bool InvalidModule = llvm::StringRef(Reason) == "Broken module found, compilation aborted!";
      int Status = RejectReader(mojobpf::compilerError(
          InvalidModule ? "MBPF106" : "MBPF319",
          InvalidModule ? "adapter.verify" : "adapter.target",
          InvalidModule ? "input module failed LLVM verification during debug-info upgrade"
                        : std::string("LLVM reader internal failure: ") + Reason, Input));
      llvm::outs().flush();
      llvm::errs().flush();
      std::exit(Status);
    }, &ReaderReject);
    Module = llvm::parseIR((*InputBytes)->getMemBufferRef(), Diagnostic, Context, {},
                           General ? &InputLines : nullptr);
    if (!Module) {
      Diagnostic.print(argv[0], llvm::errs());
      return Reject(mojobpf::compilerError("MBPF106", "adapter.parse", "input parse failed (LLVM IR format/toolchain boundary)", Input));
    }
    if (llvm::verifyModule(*Module, &llvm::errs()))
      return Reject(mojobpf::compilerError("MBPF106", "adapter.verify", "input module failed LLVM verification", Input));
  }
  if (!RoundTrip && DebugInfoDiscarded)
    return Reject(mojobpf::compilerError("MBPF319", "adapter.target", "LLVM reader discarded unsupported input debug metadata", Input));

  if (General) {
    mojobpf::recordInputLines(*Module, InputLines);
    if (auto E = mojobpf::lowerGeneral(*Module, Spec, ReportData)) return Reject(std::move(E));
  }

  // Validation precedes opening output. Use an owned staging path: this
  // writer removes partial output on failure and does not replace atomically.
  std::error_code Error;
  llvm::ToolOutputFile File(Output, Error, llvm::sys::fs::OF_None);
  if (Error) {
    llvm::errs() << "mojobpf-lower: cannot open output '" << Output << "': "
                 << Error.message() << '\n';
    if (General) return Reject(mojobpf::compilerError("MBPF106", "adapter.write", "cannot open owned output", Output));
    return 4;
  }
  if (General) {
    // Pinned output must not embed the caller's absolute input path.
    // Identify the module by its source file name instead, matching
    // the hand-written fixture convention (`; ModuleID = '<src>.mojo'`).
    std::string Name = Module->getSourceFileName();
    if (Name.empty())
      Name = "adapted";
    Module->setModuleIdentifier(Name);
  }
  if (Emit == EmitKind::Bitcode)
    llvm::WriteBitcodeToFile(*Module, File.os());
  else
    Module->print(File.os(), nullptr);

  File.os().close();
  if (File.os().has_error()) {
    llvm::errs() << "mojobpf-lower: cannot write output '" << Output << "': "
                 << File.os().error().message() << '\n';
    File.os().clear_error();
    if (General) return Reject(mojobpf::compilerError("MBPF106", "adapter.write", "cannot write owned output", Output));
    return 4;
  }
  if (General) {
    // Reparse the exact closed output bytes. A successful in-memory audit is
    // insufficient if serialization or the owned staging write failed.
    auto Written = llvm::MemoryBuffer::getFile(Output);
    if (!Written) return Reject(mojobpf::compilerError("MBPF106", "adapter.write", "cannot read back owned output", Output));
    llvm::LLVMContext OutputContext;
    llvm::SMDiagnostic OutputDiagnostic;
    auto Reread = llvm::parseIR((*Written)->getMemBufferRef(), OutputDiagnostic, OutputContext);
    if (!Reread || llvm::verifyModule(*Reread, &llvm::errs()))
      return Reject(mojobpf::compilerError("MBPF106", "adapter.verify", "serialized output failed independent read/verification", Output));
    ReportData["output_digest"] = llvm::toHex(llvm::SHA256::hash(llvm::arrayRefFromStringRef((*Written)->getBuffer())), true);
    ReportData["ok"] = true;
    if (!writeReport(ReportData)) return 4;
  }
  File.keep();
  return 0;
}
