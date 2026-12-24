// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef MOJOBPF_GENERAL_H
#define MOJOBPF_GENERAL_H

#include "llvm/ADT/StringRef.h"
#include "llvm/AsmParser/AsmParserContext.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include <string>
#include <vector>

// The lowering for Mojo programs.
//
// An operation on a map that the source declares arrives as a call of a
// reserved symbol that spells the map's facts: "__mojobpf_map_lookup_v2.<name>.<kind>.<key bytes>.<value
// bytes>.<max_entries>". The lowering checks general properties of the
// program, never its shape: helper counts, instruction lists, map names and
// entry counts are free. Null checks, packet bounds and loop bounds belong to
// the kernel verifier. Stack memory starts as zeros, because the kernel lets
// privileged programs read what was left there.
namespace mojobpf {

// A refusal as the report states it: a code of the diagnostic catalog, the
// stage, the reason, the place and what to do.
class CompilerError : public llvm::ErrorInfo<CompilerError> {
public:
  static char ID;
  std::string Code, Stage, Severity, Explanation, Location, Remedy;
  CompilerError(llvm::StringRef Code, llvm::StringRef Stage,
                llvm::StringRef Explanation, llvm::StringRef Location,
                llvm::StringRef Remedy);
  void log(llvm::raw_ostream &OS) const override;
  std::error_code convertToErrorCode() const override;
  llvm::json::Object diagnostic() const;
};

llvm::Error compilerError(llvm::StringRef Code, llvm::StringRef Stage,
                          llvm::StringRef Explanation,
                          llvm::StringRef Location = "module",
                          llvm::StringRef Remedy = "use the documented candidate subset");
llvm::json::Array takeDiagnostics(llvm::Error Error);

struct MapFacts {
  std::string Name;
  llvm::StringRef Kind;
  unsigned Type = 0;
  uint64_t KeyBytes = 0, ValueBytes = 0, MaxEntries = 0;
  llvm::GlobalVariable *Global = nullptr;

  bool sameFacts(const MapFacts &O) const {
    return Type == O.Type && KeyBytes == O.KeyBytes && ValueBytes == O.ValueBytes &&
           MaxEntries == O.MaxEntries;
  }
  std::string describe() const {
    return llvm::formatv("{0} with {1}-byte keys, {2}-byte values and {3} entries", Kind,
                   KeyBytes, ValueBytes, MaxEntries);
  }
};

struct GeneralSpec {
  std::string Entry, ProgramType, Section, KernelLicense;
  // Whether the target profile admits a function that is not inlined.
  bool Subprograms = false;
  // The maps of the manifest, for programs that use the handles of the SDK: at
  // most one with keys and one ring buffer.
  std::vector<MapFacts> Maps;
};

llvm::Expected<GeneralSpec> readGeneralSpec(llvm::StringRef JSON);

// Remember for every instruction its line in the parsed text, so that a
// refusal can say "line N" even after the simplification passes. The record
// is ordinary debug locations; lowerGeneral removes them.
void recordInputLines(llvm::Module &Module, const llvm::AsmParserContext &Context);

// Check and lower the module in place. On success Report["maps"] lists the
// maps of the object.
llvm::Error lowerGeneral(llvm::Module &Module, const GeneralSpec &Spec,
                         llvm::json::Object &Report);

// Only the optimizations and what follows them, on BPF functions that no check
// has seen. For the tests: it shows what happens to a value that LLVM makes
// undefined, which the lowering prevents earlier.
llvm::Error optimizeForTest(llvm::Module &Module);

} // namespace mojobpf
#endif
