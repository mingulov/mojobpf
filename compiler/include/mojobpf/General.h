// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef MOJOBPF_GENERAL_H
#define MOJOBPF_GENERAL_H

#include "mojobpf/TargetModel.h"
#include "llvm/AsmParser/AsmParserContext.h"

// The lowering for programs whose maps are declared in the Mojo source.
//
// A map operation arrives as a call of a reserved symbol that spells the
// map's facts: "__mojobpf_map_lookup_v2.<name>.<kind>.<key bytes>.<value
// bytes>.<max_entries>". The lowering checks general properties of the
// program, never its shape: helper counts, instruction lists, map names and
// entry counts are free. Null checks, packet bounds and loop bounds belong to
// the kernel verifier. Stack memory starts as zeros, because the kernel lets
// privileged programs read what was left there.
namespace mojobpf {

struct GeneralSpec {
  std::string Entry, ProgramType, Section, KernelLicense;
  // Whether the target profile admits a function that is not inlined.
  bool Subprograms = false;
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
