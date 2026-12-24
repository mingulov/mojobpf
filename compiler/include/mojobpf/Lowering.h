// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#ifndef MOJOBPF_LOWERING_H
#define MOJOBPF_LOWERING_H
#include "mojobpf/Audit.h"

namespace mojobpf {
// One map definition as its BTF states it. Ring buffers have no key or value.
struct MapDescription {
  llvm::GlobalVariable *Global = nullptr;
  unsigned Type = 0;
  uint64_t MaxEntries = 0;
  unsigned KeyBytes = 0, ValueBytes = 0;
};
// Attach the debug types from which the backend writes the map BTF.
void describeMaps(llvm::Module &Module, llvm::ArrayRef<MapDescription> Maps);
// Describe the fields that lowerFieldAccess reads, so that llc writes a
// relocation for each access. This needs a described entry function, too.
void describeFields(llvm::Module &Module, llvm::Function &Entry);
// The offset of task_struct.pid and whether task_struct.scx exists, as the
// loader finds them in the running kernel. The names tell llc the kind of the
// relocation and the path to the field: structure 0, member 1 or 4.
constexpr llvm::StringLiteral PidOffset = "llvm.task_struct:0:32$0:1";
constexpr llvm::StringLiteral ScxExists = "llvm.task_struct:2:1$0:4";

// These transitions consume the exact factory-bound source proof. The caller
// retains the module's lifetime and owns its staging/output paths.
llvm::Error lowerPrimitivesAndHelpers(ValidatedProgram &Program);
llvm::Error emitMapMetadata(ValidatedProgram &Program);
} // namespace mojobpf
#endif
