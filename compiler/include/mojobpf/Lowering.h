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

// These transitions consume the exact factory-bound source proof. The caller
// retains the module's lifetime and owns its staging/output paths.
llvm::Error lowerPrimitivesAndHelpers(ValidatedProgram &Program);
llvm::Error emitMapMetadata(ValidatedProgram &Program);
} // namespace mojobpf
#endif
